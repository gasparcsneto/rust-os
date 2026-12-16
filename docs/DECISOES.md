# As decisões abertas

Este é o dossiê das decisões [C] que o roteiro do Duke espera: as que pedem
a aprovação explícita do dono do projeto antes da primeira linha
(`CLAUDE.md`, [1.6](../CLAUDE.md#16-as-decisões-a-b-c) e
[5.3](../CLAUDE.md#53-as-decisões-c)). Elas estão espalhadas pelo README e
por `docs/`; aqui ficam juntas, cada uma com os dados para decidir, para que
o dono decida e o desenvolvimento siga.

**O estado em 30/11/2026.** O dono analisou as escolhas do dossiê e aprovou
nove decisões, com condições: a M-EXEC, a DT-1, a COTA-SOMA, a R15-HANDOFF,
a R13-BOOT, a AUD-ANEL, a AUD-JUNTO, a AUD-FALHA e a AUD-CAMPO — e, da
R12-CERT, a RAIZ. Elas passaram às [fechadas](#as-decididas-em-30112026),
cada uma com a alternativa aprovada e as condições dele como requisitos de
aceitação — não como pedidos de aprovação a cada etapa —, e as propostas
completas ficam abaixo, marcadas como decididas, como o registro do que se
decidiu e das evidências. Continuam abertas duas: a
[P-HISTORIA](#p-historia), **não aprovada** — o dono autorizou a
investigação, as medições e uma nova proposta [C], e nenhuma mudança na
semântica da persistência —, e a [R12-CERT](#r12-cert), em que a RAIZ está
decidida e a REVOGA foi aprovada, na (a), só **provisoriamente**: a ausência
de revogação não é uma característica definitiva, e se reavalia antes do
mTLS, de certificados de longa duração ou de consumidores comerciais
sensíveis. As outras entradas curtas dos itens 7 a 12 da
[ordem](#a-ordem-recomendada) seguem abertas, com a recomendação provisória.

**O estado em 7/12/2026.** O dono decidiu, com condições, o que estava
aberto e maduro: a C-1, a C-2, a C-3 e a C-4 da R13-BOOT; a DH-4, a HO-A3, a
HO-B3, a I-1, a I-4a (a revisão pontual da DH-3), a HO-D1, a HO-RELOGIO e a
HO-I1 do handoff; a POL-RAIZ, a COTA-ORFAO, a AUD-INUNDA, a AUD-CAMPO-RESUMO
e a reserva do `process.fault`; os residuais C1 a C5 da DT-1; a P-HISTORIA e
a C-COMPACTA; a Root YE (e a REVOGA, ainda provisória); e a direção da
R13-CONSENT com a ALC-TEMP. Estão nas [decididas em
7/12/2026](#as-decididas-em-7122026). Seguem abertas, sem decisão pedida
agora, as do roteiro sem consumidor — o dono pediu que não começassem.

**O estado em 14/12/2026.** O dono decidiu as cinco [C] consolidadas em
[DECISOES-PENDENTES](DECISOES-PENDENTES.md): a C-CANCEL7 (2), a C-JANELA
(a), a C-ORIGEM (o1)+(o4), a C-PEDIR (a)+(b) e a direção (ii) da
C-COMPACTA-ORDEM, cada uma com as condições dele. Estão nas [decididas em
14/12/2026](#as-decididas-em-14122026), com a decisão, a implementação e a
garantia demonstrada separadas.

**O que está aberto não está decidido.** Recomendar não é aprovar (1.6):
cada entrada diz o que este dossiê recomenda, e nenhuma muda de estado sem a
palavra do dono. Nenhuma se implementa antes da aprovação (5.3). E nenhuma
trava o resto: o trabalho que não depende de uma decisão continua
([5.4](../CLAUDE.md#54-o-trabalho-que-não-espera)) — cada proposta diz o que
não espera.

**Como ler.**

- [O índice](#o-índice) tem uma linha por decisão ainda aberta do dono: o
  id, a decisão, a área de 5.3 que a faz [C], o que ela destrava no
  roteiro, a exposição de hoje — o risco real enquanto ela espera, se há —
  e a fonte; e, depois dela, a tabela das decididas em 30/11/2026.
- [A ordem recomendada](#a-ordem-recomendada) diz por onde começar, e por
  quê; os itens decididos ficam marcados.
- [As propostas completas](#as-propostas-completas) — as cinco primeiras
  da ordem, todas decididas em 30/11/2026 — seguem o formato de 5.3: o
  problema, as evidências, as alternativas, os riscos, o impacto, a
  recomendação e o plano de validação; e mais o que não espera e as
  fechadas que cada uma toca.
  [As outras](#as-outras) têm uma entrada curta: o problema, as
  alternativas, a recomendação provisória e o que destrava — e as do lote
  rápido, também os riscos, o impacto e o plano; a R12-CERT, a proposta
  inteira, no formato de 5.3.
- [As que o coordenador executa](#as-que-o-coordenador-executa) são as
  [B]: o coordenador as classificou assim (5.8), e elas não esperam o
  dono. Cada uma diz o que se faz e o estado; não contam no índice nem na
  ordem.
- [As fechadas](#as-fechadas-que-não-se-reabrem) são o que não se propõe
  de novo; as de 30/11/2026 estão no fim, uma entrada por decisão, com as
  condições do dono.
- Os ids do projeto ficam (DT-1, B5-1, A1-4); os novos dizem a fase do
  roteiro (`R12-`, `R13-`, `R15-`) ou o assunto. Uma alternativa que não
  sai das fontes, nem decorre direto das invariantes, leva **(minha)**: é
  deste dossiê, e vale como sugestão, não como desenho.
- Os ids que o dono já viu no relatório da entrega da continuidade da fase
  15 — a DE-1, o DN-4, a DH-1, a DH-2, a DH-3, a DC-1′ e a DX-1 — vêm ao
  lado dos deste dossiê, com as recomendações dadas lá; e os da pendência
  #298 — o A3, o A5, o F4, o F6 e o I7 —, nas entradas em que cabem.
- As fontes são as do commit `7564758`, de 17/11/2026 — as linhas citadas
  do código e do README, na forma `arquivo:linha`, são as dele, salvo onde
  a entrada diz outro commit, como a [R12-CERT](#r12-cert) (`69cadac`) —,
  mais o relatório da continuidade e a pendência #298, do coordenador. Se
  uma fonte mudar, ela vale. Quando o dono decide, a entrada passa às
  fechadas, com a data e a alternativa, e o README — as [Decisões
  pendentes](../README.md#decisões-pendentes) e o
  [Roteiro](../README.md#roteiro) — se acerta.

## O índice

Só as decisões do dono que continuam abertas, na ordem recomendada; as
decididas em 30/11/2026 saíram daqui e estão na tabela depois dele. As [B] — a A1-4, a F4, a
I7, a A9-RESUMO, o DN-4, a SDK-CANAL (DC-1′), a R12-IC-NOS e a CERT-B —
estão em [As que o coordenador executa](#as-que-o-coordenador-executa), e
não contam aqui. Entre parênteses, o id que o dono já viu no relatório da
continuidade.

| Id | Decisão | Área de 5.3 | Destrava | Exposição de hoje | Fonte |
|---|---|---|---|---|---|
| [R13-DESFAZER](#r13-desfazer) | O desfazer | persistência e auditoria | fecha a fase 13 | nenhuma nova | [Roteiro](../README.md#roteiro), fase 13 |
| [R12-SIMD](#r12-simd) | O SIMD nos processos | semântica de operação (o contrato dos registradores) | as otimizações de cifra (fase 12) | nenhuma: o custo da cifra em software | [Roteiro](../README.md#roteiro), fase 12 |
| [R12-CERT](#r12-cert) | A gestão de certificados: quem admite uma raiz na imagem, e a revogação — a RAIZ está decidida (30/11/2026, na (a), com condições); a REVOGA foi aprovada, na (a), **só provisoriamente**, e se reavalia antes do mTLS, de certificados de longa duração ou de consumidores sensíveis | confiança (uma raiz nova); semântica de segurança nova (a revogação: o estado desconhecido, a lista vencida) | a gestão de certificados do roteiro, antes da R12-mTLS (fase 12) | baixa: ninguém escreve as âncoras em execução, e a produção leva só as duas raízes da Let's Encrypt; sem revogação, um certificado revogado vale até vencer — a folha pública que a fumaça real viu valia 90 dias —, para quem já está no caminho de um destino da política, e a resposta do IC continua provada pela raiz dele | [Roteiro](../README.md#roteiro), fase 12; [ICP](ICP.md#o-tls-público-icp-4a) |
| [R12-mTLS](#r12-mtls) | O certificado do cliente no TLS | criptografia e custódia (um domínio de assinatura novo) | a infraestrutura da fase 12 | nenhuma | [Roteiro](../README.md#roteiro), fase 12 |
| [R12-PROXY](#r12-proxy) | O *proxy* | o Gate (um destino que ele não vê) | a infraestrutura da fase 12 | nenhuma | [Roteiro](../README.md#roteiro), fase 12 |
| [R12-QUIC](#r12-quic) | O HTTP/3 e o QUIC — a avaliação recomenda adiar; o caminho pede o relógio | o Gate e a autorização (o relógio); semântica de segurança nova (o 0-RTT) | a infraestrutura da fase 12 | nenhuma | [Roteiro](../README.md#roteiro), fase 12; [QUIC](QUIC.md) |
| [R12-IC-TPM](#r12-ic-tpm) | A chave de assinatura dentro do TPM | custódia | a fase 12 (Web3) | a privada vive na memória do kernel; só a semente está selada | [ICP](ICP.md#o-que-não-existe-ainda) |
| [R12-IC-VALOR](#r12-ic-valor) | A rede principal com valor e com canister | custódia; operação irreversível (5.6) | a fase 12 (Web3) | nenhuma: a política padrão não alcança a rede principal | [ICP](ICP.md#na-rede-principal) |
| [R12-IC-OUTROS](#r12-ic-outros) | O resto do IC | conforme o item | — | nenhuma | [ICP](ICP.md#o-que-não-existe-ainda) |
| [R15-REMOTOS](#r15-remotos) | Os recursos remotos | identidade e autoridade entre dispositivos | a fase 15 | nenhuma | [Roteiro](../README.md#roteiro), fase 15 |
| [R15-PRESENCA](#r15-presenca) | A presença | identidade e confiança entre dispositivos | a fase 15 | nenhuma | [Roteiro](../README.md#roteiro), fase 15 |
| [R15-CONTINUIDADE](#r15-continuidade) | A continuidade | semântica de operação entre dispositivos | a fase 15 | nenhuma | [Roteiro](../README.md#roteiro), fase 15 |
| [R15-PACOTES](#r15-pacotes) | Os pacotes | confiança (editores, versões, revogação de selo) | a fase 15 | nenhuma | [SDK](SDK.md#o-que-não-existe) |
| [B5-1](#b5-1) | Restaurar num volume recusado | persistência (a âncora) | o grupo B da fase 14 | operação: o volume recusado não volta | [OPERACAO](OPERACAO.md#o-que-o-duke-ainda-não-faz-grupo-b) |
| [B5-2](#b5-2) | Recuperar depois de perder o disco | custódia e confiança | o grupo B da fase 14 | operação: as cópias de um disco perdido não abrem | [OPERACAO](OPERACAO.md#o-que-o-duke-ainda-não-faz-grupo-b) |
| [B5-3](#b5-3) | Restaurar noutra máquina, ou migrar | identidade e confiança entre máquinas | o grupo B da fase 14 | operação: uma cópia não sai da máquina | [OPERACAO](OPERACAO.md#o-que-o-duke-ainda-não-faz-grupo-b) |
| [B5-4](#b5-4) | Restaurar o estado de autoridade | persistência (R1, R6) | o grupo B da fase 14 | operação: o estado de autoridade não está na cópia | [OPERACAO](OPERACAO.md#o-que-o-duke-ainda-não-faz-grupo-b) |

### A tabela das decididas

| Id | A alternativa aprovada | A fechada | A proposta |
|---|---|---|---|
| M-EXEC (DE-1, F6) | (a): o `exec` encerra endpoints, entregas e fluxos da imagem anterior | [M-EXEC](#m-exec-fechada) | [M-EXEC](#m-exec) |
| DT-1 | 1(b); 2(a)+2(b)+2(f); 2(d); 3(a); 3(d)+3(c) — prioridade crítica de segurança | [DT-1](#dt-1-fechada) | [DT-1](#dt-1) |
| COTA-SOMA | (a)+(c)+(d), com condições | [COTA-SOMA](#cota-soma-fechada) | [COTA-SOMA](#cota-soma) |
| R15-HANDOFF (DH-1 a DH-3) | DH-1(a), DH-2(a), DH-3(a) | [R15-HANDOFF](#r15-handoff-fechada) | [R15-HANDOFF](#r15-handoff) |
| R13-BOOT | a direção (b)+(b1), com o PCR de fecho, condicionada às demonstrações | [R13-BOOT](#r13-boot-fechada) | [R13-BOOT](#r13-boot) |
| AUD-ANEL | (b), com medições, testes preventivos e margens | [AUD-ANEL](#aud-anel-fechada) | [AUD-ANEL](#aud-anel) |
| AUD-JUNTO | (b3) | [AUD-JUNTO](#aud-junto-fechada) | [AUD-JUNTO](#aud-junto) |
| AUD-FALHA | (c), no lugar da (a) recomendada | [AUD-FALHA](#aud-falha-fechada) | [AUD-FALHA](#aud-falha) |
| AUD-CAMPO | (a), com a investigação do resumo dos parâmetros | [AUD-CAMPO](#aud-campo-fechada) | [AUD-CAMPO](#aud-campo) |
| R12-CERT-RAIZ | (a), com condições | [R12-CERT-RAIZ](#r12-cert-raiz-fechada) | [R12-CERT](#r12-cert) |
| R13-BOOT: C-1 a C-4 (7/12) | C-1 (b); C-2 (b') com a (e2); C-3 (p) e o estudo da (j) só no PCR 0; C-4 (a)+(b)+(f1)+(g) | [R13-BOOT: a C-1 a C-4](#r13-boot-a-c-1-a-c-2-a-c-3-e-a-c-4-fechadas) | [As demonstrações e as [C] novas](#as-demonstrações-e-as-c-novas) |
| R15-HANDOFF: DH-4 e as do aceite (7/12) | DH-4 (b) e a direção da (c); HO-A3 (b); HO-B3 (a); I-1; I-4a (a revisão pontual da DH-3); HO-D1 e HO-RELOGIO (t1)+(r2); HO-I1 (a) | [R15-HANDOFF: a DH-4](#r15-handoff-a-dh-4-e-o-que-se-decide-com-ela-fechadas) | o [HANDOFF](HANDOFF.md) |
| POL-RAIZ, COTA-ORFAO, AUD-INUNDA, AUD-CAMPO-RESUMO, `process.fault` (7/12) | (1); (1)+(3); (c) com controle hierárquico; R1; (a) | [As exposições](#as-exposições-achadas-no-desenvolvimento-fechadas) | [POL-RAIZ](#pol-raiz), [COTA-SOMA](#cota-soma-fechada), [AUD-CAMPO](#aud-campo-fechada), [AUD-FALHA](#aud-falha-fechada) |
| DT-1: C1 a C5 (7/12) | C1 (2)+(4); C2 (a); C3 (a)+(b); C4 (a); C5 (b) | [DT-1: os residuais](#dt-1-os-residuais-c1-a-c5-fechados) | [DT-1](#dt-1-fechada) |
| P-HISTORIA e C-COMPACTA (7/12) | (3), com condições; C-COMPACTA (a) e o estudo da (c) | [A persistência](#a-persistência-a-p-historia-e-a-c-compacta-fechadas) | [A proposta nova](#a-proposta-nova-1122026) |
| R12-CERT: Root YE e REVOGA (7/12) | (Y1) só para a Root YE; REVOGA (a) provisória | [R12-CERT: a Root YE](#r12-cert-a-root-ye-e-a-revoga) | [R12-CERT](#r12-cert) |
| R13-CONSENT e ALC-TEMP (7/12) | a direção (b)+(c) e a (b) | [R13-CONSENT e ALC-TEMP](#r13-consent-e-alc-temp-direção-decidida) | [R13-CONSENT](#r13-consent), [ALC-TEMP](#alc-temp) |
| C-CANCEL7, C-JANELA, C-ORIGEM, C-PEDIR, C-COMPACTA-ORDEM (14/12) | (2); (a); (o1)+(o4); (a)+(b); a direção (ii) | [As decididas em 14/12/2026](#as-decididas-em-14122026) | [DECISOES-PENDENTES](DECISOES-PENDENTES.md) |
| C-PEDIR-REMOTO, C-PEDIR-PAPEL, C-M1, C-ACEITE-CONSOLE, C-ORIGEM-TRANSICAO (15/12) | (r1)+(r2); (p1); (m1); (B); C1 (t1), C2 recusar, P1 (i), (t3) só estudo | [As decididas em 15/12/2026](#as-decididas-em-15122026) | [DECISOES-PENDENTES](DECISOES-PENDENTES.md#as-novas-pendentes-achadas-na-implementação-de-14122026) |

## A ordem recomendada

Em 30/11/2026 o dono decidiu os itens 1 a 5 e, do item 6, a AUD-ANEL, a
AUD-JUNTO, a AUD-FALHA e a AUD-CAMPO (e, do item 9, a RAIZ da R12-CERT):
estão marcados **decidida** abaixo, com o link da fechada. O texto de cada
item é o da recomendação de antes, mantido como registro. O dono pediu a
ordem de execução por risco, prioridade e dependência, com a DT-1, a
COTA-SOMA e a AUD-CAMPO à frente. Abertos ficam a P-HISTORIA e a REVOGA da
R12-CERT, e os itens 7 a 12.

Três [C] nasceram, no mesmo dia, do desenvolvimento das decididas, e vêm
antes do item 7 — são exposições reais, e pequenas: a
[POL-RAIZ](#pol-raiz) (do sub-lote (b) da DT-1), a COTA-ORFAO (o M1 da
[COTA-SOMA](#cota-soma-fechada)) e a AUD-CAMPO-RESUMO (da
[AUD-CAMPO](#aud-campo-fechada)). Nenhuma bloqueia o resto: o que depende
delas está isolado. E a [fechada da DT-1](#dt-1-fechada) deixa com o dono,
como riscos residuais escritos, as regras novas que o desenvolvimento dela
achou: a janela de outro principal que cobre o Terminal sem a sequência
(C1), a linha de comando do físico sem a sequência (C2), o físico que
engole até o Enter na queda de uma janela (C3), a linha do físico com o
console por cima contra o `set_value` do agente (C4), e mascarar a árvore
e o eco depois de `senha ` e de `login <nome> ` (C5, o A2 do adversário do
sub-lote (d)).

A DE-1 vem antes de tudo: é pequena, o dono já a viu apresentada assim —
"decidir primeiro" —, e decidi-la não atrasa nenhuma outra. Depois, três
critérios, nesta ordem: a exposição real que se alcança sem a máquina na
mão; o que destrava a linha em curso, a fase 15; e então a exposição com
a máquina na mão e o resto do roteiro. E uma regra: o que depende de
outra decisão vem depois dela. As [B] não entram na ordem: o coordenador
as executa pelo roteiro ([As que o coordenador
executa](#as-que-o-coordenador-executa)).

1. **M-EXEC (DE-1)** — **decidida** ([fechada](#m-exec-fechada); feita, no lote M-EXEC) —, com a **F6** dentro — pequena, e sobre o `exec`; a
   F4, do mesmo `exec`, é [B]. A DE-1 destrava, fraco, o handoff.
2. **DT-1** — **decidida** ([fechada](#dt-1-fechada); o sub-lote (a), a 1(b) e a 3(a), o (b), a 2(a), a 2(b) e a 2(f), o (c), a 2(d), o (d), a 3(d) e a 3(c), e o (e), feitos) — a maior exposição real que espera uma decisão: a credencial
   da Pessoa capturada por outro principal, sem registro. E é a base do
   consentimento e do aceite do handoff (a DH-2, "aceite só pela entrada
   dela") — em parte: a recomendação fecha o nome e o foco tomados, a
   janela de outro principal que abre logo antes de uma pergunta e, para
   quem aperta a sequência de atenção, a que imita o console; mas o aceite
   e a confirmação não são linhas de credencial, e uma janela que os imita
   a DT-1 não impede — a DH-2 e o R13-CONSENT decidem isso.
3. **COTA-SOMA** — **decidida** ([fechada](#cota-soma-fechada)) e **feita**, no lote COTA-SOMA — a outra exposição real: a pessoa que entra muitas
   vezes, a mesma chave em várias sessões, ou alguns titulares juntos
   param a criação de fios da máquina. A decisão é estreita, e as
   correções [B] em volta não esperam.
4. **R15-HANDOFF — a DH-1, a DH-2 e a DH-3** — **decidida** ([fechada](#r15-handoff-fechada)) — o próximo marco da linha em
   curso — o roteiro já o põe primeiro, e por isso o DN-4 é [B] —, com as
   recomendações que o dono já viu. Depende da DE-1 (fraco) e da DT-1, e
   bloqueia a continuidade.
5. **R13-BOOT** — **decidida** ([fechada](#r13-boot-fechada)) — fecha, na máquina de referência com o PTT, a exposição
   de quem tem a máquina na mão; com um TPM discreto, fica o barramento. É
   o incremento seguinte da fase 13, e a base de custódia que R12-IC-TPM e
   R12-IC-VALOR pedem. Abre o caminho do Secure Boot que a fase 14 deixou
   de fora, mas a recomendação o deixa para depois, como opção do
   operador.
6. **AUD-ANEL, P-HISTORIA, AUD-JUNTO, AUD-FALHA e AUD-CAMPO** — decididas
   a AUD-ANEL, a AUD-JUNTO, a AUD-FALHA e a AUD-CAMPO ([fechadas](#as-decididas-em-30112026)); a P-HISTORIA, **não aprovada**, segue aberta —
   o lote
   rápido: exposição baixa, poucas alternativas cada, e recomendações
   pequenas — as duas primeiras, esperar medindo; a AUD-JUNTO, o padrão
   que o armazém já usa; a AUD-FALHA, deixar como está até o NSF pedir o
   sinal; a AUD-CAMPO, a auditoria do console dizer o que o log diz —;
   com os riscos, o impacto e o plano já escritos, decididas de uma vez.
7. **R13-CONSENT**, com a **ALC-TEMP (DX-1)** — o título da fase 13;
   depende da DT-1. A DX-1 espera um consumidor: o consentimento é ele.
8. **R13-DESFAZER** — fecha a fase 13; depende do R13-CONSENT.
9. **R12-SIMD, R12-CERT, R12-mTLS e R12-PROXY** — fecham os incrementos de
   infraestrutura da fase 12. A R12-CERT é a gestão de certificados que o
   roteiro põe antes do mTLS — "o NTP, a gestão de certificados e o mTLS,
   nessa ordem" ([Roteiro](../README.md#roteiro), fase 12, os incrementos
   de infraestrutura) —, conferida: a gestão das âncoras está feita, e a
   regra das raízes e a revogação pedem a decisão dela, antes da R12-mTLS.
   **R12-QUIC**: a avaliação está feita ([QUIC](QUIC.md)) e recomenda
   adiar — sem consumidor, não há o que decidir agora.
10. **R12-IC-TPM e R12-IC-VALOR**, depois da R13-BOOT; **R12-IC-OUTROS**
    quando houver a necessidade.
11. **Os outros marcos da fase 15**, na ordem do roteiro — R15-REMOTOS,
    R15-PRESENCA, R15-CONTINUIDADE e R15-PACOTES —, a continuidade depois
    do handoff. Cada um pede antes um desenho com as decisões dele, como o
    DN-1, o DN-2, o DN-3 e o handoff pediram.
12. **B5-1 a B5-4** — o B5-1 é o único que não esbarra numa fechada; os
    outros três esbarram no B2, na invariante da identidade, ou na R1 e na
    R6.

## As propostas completas

### M-EXEC

> **Decidida em 30/11/2026** — ver [a fechada](#m-exec-fechada). O texto
> abaixo é o registro da proposta, com as evidências, como estava antes da
> decisão; a recomendação dele não vale no lugar do que o dono aprovou.

**O `exec` e a malha do processo** — a **DE-1** do relatório da
continuidade da fase 15, com a **F6** dentro (um achado do adversário do
AE-1, na pendência #298). A [F4](#f4), do mesmo adversário e sobre o mesmo
`exec`, é [B]: está em [As que o coordenador
executa](#as-que-o-coordenador-executa).

**O problema.** Na troca de imagem, os endpoints do processo continuam
abertos com a identidade do programa que os ofereceu — o nome, o resumo e
o editor da imagem anterior, que a descoberta mostra —; o que esperava
neles passa à imagem nova, que também continua com a janela de nonces do
processo. Cada operação da imagem nova passa pelo gate com o manifesto
dela, no mesmo titular: nenhuma autoridade a mais. Mas a identidade do
endpoint deixa de ser a do programa que roda — e a malha existe para que
quem procura escolha pelo que o programa **é**.

E o que a imagem anterior **mandou** também passa à nova. O
`fabric.status` e o `fabric.cancel` acham a entrega pelo canal de quem
manda — o processo (`kernel/src/malha.rs:892-899` e `:936-957`;
`politica/src/malha.rs:678-754`) —, e o `exec` não muda o canal
(`kernel/src/usuario/mod.rs:1591-1602`): a imagem nova lê o estado e a
resposta — até 512 bytes — das entregas da anterior, e cancela as que
ainda esperam. Zerar a janela de nonces não muda isso: a entrega se acha
pelo canal, e não pelo nonce. As conexões de rede também são do processo
(`kernel/src/rede/conexoes.rs:56-66`) e passam à imagem nova — mas cada
uso delas passa pelo gate com o manifesto novo, e isso fica como está.

E a F6: pelo `stream.status`, a imagem nova vê os fluxos da anterior. Dos
que o `exec` acabou (`o programa mudou`), a lápide — o estado, o motivo do
fim e os bytes de cada sentido —; e, dos que a anterior tinha fechado e a
outra ponta ainda lê, também a outra ponta
(`politica/src/fluxo.rs:549-556` e `:1253-1301`).

**A exposição de hoje.** Baixa. A descoberta só mostra o endpoint — com o
nome, o resumo e o editor da imagem anterior — enquanto a imagem nova
exerceria `fabric.offer` sobre a intenção, pelo manifesto e pelo editor
dela ([MALHA](MALHA.md#o-caminho-de-um-pedido), "O destino ainda
recebe?", MALHA.md:103-107; `kernel/src/autorizacao.rs:3505-3541`;
`kernel/src/fios/mod.rs:3104-3113`): o que se atribui errado é qual de
dois programas, os dois com a intenção, atende. E o programa novo, no
mesmo titular, lê e cancela as entregas do anterior e vê os fluxos dele.

**As evidências.** [MALHA, A identidade de um
programa](MALHA.md#a-identidade-de-um-programa) e [Revogação e
fim](MALHA.md#revogação-e-fim); [SDK, O canal cheio, a morte, a troca de
imagem](SDK.md#o-canal-cheio-a-morte-a-troca-de-imagem) — as designações e
os avisos na fila saem no `exec` (NS17, NS36), e os endpoints ficam —, e
[SDK, Limites conhecidos](SDK.md#limites-conhecidos); o precedente do
[FLUXOS, Os estados](FLUXOS.md#os-estados): a ponta de um fluxo é do
processo e não sobrevive ao `exec` (`o programa mudou`), encerrada dentro
da ordem das gravações, logo depois do ponto sem volta — o trabalho do
AE-1; o caso `malha: o impostor nao alcanca o que e do outro`; e o
`stream.status`, que diz "o estado, o motivo do fim, os bytes de cada
sentido e a outra ponta" ([FLUXOS, Os comandos](FLUXOS.md#os-comandos)).

**As alternativas.** As duas primeiras são as do README.

- (a) Fechar os endpoints no `exec`, como no fim do processo: o que
  esperava neles é anulado (`voided`), e o fecho vai à auditoria com o
  motivo. Com ela, a F6: o fluxo da imagem anterior deixa de ser da nova.
  E, **(minha)**, para ser de fato "como o fim do processo": o que a
  anterior mandou continua — como continua o que manda um processo que
  acaba —, mas a imagem nova não o alcança; o `fabric.status` e o
  `fabric.cancel` dela não acham as entregas da anterior.
- (b) Mudar a identidade deles para a da imagem nova: a descoberta passa a
  mostrar o programa que roda.
- (c) Como hoje, documentado.

**Os riscos.**

- (a): o programa que se troca por outro — ou por si mesmo — perde os
  endpoints e oferece de novo; quem mandou vê `voided`, e manda de novo.
  Com a janela de nonces zerada, a imagem nova pode mandar o que a
  anterior mandou, com o mesmo nonce, e cria outra entrega — em nome dela,
  que é o certo. As entregas da anterior ficam sem quem as consulte ou
  cancele, como as de um processo que acabou.
- (b): quem escolheu pelo resumo antes da troca fala com outro programa
  sem saber; o registro da oferta diz um programa, e o endpoint outro — a
  cadeia de ids da auditoria precisa de um elo novo.
- (c): a atribuição errada continua, e cresce na fase 15, com um endpoint
  visto de outro Duke.

**O impacto.** `kernel/src/malha.rs` e o caminho do `exec` em
`kernel/src/usuario`, que já encerra ali os fluxos da ponta; a janela de
nonces do processo; a entrega resolvida por uma marca da troca, e não
pelo programa — que, numa troca para si mesmo, é o mesmo: o mesmo nome,
resumo e editor (`politica/src/malha.rs:134-139`) —, nem só pelo canal,
no `fabric.status` e no `fabric.cancel`; o fluxo resolvido do mesmo jeito
no `stream.status` (a F6); o registro `fabric.withdraw` com o
motivo; o SDK e a MALHA na documentação. As conexões de rede não mudam.

**A recomendação.** A dada no relatório da continuidade: **o `exec` fecha
os endpoints do processo e o que espera neles, e zera as janelas de
nonces — como o fim do processo —, dentro da v2**; e, com ela, a F6. É
pequena, e bloqueia — fraco — o handoff: **decidir primeiro**. É a (a): o
mesmo ciclo de vida da ponta de um fluxo — um objeto da malha é do
processo **e** da imagem que o criou, e uma troca para o mesmo programa
também é outra imagem —, e a identidade de um endpoint volta a ser sempre
a do programa que roda. A janela zerada é o que separa as entregas das
duas imagens: com a de antes, um nonce da imagem nova,
com o conteúdo de uma entrega da anterior, devolveria o id dela — "o
mesmo nonce com o mesmo conteúdo é o reenvio" —, a mesma confusão de
proveniência. Mas a janela não cobre o que a anterior mandou — a entrega
se acha pelo canal —: a recomendação do relatório não o diz, e este
dossiê acrescenta a parte da (a) que o diz. "Dentro da v2": muda o
comportamento, e nenhum nome do contrato — ver o DS-2, abaixo.

**O plano de validação.** Um caso: o programa oferece, recebe uma entrega
pendente e troca de imagem; o endpoint some da descoberta, a entrega fica
`voided`, o fecho vai à auditoria com o motivo, e a imagem nova oferece de
novo e recebe; o nonce que a anterior usou não devolve o id da entrega
dela; o `fabric.status` e o `fabric.cancel` de uma entrega da anterior
respondem à nova como para uma entrega que não existe, e a entrega segue
para o destino; e o `stream.status` de um fluxo da anterior — a lápide, e
o fechado que a outra ponta ainda lê — responde do mesmo jeito. E o mesmo
caso com a troca para o mesmo programa — o mesmo nome, resumo e editor —,
que só a marca da troca separa. As mutações — o endpoint que sobrevive ao
`exec`, a janela que não zera, a entrega da anterior alcançável pela nova,
o fluxo da anterior visível, a entrega resolvida pelo programa e não pela
marca da troca —, uma de cada vez, reprovam. As duas arquiteturas; a
bancada `cargo xtask sdk`, que não deve mudar.

**O que não espera.** Conferir quais programas da imagem oferecem um
endpoint e trocam de imagem: os dados da decisão.

**As fechadas que ela toca.** A DF-1 — o fluxo é um objeto da malha,
entre dois processos do titular. O DS-1 — o aviso só sinaliza: a troca
larga as designações antes do resto, como hoje. O DS-2: o SDK diz que "os
endpoints persistem, como sempre persistiram" na troca de imagem
(SDK.md:320-326), e o contrato manda que "um nome nunca muda de sentido"
(SDK.md:74-76); fechar os endpoints e tirar da imagem nova o que a
anterior mandou e os fluxos dela muda o que o contrato descreve, e a
decisão é também dizer que isso cabe "dentro da v2". E "o processo como
endpoint" (1.7): os objetos da malha continuam do processo — "É do
processo: só ele o abre, lê o que chega por ele, confirma e o fecha, e ele
some com o processo" (MALHA.md:33-35) —; a (a) acrescenta que acabam
também quando a imagem dele muda.

### DT-1

> **Decidida em 30/11/2026** — ver [a fechada](#dt-1-fechada). O texto
> abaixo é o registro da proposta, com as evidências, como estava antes da
> decisão; a recomendação dele não vale no lugar do que o dono aprovou.

**O Terminal, o servidor de janelas e o teclado da Pessoa.** Inclui o A3
(o ritmo da senha nos contadores) e o A5 (o registro por tecla com o foco
tomado) da pendência #298 — achados do adversário do passo 1 da
continuidade —, e o A4 (a senha no lugar errado). Os rótulos DT-1a a
DT-1e são os das mensagens de commit; o README usa só "DT-1a". Para
conferir cada id antigo: `008faef` (DT-1b, N2a); `dc6a96b` e `d5b4755`
(DT-1c); `4f192e6` (DT-1a, DT-1d); `d0025b0` (DT-1e); `5a9bf69` (o O6 do
ο); `31af5b3` (o X2 e o X3 do ξ); `2b83752` (o A3 e o A4). O "A3" de
`docs/FLUXOS.md` — a espera da ordem das gravações sem fila — é outro
achado, de outra rodada.

**O problema.** O caminho da tecla da Pessoa até o console não tem, para o
kernel, um dono definido. O README pergunta três coisas que nenhuma regra
responde hoje: "quem pode ser 'o Terminal' e 'o servidor' para o kernel,
quem move o teclado da Pessoa, por onde uma credencial entra".

- **Quem é o Terminal e o servidor.** A barra entrega o `ABRIR` a quem
  escuta os nomes `terminal` e `janelas`, e `escutar` não reserva nome
  nenhum nem passa pelo gate. Um processo de outro principal que tome o
  `terminal` com o Terminal fechado, ou o `janelas` com o servidor fora do
  ar — e a barra publica nele o "Sobre" e o Terminal —, recebe o pedido, e
  pode desenhar uma janela que se passa pelo Terminal. Prender-se ao
  pseudo-terminal já é decidido — `terminal.attach`, que só o `sistema`
  enumera —; mas, dentro disso, quem escreve no pseudo-terminal sem a
  marca da árvore digita como a Pessoa (DT-1a), e escolhe a linha que o
  Enter pedido por um agente confirma (o O6 do adversário ο).
- **Quem move o teclado.** Qualquer processo dono de uma superfície, até
  invisível, pede o foco do teclado quando quer (`controlar` com `FOCO`,
  sem gate), e a janela com o foco recebe as teclas — a senha também
  (DT-1b; o N2a). Sem ninguém entrado no console físico, a tecla de uma
  janela que não é de Terminal não chega a ela: é recusada, e cada uma
  vira um registro `keyboard` `DENY_NOT_AUTHENTICATED` na auditoria — com
  o foco tomado no login, a conta e o ritmo da senha (o A5). E o `press` de
  um agente na caixa de fechar do Terminal fecha o console e encerra a
  sessão da Pessoa que está nele — gravado, e não recusado (DT-1e; o X2 do
  adversário ξ).
- **Por onde a credencial entra, e o que ela deixa.** A senha digitada
  adiantado num Terminal entra no histórico do teclado, que só o `sistema`
  lê (DT-1c; o X3 do ξ); a digitada no lugar errado — numa linha que pede
  um comando — ecoa, vai à árvore e ao histórico (o A4); a versão e o
  prazo do campo, e o `revision` da árvore, crescem a cada tecla, também
  da senha (DT-1c; o resto do N3); e os contadores do `system.read` — o
  `scheduled` dos fios do Terminal e do servidor, a linha do teclado em
  `irq.stats`, os despertares, as trocas de contexto e as chamadas de
  sistema — andam tecla a tecla, e o `observador` os lê (o A3). O
  `ui.claim` de um agente arrenda a linha do nome, da senha ou da
  cerimônia por até 300 s, renováveis, e as teclas da Pessoa nela são
  `CONFLICT` (DT-1d); a tecla dela entre a entrada de uma edição da árvore
  e o consumo do Enter também (o resto do achado 2 do adversário do passo
  1).

**A exposição de hoje.** Real. Um processo de outro principal — um
programa que um agente lançou, por exemplo — cria uma superfície, toma o
foco e recebe as teclas da Pessoa — a senha também, com uma Pessoa entrada
no console físico —, e a captura não deixa registro: `superficie`,
`controlar` e `escutar` não passam pelo gate. A senha capturada não abre
nada pelo canal do agente, pela malha nem pelo enlace — o login só existe
no teclado de um console —, mas serve a quem tem um teclado nesta máquina,
e onde mais a Pessoa a repetir. Um agente segura as linhas da Pessoa por
arrendamentos renováveis, e encerra a sessão dela num Terminal; os dois
ficam gravados.

**O que já entrou como [B]** — o passo 1 da continuidade e os achados do ξ
e do ο, sem esperar a decisão: a senha fora da auditoria, do log e dos
relatórios; o servidor de janelas sem a tecla no log (o N2); o
`display.info` sem o `typed` (o N3, em parte); a tecla do console físico
no histórico só quando ele a consome; as cópias da tecla zeradas; o resto
da senha engolido quando a cerimônia acaba no meio dela; o agente que não
edita nem confirma as linhas da Pessoa, também num Terminal, conferido na
entrada e de novo no consumo; o valor de um `set_value` só com o que se
digita; e o Enter de agente só quando pedido, amarrado à conexão.

**As evidências.**

- As fontes: [README, Decisões pendentes](../README.md#decisões-pendentes)
  (a DT-1); [Consoles](../README.md#consoles); [Coordenação](../README.md#coordenação)
  — "Foco ≠ autoridade ≠ arrendamento" e "nenhuma prioridade de um sobre o
  outro"; [Operar por uma pessoa](../README.md#operar-por-uma-pessoa) — "O
  teclado tem dono"; [OPERACAO, A própria senha](OPERACAO.md#a-própria-senha).
- O código: `kernel/src/eventos.rs` — o `escutar`, "que não passa pelo
  gate"; `kernel/src/superficies.rs` — o `controlar` com `FOCO`, que só
  confere o dono da superfície; `kernel/src/usuario/mod.rs` — o `terminal`
  decide `terminal.attach`, e o `escutar`, o `superficie` e o `controlar`
  não passam pelo gate; `kernel/src/barra.rs` — `pressionar_terminal`
  publica no canal `terminal`, ou no `janelas`; `kernel/src/interpretador.rs`
  — `tratar_tecla_de_janela`, que grava o `keyboard` recusado, tecla a
  tecla (o A5).
- Os casos da suíte que já cercam o caminho: `terminal: o agente nao edita
  nem confirma a linha da senha`, `consoles: a senha digitada adiantado nao
  entra no historico`, `terminal: a edicao da arvore que corre com o Enter
  da pessoa nao entra na linha do nome`, `terminal: a tecla da pessoa
  depois do Enter, com a edicao a caminho, nao e CONFLICT`, `terminal: o
  logout diz quem fechou` e `terminal: o Enter de agente que a arvore nao
  pediu e descartado`. E `janelas: sobre o duke pela barra`, que digita uma
  senha inteira com o "Sobre" na frente: as teclas vão ao servidor, que já
  não as grava — é o caminho da captura pelo foco, com um processo do
  próprio sistema.
- As mutações dos consoles e do Terminal: N88 a N105, N126 a N156, N162 a
  N172, e as do AE-5 sobre os consoles, N189 a N208 menos a N196 (no
  README e em [SDK, Mutações](SDK.md#mutações)).
- Da pendência #298, o A3 e o A5 estão acima, com as opções que ela dá —
  abaixo, na 3(c) e na 2(e). O F4 e o F6, do adversário do AE-1, ficam com
  o `exec`: o F4 é [B] ([F4](#f4)), e o F6 vai na [M-EXEC](#m-exec).

**As alternativas**, por pergunta:

1. **O Terminal e o servidor.**
   - (a) **(minha)** Os nomes `terminal` e `janelas` reservados ao
     Terminal e ao servidor de janelas, reconhecidos pela identidade de
     programa que o kernel carregou — o nome do manifesto, o resumo da
     imagem, sem editor de fora ([MALHA, A identidade de um
     programa](MALHA.md#a-identidade-de-um-programa)) — e pelo titular
     `sistema`. O `escutar` de outro nesses nomes é recusado, e gravado;
     quem escreve no pseudo-terminal sem a marca passa a ser só o Terminal
     reconhecido. É um mecanismo: uma regra do kernel sobre quem escuta um
     nome, fora do gate e da política — como a regra da linha da pessoa,
     em que "a decisão do `ui.act` continua a do gate, gravada; a recusa é
     da linha" (README.md:8369-8370) —, e por isso toca duas invariantes
     de 1.7: "toda operação passa pelo Gate" e "a Policy como fonte da
     decisão".
   - (b) **(minha)** Uma permissão nova do vocabulário fechado para
     escutar um nome do sistema, decidida pelo gate — como o
     `terminal.attach` já é para o pseudo-terminal
     (`kernel/src/usuario/mod.rs:895-907`). É autorização: a reserva passa
     pelo gate e pela política, que a enumera papel a papel.
   - (c) **(minha)** Como hoje, com a captura gravada: o `escutar` num
     nome do sistema e o foco tomado vão à auditoria. Só detecção.
2. **O foco.**
   - (a) **(minha, pelo uso de hoje)** O foco muda só pelo clique da
     Pessoa e para a superfície que acaba de abrir, uma vez — dois dos três
     usos que existem: "o kernel passou a dar o foco no aperto do botão", e
     "o servidor agora só pede o foco para a janela que acabou de abrir". O
     terceiro é o Terminal que vem para a frente, com o foco, quando a barra
     o chama — o `ABRIR`, que o leva a `vir_para_a_frente`
     (`programas/src/bin/terminal.rs:390` e `:273-279`), pelo botão da
     barra, pela F3 ou pelo `press` de um agente —; a 2(a) o tira (ver o
     risco dela, e a 2(f)).
   - (b) **(minha)** O foco não sai de um console enquanto a linha dele
     pede uma credencial — o nome, as senhas, a cerimônia.
   - (c) O servidor reconhecido decide o foco de todas as janelas — o
     desenho do servidor no README, "o servidor decide janelas, decoração,
     foco e roteamento" —; o pedido de outro dono vira pedido a ele.
   - (d) **(minha)** Uma sequência de atenção segura: uma tecla que só o
     kernel trata e que leva a Pessoa ao console de verdade — a prática do
     Ctrl+Alt+Del —; e, enquanto o console está por cima depois dela,
     nenhuma janela ganha o foco ao abrir.
   - (e) O A5, pelas opções da pendência: dobrado na DT-1b — com o foco
     que não sai da linha do login (2b), a tecla vai ao console, e não
     vira registro, quando o foco está no console ao começar o login —;
     ou, parcial, um limitador de ritmo dos registros `keyboard`
     recusados.
   - (f) **(sugestão do revisor, para o dono considerar)** O foco na
     abertura — a segunda metade da 2(a) — só para quem tem a permissão da
     1(b): a janela de outro principal só ganha o foco pelo clique da
     Pessoa. E, **(minha)**, o pedido de quem tem a permissão da 1(b) fora
     da abertura vale quando a barra o chamou pela Pessoa — o botão ou a
     F3 —, uma vez: o Terminal que a barra chama vem para a frente com o
     foco, e o `press` de um agente o traz sem ele.
3. **As linhas da Pessoa, e o que a tecla deixa.**
   - (a) As linhas de credencial são da Pessoa: o `ui.claim` de um agente
     nelas, e o `press` dele na caixa de fechar de um Terminal com alguém
     entrado, recusados; e a tecla de um Terminal coordenada — e escrita no
     histórico — onde o console a consome, como a do físico — o README:
     "desenho da mesma família".
     Muda a regra "nenhuma prioridade de um sobre o outro", só nessas
     linhas.
   - (b) Como hoje: o arrendamento do agente vale contra a Pessoa, o
     `press` fica gravado, e a coordenação fica na janela.
   - (c) Os contadores — o A3 —, pelas opções da pendência: manter, e
     documentado; agregar ou omitir — os `scheduled` dos fios do Terminal
     e do servidor e a linha do teclado em `irq.stats` somados por janela
     de tempo, ou fora dos relatórios —; restringi-los ao `sistema`; ou
     dobrá-los na DT-1c, com a versão do campo e o `revision`. O README:
     "muda o que esses relatórios prometem, ou a quem".
   - (d) **(minha)** Numa linha de credencial, a versão e o prazo do campo
     e o `revision` da árvore só andam no Enter.

**Os riscos.**

- 1(a) prende o Terminal e o servidor à imagem: um Terminal selado por um
  editor de fora não pode ser "o Terminal". E o servidor que cai precisa de
  quem o lance de novo: hoje, sem ele, a barra publica no nome livre.
- 1(b) cresce o vocabulário fechado da política e põe no gate uma chamada
  que hoje é só mecanismo — rara, e barata —, com uma permissão a mais em
  todo papel que serve janelas.
- 1(c) não fecha nada: a senha continua capturada, agora com registro.
- 2(a) muda o caminho do foco de uma janela que não acaba de abrir; um
  programa que hoje o pede a qualquer hora deixa de recebê-lo. E tira o
  terceiro uso: o Terminal que a barra chama vem para a frente sem o
  foco, e a Pessoa clica justamente na janela em que digita credenciais —
  e o clique é o caminho da janela que imita —, a menos que a 2(f) valha
  também para ele, como a parte minha dela propõe.
- 2(b) é uma regra nova no roteamento da tecla, e só segura o foco
  depois que a linha pede a credencial: uma janela falsa aberta antes da
  linha da senha ainda engana a Pessoa — mesmo com a 1(a) ou a 1(b): a
  reserva dos nomes não impede uma janela que se passa pelo Terminal, e a
  2(a) dá o foco à que acaba de abrir. Só a 2(d) fecha as duas, para quem
  a aperta, segurando o foco no console (ou com a 2(f)).
- 2(c) põe um protocolo novo entre cada programa e o servidor: o foco de
  uma superfície que não é dele.
- 2(d): a tecla já chega ao kernel pelos três caminhos — o PS/2, o
  `virtio-input` e o USB entregam a `teclado::evento`
  (`kernel/src/teclado.rs:310`) —, e as teclas de função já vão ao
  console com o foco numa janela (o roteamento: `:322-328`, antes da
  conferência do foco, em `:342-348`), onde passam pelo gate como
  `ui.act`, com a sessão do console, e são recusadas sem ninguém entrado
  (`kernel/src/interpretador.rs:936-946` e `:1180-1194`). A sequência age
  antes do login e fora do gate, como o clique fora das janelas, que já
  devolve o foco ao kernel (`kernel/src/ponteiro.rs:173-184`): é esse o
  precedente dela. O custo é o console de verdade mostrado por cima de
  qualquer janela, uma tela que o kernel desenha, e o foco seguro nele
  enquanto ele está por cima — senão, sem a 2(f), quem perdeu o foco é
  avisado (`FOCO_PERDIDO`, `kernel/src/superficies.rs:601-627`) e abre
  outra janela na hora, que o toma antes do "senha⏎", com a linha que
  ainda não pede credencial. E ela só protege quem a aperta antes de
  digitar: é um hábito. **(minha)** Exigi-la antes
  de cada credencial, como o "Ctrl+Alt+Del para entrar", tira o hábito do
  caminho, mas muda o login de todo console e as bancadas com a pessoa no
  teclado.
- 2(e): o limitador de ritmo só espaça os registros — a conta, e parte do
  ritmo, continuam na auditoria.
- 2(f): os programas que pedem o foco ao abrir a janela — o `conversa` e o
  `formulario` (`programas/src/bin/conversa.rs:318`,
  `programas/src/bin/formulario.rs:111`) — deixam de recebê-lo, e a
  Pessoa clica; e a permissão da 1(b) passa a valer duas coisas: escutar
  um nome do sistema e ganhar o foco ao abrir. O foco na abertura passa a
  ser decidido pelo gate, e cada janela que abre com o foco vira uma
  decisão gravada — "toda decisão é gravada" (README.md:5040). Fecha a
  janela de outro principal que abre logo antes de uma pergunta, e não a
  que imita: nesta, a Pessoa ainda clica. A parte minha — o Terminal que a
  barra chama pela Pessoa — pede que o kernel saiba quem apertou a barra,
  e tira do `press` de um agente o poder, que ele tem hoje, de levar o
  teclado da Pessoa ao Terminal dela.
- 3(a) muda a coordenação: a Pessoa passa a ter prioridade sobre o agente
  nas linhas de credencial. No resto, a regra fica.
- 3(c): agregar ou omitir muda o que o `observador` lê, e os casos e as
  bancadas que contam o `scheduled` e o `irq.stats` mudam junto;
  restringir ao `sistema` tira dele o relatório inteiro.
- 3(d) abre uma exceção na regra da coordenação — a versão "só sobe com
  uma mudança que valeu" (README.md:8672-8673) —: numa linha de
  credencial, a tecla muda o campo e a versão só sobe no Enter. Os
  agentes já não editam essas linhas, e a exceção vale só nelas.

**O impacto.** O kernel: `eventos.rs` (os nomes), `superficies.rs` (o
foco; na 2(f), o foco na abertura decidido pelo gate; na 2(d), o foco
seguro no console), `barra.rs` (na parte minha da 2(f), quem apertou),
`teclado.rs` (o histórico; na 2(d), a sequência, tratada antes do foco),
`interpretador.rs` e `coordenacao.rs` (as linhas e o arrendamento),
`ui.rs` e, na 2(d), o console por cima das janelas, e os relatórios em
`agent/commands.rs`; os programas `terminal` e `janelas`, e, na 2(f), os
que pedem o foco ao abrir; a política, na 1(b) e na 2(f); o
`cargo xtask invariantes`, os nomes reservados; e a
documentação dos [Consoles](../README.md#consoles), da
[Coordenação](../README.md#coordenação), de [Operar por uma
pessoa](../README.md#operar-por-uma-pessoa), do
[OPERACAO](OPERACAO.md#a-própria-senha) e do
[PAREAMENTO](PAREAMENTO.md#os-comandos). Uma recusa nova do `escutar` num
nome reservado é comportamento, e não um nome do contrato v2: conferir
contra a regra do DS-2 ([SDK, O contrato v2](SDK.md#o-contrato-v2-ds-2)).

**A recomendação.** Aprovar um princípio — **o caminho da Pessoa** —, de
que os itens da DT-1 saem como [B]. O dono decide parte a parte; cada uma
fecha o que a tabela diz, e só isso:

| O caminho de captura | O que o fecha |
|---|---|
| o nome `terminal` ou `janelas` tomado por outro principal, que recebe o `ABRIR` da barra | a 1(a) ou a 1(b) |
| o foco pedido a qualquer hora — `controlar` com `FOCO` —, também no meio de uma credencial (a DT-1b, o N2a) | a 2(a) com a 2(b) |
| a janela que abre logo antes de uma pergunta à Pessoa e ganha o foco na abertura. Com alguém entrado no console físico, a tecla vai a ela (`kernel/src/interpretador.rs:1069-1080`): o "senha⏎" que a Pessoa digita para o console, e a senha atual depois. Sem ninguém entrado, com o foco nela ao começar o login, as teclas do login, um registro cada uma (o A5) | a 2(f), para a janela de outro principal; a 2(d), para quem a aperta, segurando o foco no console (ou com a 2(f)) |
| a janela que se passa pelo Terminal, pela linha do login ou por uma pergunta, sem escutar nome nenhum: a Pessoa clica nela, e ela ganha o foco pelo clique | só a 2(d), para quem a aperta, segurando o foco no console (ou com a 2(f)) |
| o agente nas linhas de credencial — o `ui.claim`, o `press` na caixa de fechar (a DT-1d, a DT-1e) | a 3(a) |
| o histórico do teclado com a senha digitada adiantado num Terminal (a DT-1c, o X3) | a 3(a) |
| o rastro da tecla — a versão, o prazo e o `revision` (a DT-1c); os contadores (o A3) | a 3(d) e a 3(c) |

Nenhuma delas faz do aceite do handoff (a DH-2) ou da confirmação do
consentimento (o R13-CONSENT) uma pergunta que nenhum processo imita: eles
não são linhas de credencial — a 2(b) e a 3(a) não os cobrem —, e o
aceite da DH-2(a) é pedido por um programa, numa janela. A 2(f) tira
deles a janela de outro principal que toma o foco ao abrir — e tira do
próprio pedido o foco na abertura, para que ele não o tome enquanto a
Pessoa digita noutra janela —; a imitação continua. Só uma pergunta feita
no console de verdade, depois da sequência da 2(d), não se imita, e ela
pede ao kernel o que a DH-2(a) não pede: isso é da DH-2 e do R13-CONSENT
decidir.

Este dossiê recomenda:

1. **os nomes**: o Terminal e o servidor de janelas são os únicos que
   escutam `terminal` e `janelas`. O dono decide se a reserva é mecanismo
   — a 1(a), uma regra do kernel fora do gate — ou autorização — a 1(b),
   uma permissão que a política enumera. Este dossiê recomenda a
   **1(b)**: ela não abre exceção em "toda operação passa pelo Gate" nem
   em "a Policy como fonte da decisão", e segue o precedente do
   `terminal.attach`; o preço é uma permissão a mais no vocabulário. Pela
   1(b), a DT-1a e o O6 ficam com o `terminal.attach`: só quem a política e
   o manifesto deixam tem o pseudo-terminal — em 7564758, o `terminal`
   (`programas/src/bin/terminal.rs:70`) e o `pseudo` da suíte
   (`programas/src/bin/pseudo.rs:24`);
2. **o foco**: muda pelo clique da Pessoa e para a janela que acaba de
   abrir (2a) — na abertura, só a de quem tem a permissão da 1(b), e,
   fora dela, o Terminal que a barra chama pela Pessoa (2f, com a parte
   minha: senão o Terminal vem sem o foco, e a Pessoa o escolhe pelo
   clique, que é o caminho da janela que imita) —, e não sai de uma linha
   que pede credencial (2b): o que dobra o A5 quando o foco está no
   console ao começar o login (2e);
3. **a sequência de atenção, já** (2d), com o foco seguro no console
   enquanto ele está por cima: é a única que fecha a janela que imita, e a
   que leva a Pessoa ao console de verdade antes de uma credencial,
   qualquer que seja a janela com o foco. O custo é o console mostrado por
   cima das janelas: a tecla já chega ao kernel, e o clique fora das
   janelas já devolve o foco ao kernel, fora do gate — o precedente dela
   (ver os riscos);
4. **as linhas de credencial são da Pessoa** (3a): o `ui.claim` e o
   `press` de um agente nelas — e na caixa de fechar de um Terminal com
   alguém entrado — são recusados e gravados, e a tecla do Terminal é
   coordenada, e entra no histórico, onde o console a consome;
5. **o rastro**: a tecla de uma credencial não deixa rastro fora do
   console — nem na versão e no prazo do campo, nem no `revision` da
   árvore (3d) —, e os contadores do `system.read` deixam de andar tecla a
   tecla: agregados, somados por janela de tempo (3c).

**O que fica aberto, com a recomendação inteira:** quem digita uma
credencial numa janela que imita o console, sem apertar antes a
sequência — a 2(d) protege quem a aperta —; o aceite e a confirmação,
como acima; e, como resíduo aceito, a senha digitada no lugar errado (o
A4): numa linha de comando, nada distingue uma senha de um comando.

**Sem a 2(d) agora** — se o dono a deixar para depois —, fica também a
janela que abre logo antes de uma pergunta à Pessoa, ou que a imita;
fecha com a 2(d). Com a 2(f), a que abre logo antes só pode ser do
próprio `sistema`, e a que imita continua. **Sem a 2(f)**, a janela de
outro principal que abre logo antes de uma pergunta ganha o foco, e
recebe o que a Pessoa digita sem apertar antes a sequência — o caso mais
à mão: uma superfície invisível, aberta na hora certa —; e, se a 2(d) não
segurar o foco no console, também o que ela digita depois da sequência:
quem perdeu o foco é avisado (`FOCO_PERDIDO`) e abre outra na hora. E,
com a 2(a), o Terminal que a barra chama vem para a frente sem o foco.

**O plano de validação.**

- Um caso por caminho de captura — antes, para medir a exposição; depois,
  com a decisão: o processo de um agente que escuta `terminal` com o
  Terminal fechado; o que escuta `janelas` com o servidor fora; o dono de
  uma superfície invisível que pede o foco no meio da senha do login, da
  `senha` e da cerimônia; a janela de outro principal que abre logo antes
  do `senha⏎`, com a Pessoa entrada no console físico, e a que tem o foco
  quando o login começa, sem ninguém entrado; a janela que imita o
  Terminal, clicada, e a sequência que leva a Pessoa ao console de
  verdade, também com uma janela por cima, e com a que perdeu o foco
  abrindo outra na hora, ou em laço; o Terminal que a barra chama — pela
  Pessoa, com o foco; pelo `press` de um agente, sem ele —; a senha
  adiantada num Terminal; o `ui.claim` de um agente na linha do nome; o
  `press` dele na caixa de fechar com a Pessoa entrada; os contadores que
  o `observador` lê, com uma senha digitada.
- As bancadas com a pessoa no teclado — `cargo xtask senha` e a do
  pareamento —, nas duas arquiteturas, em depuração e em release.
- Uma mutação por regra, uma de cada vez e restaurada: o nome reservado
  aceito; o foco dado no meio da credencial; o foco na abertura dado a
  quem não tem a permissão; o foco dado ao Terminal pelo `press` de um
  agente na barra; a sequência que não devolve o foco ao console, ou que
  chega à janela; a sequência que deixa uma janela aberta depois dela
  tomar o foco; o histórico escrito na chegada; o
  `ui.claim` aceito; o `press` aceito; o contador por tecla; a versão que
  anda por tecla na linha de credencial.
- Um agente adversário com uma tarefa só: capturar a senha da Pessoa por
  qualquer caminho, também pela janela que abre antes e pela que imita
  ([1.5](../CLAUDE.md#15-segurança-o-agente-adversário)).
- A CI completa, verde no último commit.

**O que não espera.** Os casos que reproduzem cada caminho de captura —
também a janela que abre logo antes e a que imita —, sem mudar o
comportamento: são os dados da decisão.

**As fechadas que ela toca.** O B3: um evento de hardware não é
autoridade — a tecla é evento; quem age é a sessão. A sequência da 2(d)
também: leva a Pessoa ao console, fora do gate, como o clique fora das
janelas, e não autoriza nada. O B4: a troca da própria senha é do
console. E duas invariantes de 1.7, pela pergunta 1: "toda operação passa
pelo Gate" e "a Policy como fonte da decisão". A 1(a) é uma regra do
kernel sobre quem escuta um nome, fora do gate e da política; a 1(b) põe
a mesma reserva no gate — e, com a 2(f), também o foco na abertura. O
foco (2), menos a 2(f), segue regras que já existem fora do gate — "foco
≠ autoridade" — e diz para onde a tecla vai; e a 3(a) recusa, fora
do gate, o `ui.claim` e o `press` de um agente nessas linhas, como a
regra da linha da pessoa recusa a edição — uma restrição depois do gate,
e não uma autorização.

### COTA-SOMA

> **Decidida em 30/11/2026** — ver [a fechada](#cota-soma-fechada). O texto
> abaixo é o registro da proposta, com as evidências, como estava antes da
> decisão; a recomendação dele não vale no lugar do que o dono aprovou.

**A soma das cotas de processos e a cota por sessão** — o que a decisão
14.1 não fecha.

**O problema.** A tabela de fios é uma só, para os fios do kernel e os
processos de todos: 95 vagas (`MAX_FIOS`), 88 livres na suíte com 4
núcleos — o fio `energia`, que nasce no boot desde a correção (1), toma
uma. A cota de processos protege um titular dos outros — desde a 14.1
e a alternativa 1 do A1, os vivos, os que nascem, os zumbis e os mortos
ainda não recolhidos de um titular ocupam no máximo a cota dele —, mas não
protege a tabela:

- vários titulares, cada um dentro da cota, a enchem: onze de cota 8
  ocupam as 88 vagas, e numa máquina em uso, com os serviços e os
  programas do boot no ar, bastam menos;
- a cota é por sessão, e não por identidade: a mesma chave de agente nas 8
  sessões cifradas — as quatro portas do `virtio-console` e as quatro
  vagas do TCP — soma 8 cotas; e uma pessoa ganha uma cota nova a cada
  login, com os processos do login anterior ainda vivos
  (README.md:5414-5415).

Quanto disso uma identidade sozinha alcança depende dos núcleos. A cota
do `operador`, na imagem, é 8 (`politica/src/lib.rs:399`); a do
`administrador` não entra na conta: ele é um teto, que não se exerce
(`kernel/src/autorizacao.rs:1012-1020`). 8 sessões da mesma chave de
operador dão 64 vagas, e com 4 núcleos sobram 88 — a chave sozinha não
enche a tabela.
Cada núcleo ligado além do primeiro toma uma vaga para o ocioso dele, e
as 95 vagas descem até as 32 de trabalho com os 64 núcleos ligados
(README.md:8754-8759): numa máquina com muitos núcleos, ou em uso, a
mesma chave enche sozinha. E quem enche sozinho em qualquer máquina é a
pessoa que entra muitas vezes — uma cota nova a cada login.

Com a tabela cheia, não nasce fio nenhum, de ninguém: outro titular não
lança programa, o Terminal não abre, a cerimônia de pareamento não
começa. O `system.reboot` não depende mais dela: o fio `energia` nasce no
boot, parado, e o pedido só o acorda — a correção (1), no `ee4ea45`;
antes, ele falhava depois de o pedido ir ao journal.

**A exposição de hoje.** Real, pela leitura, sem reprodução:
disponibilidade. Uma pessoa que entra muitas vezes, em qualquer máquina;
uma chave de agente nas 8 sessões, numa máquina com muitos núcleos ou em
uso; ou alguns titulares juntos — param a criação de fios da máquina.
Volta pelo `process.terminate` — do `sistema`, ou do administrador com a
prova —, ou pelo corte de energia.

**As evidências.** [README, Decisões
pendentes](../README.md#decisões-pendentes) — o item e os dois antes dele;
[Coordenação](../README.md#coordenação) — "A cota de processos", "O zumbi
na cota" e "Os mortos na cota"; a medida da 14.1: com a cota em 2, o
`colhedor` e 88 zumbis tomaram as 89 vagas livres, e daí em diante não
nascia fio nenhum, nem o `energia` (antes da correção (1)); os casos `zumbis: o morto conta na cota
ate o recolhimento`, `zumbis: os fios do kernel nao contam na cota` e
`zumbis: a recusa grava os mortos acima da cota`; e [as mutações MC1 a
MC9](../README.md#as-mutações-da-conta-de-vagas-alternativa-1).

**As alternativas.** As três primeiras são as do README, e "a soma das
cotas de titulares diferentes nenhuma das três fecha sozinha":

- (a) contar a cota pela identidade — a chave do agente, a pessoa —, e não
  pela sessão: fecha a soma das sessões da mesma chave e a dos logins da
  mesma pessoa;
- (b) encerrar os processos com a sessão: fecha a dos logins. Vale para a
  pessoa: os programas de uma sessão de pessoa que acabou já não pedem
  nada — "os programas da pessoa que saiu não pedem mais nada"
  ([MALHA](MALHA.md#revogação-e-fim)) —, e hoje só ocupam a vaga. Para um
  agente, não: o processo que ele lançou continua o agente depois que a
  conexão cai — "a autoridade é da chave" (README.md:4472-4477; o caso
  `canal tcp: o processo sem a conexao e a revogacao`,
  `kernel/src/testes.rs:40318`) —, e o gate procura o papel pela chave
  (`kernel/src/autorizacao.rs:1480-1490` e `:3429-3473`);
- (c) reservar vagas aos fios do kernel — a alternativa (2) da decisão do
  A1, que segue aberta aqui: salva a cerimônia e o coletor — o `energia`
  já nasce no boot —, e não o programa de outro titular nem o Terminal,
  que é um processo;
- (d) **(minha)** uma reserva também para o titular `sistema` — o servidor
  de janelas e o Terminal —, além da dos fios do kernel;
- (e) aceitar, como está.

**Os riscos.**

- (a): quem usa várias sessões da mesma chave em paralelo passa a dividir
  uma cota; a pessoa no console físico e num Terminal também. A conta
  continua sob a trava do escalonador, no lugar da de hoje
  (`Escalonador::processos_de`).
- (b): muda o ciclo de vida do processo — o programa que a pessoa lançou
  morre no `logout`. Para um agente, mudaria o que a autoridade é: hoje o
  processo dele continua o agente sem a conexão; encerrá-lo com a sessão o
  prenderia à conexão viva — a mutação que o caso `canal tcp: o processo
  sem a conexao e a revogacao` reprova. Para um agente, a (b) não se aplica
  sem outra decisão.
- (c) e (d): menos vagas para os processos; o tamanho da reserva é uma
  escolha a medir.
- Nenhuma fecha a soma de titulares diferentes. Com (a) e (c), o resíduo é
  o de muitos titulares registrados, cada um dentro da cota — e o registro
  de cada um é uma operação administrativa com prova.

**O impacto.** `kernel/src/fios` (a conta e a reserva); o sentido da linha
`processos <papel> <n>` da política, sem mudar a gramática; a
documentação da Coordenação e das Decisões pendentes; os casos `zumbis:` e
`recolhimento:`; uma campanha de mutações.

**A recomendação.** (a) + (c). A (b), só para a pessoa, e só se a medida,
depois delas, mostrar processos de sessões acabadas segurando a cota de
quem entra de novo; a (d), se mostrar o Terminal sem vaga com (a) e (c).

**O plano de validação.** Primeiro, um caso que reproduz o esgotamento de
hoje — a pessoa que entra muitas vezes; a mesma chave nas 8 sessões, com
mais núcleos; vários titulares —, para medir.
Depois, o mesmo caso com a decisão: a reserva intacta, o `system.reboot`,
o Terminal e a cerimônia de pé. As rajadas de `fork` de várias sessões ao
mesmo tempo, nas duas arquiteturas. As mutações, uma de cada vez: a conta
por sessão de volta, a reserva ignorada, a reserva contada na cota. A CI
completa.

**O que não espera** — as correções [B] que o README já separou, com a
numeração dele, cada uma com os seus testes. A (1), a (3), a (4) e a (5)
estão **feitas**, no `ee4ea45`, com o [A1-4](#a1-4); e o adversário
delas achou a mesma janela da (3) no `user.run` que um processo pede pela
interface nativa — o processo isolado ou encerrado entre o gate e o
nascimento ganhava um processo livre —, fechada no `6cea470`, com o
nascimento do `fork` refazendo as perguntas do gate dele e as recusas de
quem pede um processo dizendo o processo:

- a (1): o fio `energia` criado no boot, parado, como o do botão;
- a (3): a contenção conferida de novo no nascimento, antes de o filho
  rodar — um `process.isolate` no meio deixa nascer um filho livre;
- a (4): o `process.terminate` de um processo que ainda nasce leva a marca
  ao fio definitivo, sob a mesma trava, e a desconta quando a vaga volta
  por falta de pilha;
- a (5): a recusa da cota num `fork` grava o processo que bifurcou;
- e a mitigação (3) da decisão do A1, que não exclui a alternativa
  adotada, entrou depois, no lote B do #448: o nascimento que não acha
  vaga, havendo morto por recolher, chama o coletor — e, pela mesma razão,
  a recusa da cota com mortos do titular por recolher, na conta do gate e
  na do nascimento —, e quem não nasceu não o espera: ele recolhe na volta
  seguinte, sem esperar o tique, quando ganha a vez (*O chamado do
  coletor*, em [Coordenação](../README.md#coordenação);
  `kernel/src/fios/mod.rs`, `COLETOR_CHAMADO`). O lote B2 acrescentou o
  caso que prova o cutucão no núcleo em que o coletor dorme, e o coletor
  passou a olhar a marca antes de dormir: o chamado que chega durante a
  passada também não espera o tique. O lote B3 pôs a pergunta dentro da
  janela mascarada do sono (`fios::descansar_ate_a_interrupcao_se`): o
  cutucão do chamado que chega entre a pergunta e o sono acorda o sono na
  hora (o item 7 do adversário do lote B2). O lote B4 tirou o `nomem` da
  máscara do ARM: o compilador também não pode tirar a pergunta de dentro
  da janela — o de hoje não a tirava, e a desmontagem do kernel em release,
  antes e depois, é a evidência (o item 3 do adversário do lote B3). A
  pergunta da cota sem efeito,
  `ocupacao_na_cota`, ficou separada da do gate, que chama o coletor. Não
  ajuda com o coletor
  sem a vez, nem com o que esta decisão pergunta: a tabela cheia de vivos
  — de vários titulares, ou da mesma identidade em várias sessões — não
  tem morto por recolher, e o chamado nem acontece.

**As fechadas que ela toca.** A 14.1 (alternativa A, 7/11/2026) e a
alternativa 1 do A1 (8/11/2026): a cota conta os zumbis e os mortos até o
recolhimento. Que só o coletor recolhe é o que está feito, e não uma
decisão fechada: as outras alternativas do A1 ficaram registradas,
"nenhuma descartada" (README.md:5236-5246) — a (4), investigada, não
entrou: traria de volta, pelo `fork`, o defeito do AE-1 —; e a reserva de
vagas aos fios do kernel, uma das três da 14.1 e a (2) do A1, segue aberta
(README.md:8743-8746): recomendá-la, a (c) daqui, não reabre a 14.1. A
autoridade de um processo de agente é da chave (a (b), acima).

### R15-HANDOFF

> **Decidida em 30/11/2026** — ver [a fechada](#r15-handoff-fechada). O
> texto abaixo é o registro da proposta, com as evidências, como estava antes
> da decisão; a recomendação dele não vale no lugar do que o dono aprovou.

**O próximo marco da fase 15: o handoff** — as três decisões do marco,
do relatório da continuidade: a **DH-1** (o que é o handoff), a **DH-2**
(quem recebe no destino) e a **DH-3** (para onde continuar). O **DN-4** —
o handoff como o próximo marco — é [B], pela 5.1 e pela 5.2: o roteiro já
o põe primeiro (ver o [DN-4](#dn-4), em As que o coordenador executa).

**O problema.** O roteiro: "O handoff, os recursos remotos, a presença, a
continuidade e os pacotes são os marcos seguintes, e cada um pede uma
decisão própria antes" (README.md:12840-12842). O handoff — passar uma
atividade de um Duke a outro da mesma Pessoa — pede três respostas antes
da primeira linha: o que viaja, e quem solta (DH-1); quem recebe do outro
lado (DH-2); e como a Pessoa diz para onde (DH-3). Hoje, entre dois Dukes
da Pessoa, há a entrega pelo enlace e o fluxo, cada passo pelo gate de
cada lado, e nada que leve uma atividade. As fontes não definem o handoff
além do nome.

**A exposição de hoje.** Nenhuma: não há handoff.

**As evidências.** O [Roteiro](../README.md#roteiro), fase 15; o que fica
de fora na [MALHA](MALHA.md#o-que-fica-de-fora) — "os próximos marcos,
cada um com uma decisão própria antes" —, nos
[FLUXOS](FLUXOS.md#o-que-fica-de-fora) — o handoff e a continuidade; a
retomada, a migração e a recuperação —, no
[ENLACE](ENLACE.md#o-que-fica-de-fora) e no
[PAREAMENTO](PAREAMENTO.md#o-que-fica-de-fora); e o [SDK, O que não
existe](SDK.md#o-que-não-existe). O que existe, e o handoff usaria: o
fluxo entre dois Dukes da Pessoa ([FLUXOS, Entre dois
Dukes](FLUXOS.md#entre-dois-dukes)); a relação que a Pessoa cria no
pareamento, com o nome que ela dá ([PAREAMENTO](PAREAMENTO.md#a-decisão-dn-1-opção-a));
o laço do SDK, que espera a malha, os fluxos e a janela num lugar só; e o
canal de eventos, que já separa a tecla e o ponteiro da máquina (`TECLA`,
`PONTEIRO`) da ação da árvore (`ACAO`, com quem pediu). E as dependências:
a [M-EXEC](#m-exec) (DE-1), o endpoint que muda de programa no `exec` —
fraca —; e a [DT-1](#dt-1), o caminho da Pessoa.

**As alternativas.**

- **DH-1 — o que é o handoff.** (a) Um protocolo de programas sobre a
  malha: o programa da origem manda o estado ao do destino, por um fluxo;
  só o estado viaja — nenhuma sessão, chave, arrendamento ou decisão —; e,
  na dúvida, a origem não solta. (b) **(minha)** Um objeto do kernel que
  leva um endpoint ou uma sessão de um Duke ao outro — esbarra em "nenhuma
  identidade migrada" se levar a sessão. (c) Nada.
- **DH-2 — quem recebe no destino.** (a) O acolhedor da Pessoa: um
  programa dela no destino, que oferece a intenção do handoff; o aceite só
  pela entrada dela; o kernel não lança nada por pedido remoto. (b)
  **(minha)** O kernel do destino lança o programa que a origem pede — um
  pedido remoto que lança código: uma autoridade que a malha não tem. (c)
  **(minha)** O programa que estiver no ar aceita sozinho — o fluxo viraria
  autoridade.
- **DH-3 — para onde continuar.** (a) O nome que a Pessoa deu no
  pareamento — o `dispositivo:<nome>` do espaço dela —; nenhuma lista
  neste marco. (b) **(minha)** Uma lista dos Dukes dela ao alcance — pede
  a presença ([R15-PRESENCA](#r15-presenca)), e esbarra na D7 se descobrir.

**Os riscos.**

- DH-1(a): "na dúvida, a origem não solta" deixa a atividade nos dois
  lados até a confirmação: o protocolo tem de aguentar a duplicata, e o
  destino lê o estado como entrada não confiável — "os bytes são entrada
  não confiável para quem os lê". O que o estado carrega é do programa:
  nada nele é autoridade do Duke, e nenhuma chave do kernel sai.
- DH-2(a): o handoff só termina com a Pessoa diante do destino, e o
  acolhedor tem de estar no ar — lançado por ela. O aceite "só pela entrada
  dela" vale o que vale o caminho da Pessoa: sem a DT-1, outra janela
  imita o pedido de aceite, ou toma o foco dele. Com a recomendação da
  DT-1, o foco não se pede a qualquer hora, e a janela de outro principal
  não o ganha ao abrir — nem o próprio acolhedor, que não toma o foco
  enquanto a Pessoa digita noutra janela (a 2(f)) —; mas o aceite não é
  uma linha de credencial — a 2(b) e a 3(a) não o cobrem —, e uma janela
  que imita o pedido continua possível. Só um aceite pedido no console de
  verdade, depois da sequência da 2(d), não se imita, e ele pede ao kernel
  o que a DH-2(a) não pede: a DH-2 decide se pede o aceite assim, ou se
  fica com a imitação como resíduo escrito.
- DH-3(a): a Pessoa escolhe pelo nome, sem lista; quem tem muitos
  dispositivos lembra os nomes. É o que a D7 permite.

**O impacto.** Os programas: o protocolo, o acolhedor e um exemplo, no
SDK. A política: a intenção do handoff enumerada nos papéis, e o
`fabric.remote` sobre os dispositivos. O kernel: nada de novo nas três (a)
— é o ponto delas. A documentação: um `docs/` do marco, como o FLUXOS e o
SDK. As bancadas de dois Dukes, nas duas arquiteturas e cruzadas.

**A recomendação.** As dadas no relatório da continuidade:

- **DH-1: um protocolo de programas sobre a malha; só o estado viaja; na
  dúvida, a origem não solta**;
- **DH-2: o acolhedor da Pessoa; o aceite só pela entrada dela; o kernel
  não lança nada por pedido remoto**;
- **DH-3: o nome que a Pessoa deu no pareamento; nenhuma lista neste
  marco**.

Depois da DE-1, e da DT-1: o aceite pela entrada da Pessoa pede o caminho
dela — e o que a DT-1 não fecha no aceite, a imitação, a DH-2 decide (ver
os riscos).

**O plano de validação.** Dois Dukes pareados — as bancadas do enlace, do
pareamento e do SDK —, nas duas arquiteturas e nos pares cruzados: a
atividade passa de A a B, a Pessoa aceita em B pelo teclado de B, e A só
solta depois da confirmação. E as recusas: a Pessoa não aceita, e A fica
com a atividade; a ligação cai no meio, e A fica com ela; a relação
esquecida ou revogada no meio; o papel dela sem `fabric.remote`; o
programa de outro titular que tenta receber; o pedido remoto de lançar,
recusado. A auditoria dos dois lados, cada passo pelo gate. As mutações —
a origem que solta antes da confirmação, o aceite por uma `ACAO` da árvore
em vez da entrada da Pessoa, o kernel que lança por pedido remoto —, uma
de cada vez. O adversário: tomar a atividade, aceitar no lugar da Pessoa,
repetir um handoff. A CI completa.

**O que não espera.** Nada de código: o desenho depende das três. A
bancada `cargo xtask sdk` já mede o caminho por onde o estado iria, com os
fluxos entre dois Dukes.

**As fechadas que ela toca.** Nenhuma identidade migrada: a sessão não
viaja, e cada Duke continua ele mesmo (D1, D2). A autoridade remota é a
composição Pessoa ∩ relação ∩ `remoto`, no destino (D4, DF-5). Sem
armazenamento-e-envio (D5): os dois de pé. Sem descoberta (D7): o nome do
pareamento (D8). O fluxo é o transporte, e não autoridade (DF-1 a DF-6); o
aviso só sinaliza (DS-1).

### R13-BOOT

> **Decidida em 30/11/2026** — ver [a fechada](#r13-boot-fechada). O texto
> abaixo é o registro da proposta, com as evidências, como estava antes da
> decisão; a recomendação dele não vale no lugar do que o dono aprovou.

**A cadeia de boot confiável** — o incremento seguinte da fase 13.

**O problema.** O Duke não prova o código que boota. O firmware não
confere o iniciador: o Secure Boot fica desligado, e o iniciador não é
assinado. O iniciador confere resumos, e não assinaturas. Os selos do TPM
não estão presos à medição do boot: o da identidade do Duke (B2) "não tem
senha nem política", e o das chaves de assinatura (ICP-5) se prende ao
índice de geração — "o cofre não mede o boot: nenhum PCR entra na
política". A EK é confiança na primeira vez. E o código da imagem roda por
ser da imagem: "quem prova a imagem é a cadeia de boot confiável".

**A exposição de hoje.** Real, com a máquina na mão. Quem tem o disco
**e** a máquina — outro sistema bootado nela, ou alguém no barramento do
TPM mandando os próprios comandos — abre o selo da identidade; e quem tem
o disco e o mesmo TPM satisfaz a política das chaves vivas. O disco
sozinho não leva nada: o selo só abre no TPM em que nasceu. Sem acesso
físico, não há exposição.

**As evidências.** [OPERACAO, A identidade do
Duke](OPERACAO.md#a-identidade-do-duke) — "O que o selo protege, e o que
não" —, e a máquina de referência, com o Secure Boot desligado
([OPERACAO](OPERACAO.md#a-máquina-de-referência));
[ATUALIZACAO, O que fica de fora](ATUALIZACAO.md#o-que-fica-de-fora) — sem
Secure Boot; o iniciador não se atualiza —, e [Quem confia em
quê](ATUALIZACAO.md#quem-confia-em-quê); [PERSISTENCIA, Como ficou
(7.7)](PERSISTENCIA.md#como-ficou-77) — a EK como confiança na primeira
vez, e "os PCRs não entram" — e [Os riscos que
ficam](PERSISTENCIA.md#os-riscos-que-ficam) do cofre; [ICP, O que não
existe ainda](ICP.md#o-que-não-existe-ainda) — "o boot medido, com os PCRs
na política do selado"; o README, [O código de fora da
imagem](../README.md#o-código-de-fora-da-imagem) — "a imagem conferida".

**As alternativas.**

- (a) **O Secure Boot**: o firmware confere o iniciador, assinado por uma
  chave do projeto inscrita no firmware de cada máquina — uma raiz de
  confiança nova —; e **(minha)** o iniciador passa a conferir a
  assinatura do manifesto do slot, e não só os resumos que o controle
  guarda.
- (b) **O boot medido**: o iniciador mede o kernel do slot no TPM, e os
  selos — o da identidade e os das chaves — passam a exigir a medição. Do
  jeito simples, "quebraria a atualização A/B" (OPERACAO): a versão nova
  mede outro valor. Duas formas de não quebrar:
  - (b1) **(minha)** a versão que roda, medida e conferida, sela de novo
    para a medição da versão armada, dentro da instalação pelo quórum
    `system.update` — a confiança continua a do B1;
  - (b2) **(minha)** uma política autorizada por uma chave (o
    `TPM2_PolicyAuthorize`), que assina a medição de cada versão — o poder
    de abrir os selos passa a quem assina, sem o quórum.
- (c) **A EK conferida** contra a cadeia do fabricante, no lugar da
  confiança na primeira vez — os fabricantes como raiz.
- (d) **Aceitar**: a posse física fora do modelo de ameaça, por escrito —
  o de hoje.

**Os riscos.**

- (a) depende do firmware de cada máquina e de alguém inscrever a chave.
  O iniciador não se atualiza pela A/B — uma versão nova dele vai por um
  provisionamento da ESP —, e assiná-lo é assinar cada provisionamento.
  Sozinho, não protege os selos: outro sistema que o firmware aceite ainda
  os abre.
- (b) a medição muda quando muda o que ela cobre — o firmware, o
  iniciador — e tranca os selos: precisa de um caminho de recuperação, que
  não pode virar a porta dos fundos — e reinstalar perde tudo. O registro
  de eventos da medição tem de ser conferido. O OVMF, o AAVMF e o `swtpm`
  precisam entregar o que o iniciador mede: a conferir nas duas
  arquiteturas.
- (b), **pela análise deste dossiê, e não das fontes**: fecha o outro
  sistema bootado — a medição dele não é a do Duke —, e não o barramento.
  Com os PCRs certos, quem fala com o TPM depois do boot do Duke ainda
  abre o selo: falta estender um PCR de fecho logo depois de abrir, para
  que nada mais o abra até o boot seguinte. E, num TPM discreto, quem está
  no barramento forja as extensões. Com o PTT — o TPM do firmware da
  Intel, uma das duas peças da máquina de referência (OPERACAO.md:68) —
  não há barramento de fora, e fecha.
- (b2) concentra numa chave o que hoje pede o quórum.
- (c) a lista de fabricantes muda, e o `swtpm` da bancada não tem cadeia
  de fabricante.
- Só a (b) muda a política dos selos que o B2 e o ICP-5 fecharam sem
  medição: o da identidade não tem política, só a senha vazia e o
  primário deste TPM (`ancora/src/cofre.rs:54-64`); o das chaves, o
  `TPM2_PolicyNV` da geração (PERSISTENCIA.md:1384-1387). O B2 deixou a
  medição de fora de propósito — "prendê-lo à medição do boot é o boot
  seguro, que fica fora daqui" —, e o ICP.md chama o boot medido de
  decisão nova. Não é reabrir a escolha do B2 — a chave nasce no primeiro
  boot e fica no TPM —, mas é mudar o que abre o selo: por isso a (b) é
  [C]. A (a) e a (c) são [C] por outra razão, sem tocar nos selos: uma
  raiz de confiança nova — a chave do projeto no firmware, ou os
  fabricantes.

**O impacto.** O iniciador (medir; na (a), conferir a assinatura); o kernel
— `tpm.rs`, `identidade.rs`, a persistência e o cofre: as políticas dos
selos e a reconciliação do boot —; a atualização (selar de novo ao armar,
na (b1)); o `xtask` — as bancadas com o `swtpm` medindo, a imagem de
produção —; as máquinas de referência; a documentação de OPERACAO,
ATUALIZACAO e PERSISTENCIA.

**A recomendação.** (b) com (b1): é o que fecha a exposição do outro
sistema bootado — os segredos presos ao código conferido — sem mudar quem
confia em quê na atualização; e, **(minha)**, o PCR de fecho depois de
abrir. O barramento de um TPM discreto continua de fora; a máquina de
referência com o PTT o fecha. A (a) depois, como opção do operador, nas
máquinas cujo firmware a aceite; a (c) depois das duas; a (b2) não, sem
uma decisão à parte.

**O plano de validação.** A bancada com o `swtpm` medindo, nas duas
arquiteturas: um kernel mudado no slot não abre a identidade nem as
chaves; depois do PCR de fecho, um pedido ao TPM no mesmo boot também não;
a atualização A/B arma, sela de novo e boota a versão nova com os
segredos, e a volta sozinha do iniciador também; uma medição do firmware
mudada, simulada, recusa, e o caminho de recuperação é o testado; a queda
de energia em cada fronteira do selar de novo; as mutações — o kernel não
medido, a política sem a medição, o selar de novo pulado, o selar de novo
antes do quórum —; o adversário; a CI completa.

**O que não espera.** Medir o que o OVMF, o AAVMF e o `swtpm` entregam — o
registro de eventos, os PCRs — e quanto o iniciador cresce para medir o
kernel: os dados da decisão.

**As fechadas que ela toca.** O B1 — a atualização A/B, a chave de quem
publica, o quórum `system.update`, o piso de geração. O B2 — a identidade
nasce no primeiro boot, selada neste TPM, e nunca se clona. O ICP-5 — a
custódia continua do kernel. O grupo C — o pânico deixa a máquina parada e
inspecionável: nada de reinício automático quando a medição recusa.

#### As demonstrações e as [C] novas

> **Decididas em 7/12/2026** — ver [a fechada](#r13-boot-a-c-1-a-c-2-a-c-3-e-a-c-4-fechadas).
> O texto abaixo é o registro das propostas, como estavam antes da decisão.
>
> **Pendentes, de 03/12/2026.** As demonstrações que a decisão pede antes de
> consolidar a implementação mostraram que a direção aprovada não basta
> sozinha: quatro decisões [C] novas, conferidas por um adversário, que as
> confirmou e corrigiu três recomendações. Nenhuma recomendação abaixo traz
> uma raiz de confiança nova, e nenhuma está implementada; a C-1 bloqueia a
> consolidação da R13.

##### C-1 — R13-RAIZ: a configuração da raiz fora da medição (BLOQUEIA a R13)
- **Problema.** `/etc/duke` (administradores, agentes, atualização, domínios,
  a política com o quórum) é lido da raiz btrfs (só crc32c) antes do selo
  (`kernel/src/main.rs:502-531`); o N do quórum é o tamanho do grupo do disco
  (`administracao.rs:1030`). Quem grava o disco uma vez (em trânsito, cópia
  restaurada, minutos de acesso) troca M chaves mantendo N, boota o Duke
  legítimo (a medição confere), forma o quórum pela rede, instala um kernel
  seu, e a (b1) sela a identidade para ele: a exportação da chave.
- **Gravidade.** Hoje informativa (o B2 já abre em outro sistema). Com a R13:
  alta na I4 (a governança), crítica na I5 (a exportação).
- **Alternativas.**
  - (a1) o journal vira a fonte da configuração de confiança depois de uma
    linha de base; mudança só por quórum. Muda o R1 ("imagem menos
    lápides", PERSISTENCIA:54-58) e o provisionamento; a conferência da
    imagem sai de antes do journal.
  - (a2) o journal guarda só o resumo aprovado pelo quórum; a raiz continua
    a fonte e tem de casar com ele (um estado "pendente" com dois resumos).
  - (a3) mínima: fixar só o que autoriza a (b1). Fecha a exportação, não a
    governança.
  - (b) o kernel mede a configuração de confiança (no PCR 8 ou num PCR
    próprio) antes de abrir o selo; a mudança legítima é uma "(b1) da
    configuração" pelo quórum, determinística (o conteúdo novo vem no
    pedido). Não muda o R1 nem o journal; muda a forma da política dos
    selos. Custo: o btrfs e os leitores da raiz rodam sobre bytes hostis
    antes da abertura (sem `unsafe`: negação de serviço, não execução); a
    edição da raiz por fora tranca o selo — o fluxo "acrescentar na raiz
    antes de instalar" (ATUALIZACAO:475) passa a ser pelo quórum.
  - (c) a configuração no manifesto: reabre o B1. (d) aceitar: a R13 perde o
    adversário físico.
- **Recomendação.** (b): fica dentro do boot medido aprovado, não muda a
  persistência nem o R1, fecha a exportação e a governança. (a2) se o dono
  quiser manter a edição da raiz por fora.
- **Validação.** `a_raiz_reescrita` mantendo o N com a política já no
  journal; a variante "só o disco, depois só a rede"; `/etc/duke/dominios`
  e a chave em arquivo (`selo.rs:86-104`); mutações: a conferência que olha
  a chave e não o papel, e a configuração lida mas não medida.

##### C-2 — R13-REVOGA: os selos de versões superadas continuam abrindo
- **Problema.** Uma cópia antiga da área (dois setores) abre o selo numa
  versão velha assinada que tenha falha explorável. Os B2 existentes,
  migrados, deixam a cópia v1 abrir em qualquer código.
- **Gravidade.** Hoje nenhuma; com a R13 média; alta para os B2 migrados (e1).
- **Alternativas.** (b) a identidade presa ao índice de geração pelo
  `PolicyNV` — **muda o mecanismo do ICP-5 (CLOSED)**: redefinir o índice
  muda o nome e uma queda perde todas as sementes, a menos de um segundo
  índice; (b') o selo em dois estágios: um selado só com a medição guarda a
  senha do índice, e a identidade se prende ao índice por ela — não muda o
  índice nem o ICP-5; custa um selado a mais por M vivo; (b'') o
  `POLICYREAD` no índice (troca o nome, como a (b)); (c) contra o B1;
  (d) aceitar. Em todas com a identidade presa ao índice, cada morte de
  chave sela a identidade de novo: a área guarda o selo pendente k+1 ao lado
  do atual, e o boot tenta os dois.
  - Os B2 existentes: (e1) migrar e aceitar a janela das cópias antigas;
    (e2) não migrar: reinstalar e nascer medido.
- **Recomendação.** (b') e (e2), se não há máquina em campo.
- **Validação.** a cópia antiga da área numa versão superada recusa; o corte
  entre o avanço do índice e o selo k+1 não tranca; mutação: o selo sem o
  segundo estágio.

##### C-3 — R13-TROCA: trocar firmware, ROM, Secure Boot ou o iniciador tranca os selos
- **Problema.** Disponibilidade: sem preparo, a troca é a perda da identidade.
- **Correções do adversário.** A janela "só o PCR 8" sai (o evento de M é
  público; qualquer sistema estende o PCR 8: alta). A janela "PCR 4 + 8"
  adota para sempre uma ROM ou um `Driver####` posto na ESP (PCR 2).
- **Alternativas.** (p) prever os PCRs a partir dos artefatos que o quórum
  aprova — o PCR 4 do iniciador novo (Authenticode), o PCR 7 das variáveis
  do Secure Boot —; (j) uma janela mínima, de uso único, preparada pelo
  quórum, que tira só o PCR que muda (para o PCR 0, que não se prevê sem o
  fabricante); (r) reinstalar.
- **Recomendação.** (p) para o iniciador e o Secure Boot; (j) só para o
  firmware (PCR 0), com o risco escrito; nenhuma janela sem o PCR 2 e o 4.
  Depende da C-2.
- **Validação.** `um_driver_antes` (I0): um `Driver####` benigno muda o PCR 2
  e não o 4, e a política inteira recusa; a previsão do PCR 4 confere com a
  medição; a janela de uso único não abre duas vezes.

##### C-4 — R13-RAIZES: o que a promessa vale em cada máquina
- **Problema.** A garantia depende da classe: swtpm (nenhuma física),
  discreto (fecha o outro sistema e a escuta passiva, não o barramento
  ativo), integrado/PTT (fecha o barramento se a partida for protegida).
- **Faltavam (adversário).** O reset do TPM pelo S3 num firmware vulnerável
  (CVE-2018-6622, vale também para o PTT); o DMA (o Duke não programa a
  IOMMU, e a máquina de referência tem a 82574L num slot PCIe); o banco
  SHA-256 alocado e não estendido pelo firmware (os PCR 0–7 em zero,
  reproduzíveis: a conferência do registro de eventos é [B]).
- **Alternativas para a máquina sem boot medido válido.** (f1) fechar: nem
  nascer nem migrar sem medição, e dizer por quê; (f2) o B2 como hoje, com
  um aviso — um rebaixamento explícito.
- **Recomendação.** Documentar a promessa por classe, com as seis
  limitações; (f1) nas imagens de produção; exigir o Boot Guard e o firmware
  corrigido na máquina de referência; a IOMMU entra no roteiro como
  limitação escrita. A aarch64 da suíte sobe pelo `-kernel`, sem firmware:
  o modo de teste é [B] e vem antes da I4.
- **Um dado novo (CI 610, 04/12).** O AAVMF 2025.11 do Ubuntu 26.04 — o da
  CI — **não publica o TCG2 na variante `no-secboot`**, a que o
  `AAVMF_CODE.fd` aponta: com o TPM ligado, o iniciador relata `tcg2:
  ausente` e boota sem medir. A variante `secboot` do mesmo pacote, com as
  variáveis sem chaves (o Secure Boot no modo de configuração, sem conferir
  assinatura), **publica**, e mede mais que a `no-secboot`: a imagem do
  iniciador no PCR 4, a ROM da placa no PCR 2 e a GPT no PCR 5 (abaixo, na
  I0). No ARM a promessa depende do firmware e da variante instalada, não só
  da classe do TPM. As bancadas que bootam pelo firmware preferem a
  `secboot` no ARM, e a bancada do iniciador **exige** o TCG2 nas duas
  arquiteturas: um firmware sem ele reprova, com o nome do arquivo. O
  caminho sem o TCG2 tem o caso próprio, `sem-tpm`, em `cargo xtask medicao
  medida`.

##### O plano, corrigido
- **Começam já, sem [C]:** I0 (medir o que OVMF, AAVMF e swtpm entregam —
  nas bancadas que sobem pelo AAVMF), I1 (as políticas medidas no
  `ancora`), I2 (a medição no iniciador), I3 (o registro de eventos
  conferido e o fecho no kernel, também no pânico; o leitor do registro é
  TCB antes do fecho: adversário ou fuzzing).
- **Esperam as decisões:** a I4 (a forma da política dos selos depende da
  C-1 e da C-2; sozinha quebra a A/B: entra junto da I5) e a I5.

##### I0 — o que o firmware e o `swtpm` entregam (medido)

> **Dados, não decisão.** Medido em 03/12/2026 com `cargo xtask medicao
> rodar` (o iniciador relata em `iniciador/src/tcg2.rs`; o leitor do
> registro e a reprodução dos PCR estão em `xtask/src/registro_tcg.rs` e
> `xtask/src/medicao.rs`; o que o `swtpm` aceita de política, em
> `ancora/tests/politicas_medidas.rs`). Nada aqui estende um PCR, sela ou
> muda uma política: o iniciador só **lê**. Os números valem para o que
> rodou: o OVMF e o AAVMF do Ubuntu 24.04 (edk2 `2024.02-2ubuntu0.10`, a
> `EV_S_CRTM_VERSION` do registro), o QEMU 8.2.2 e o `swtpm` 0.7.3. A CI
> usa outro OVMF (2025.11); o comando é o instrumento para repetir.
> A máquina é a enxuta — os mesmos dispositivos que o firmware enumera na
> bancada, sem o kernel, que não é preciso: o relatório sai antes de o
> iniciador procurá-lo.

**As respostas.** `ok` é o que se mediu, em dois boots de cada um de 12 a 13
cenários, com o `swtpm` e o NVRAM novos a cada boot.

| pergunta | x86_64, OVMF | aarch64, AAVMF |
|---|---|---|
| o `EFI_TCG2_PROTOCOL` existe | sim: protocolo 1.1, o TPM presente, o fabricante `IBM` (o `swtpm`), comando e resposta de até 4096 bytes | sim, igual |
| os bancos ativos (`GetActivePcrBanks`) | `0xf`: SHA-1, SHA-256, SHA-384 e SHA-512 | `0xf`, os mesmos |
| o banco SHA-256 é **estendido** | sim: os PCR 0 a 7 ficam não-zero (os PCR 3 e 6 só com o separador); o PCR 8 em zero | sim, igual |
| o registro de eventos | formato 2 (crypto-agile), Spec ID 2.0 errata 0, UINTN de 64 bits, 4 algoritmos; 29 eventos; os separadores nos PCR 0 a 6 e o do PCR 7 | igual; 21 eventos |
| o registro **reproduz** os PCR | sim, nos bancos SHA-256, 384 e 512 (os 16 PCR lidos), em todo cenário e boot; o SHA-1 não é calculado pelo leitor | sim, igual |
| TIS e CRB | os dois funcionam com o mesmo `swtpm`; o CRB muda só o PCR 1 (a tabela ACPI do TPM) | só o TIS (`tpm-tis-device`; a `virt` não tem CRB) |
| o iniciador no PCR 4 | **sim**: `EV_EFI_ACTION` "Calling EFI Application from Boot Option", o separador, e o `EV_EFI_BOOT_SERVICES_APPLICATION` com o resumo PE/Authenticode da imagem; o mesmo arquivo dá o mesmo PCR 4 em todo cenário; outro iniciador (debug e release), outro PCR 4 | **não**: o PCR 4 só tem a ação e o separador — **o AAVMF não mede a imagem que carrega**; trocar o iniciador não muda nenhum PCR |
| o PCR 7 | só o estado do Secure Boot desligado: `SecureBoot`, `PK`, `KEK`, `db` e `dbx` com o valor vazio, e o separador; igual em todo cenário, **o mesmo nas duas arquiteturas** (nada de assinatura de ninguém) | igual |
| o PCR 2 e a ROM da placa | a ROM da placa muda o PCR 2: a virtio com a ROM, `0cf5df18…`; a e1000e com a ROM, `74dc0a23…`; **sem ROM** (`romfile=`) ou sem placa, só o separador (`3d458cfe…`). Um `Driver0000` benigno na ESP muda o PCR 2 (`EV_EFI_BOOT_SERVICES_DRIVER`) e **não** o PCR 4 | **a ROM não é medida** (o PCR 2 é só o separador com ou sem `romfile=`) e o driver da ESP **não é medido** — o PCR 2 não muda: o `romfile` não simula a troca de firmware no ARM |
| o PCR 1 | muda com o CRB, o NVMe, a memória, o número de núcleos e a presença da placa (as tabelas ACPI e as variáveis de boot): **não serve numa política** — já fora da seleção | muda só com o NVMe e com um `Driver####` (a ordem de boot); a memória e os núcleos não entram |
| o PCR 5 | a GPT: muda com o disco montado de novo (os GUIDs das partições), não com o `romfile`, a memória ou o TPM | **não** há evento da GPT: o PCR 5 é só o separador |
| o PCR 0 | o mesmo em todo cenário (o mesmo firmware) | o mesmo em todo cenário |
| a estabilidade entre boots | `medicao_estavel_por_cenario`: os PCR 0 a 15 iguais nos dois boots de cada cenário, e com o NVRAM persistido entre três boots | igual |

**O AAVMF `secboot` (medido em 04/12).** A coluna do aarch64 acima é a da
variante `no-secboot` do AAVMF 2024.02. A variante `secboot` dos dois pacotes
(2024.02 e 2025.11), com as variáveis sem chaves, mede o que a `no-secboot`
não mede: o `EV_EFI_BOOT_SERVICES_APPLICATION` do iniciador no PCR 4 (depois
da ação e do separador, como o OVMF); a ROM da placa no PCR 2 (`74dc0a23…`
com a e1000e, o mesmo valor do x86); e a GPT no PCR 5. Com ela, a cadeia do
ARM fica igual à do x86 — o firmware mede o iniciador, e o iniciador mede o
kernel. A 2025.11 `no-secboot` não publica o TCG2 (a CI 610). As bancadas usam
a `secboot` no ARM (`FIRMWARES_ARM`, `xtask/src/main.rs`).

**O que isto diz, sem decidir nada:**
- O banco SHA-256 não é "alocado e não estendido": o caso do adversário
  (C-4, item 3) não aparece nestes firmwares, e o `medicao` o acusa
  (`ALERTA`) se aparecer.
- O PCR 0 e o PCR 4 do x86 são os estáveis que uma política mediria; o PCR 2,
  só com a placa sem ROM ou com a mesma ROM. O PCR 4 é o resumo da **imagem
  que está na ESP**: o resumo muda com qualquer byte do `.efi` — e, pelo `CLAUDE.md` (4.4), o
  ligador grava a hora da ligação no PE, de modo que cada ligação deve dar
  outro (isto não foi medido aqui: o mesmo arquivo deu o mesmo PCR 4) —; a
  política tem de ser selada para o arquivo instalado, não para o commit.
- No AAVMF o iniciador **não está na cadeia medida**: o que ele estende no
  PCR 8 não tem, abaixo dele, um PCR 4 que prove qual iniciador o carregou.
  Isto é o dado da C-4(f) para o ARM; nenhuma decisão foi tomada.
- O PCR 7, com o Secure Boot desligado, é constante: não prova nada sobre o
  iniciador ou o kernel.

**O `swtpm` e as políticas** (`ancora/tests/politicas_medidas.rs`, três
casos, sem mudar a âncora): o `TPM2_PolicyPCR` com o resumo vazio, o
`TPM2_PolicyNV` e o `TPM2_PolicyAuthorizeNV` são aceitos, e o resumo de
política de cada um é o que a conta em software dá. Com a política medida,
o índice recusa (`TPM_RC_POLICY_FAIL`, `0x99D`) a medição que mudou;
reescrever o índice de aprovação do `PolicyAuthorizeNV` troca a política
aprovada sem tocar no objeto protegido; e o `PolicyNV` com o contador que
avançou é recusado pelo próprio comando. Medido: a **segunda** operação
sobre a mesma sessão de política, depois de a primeira a usar, volta
`POLICY_FAIL` — uma sessão por operação, como o `cofre` já faz.

**O que o iniciador custa.** O relatório do TCG2 (o `tcg2.rs`, as
declarações do protocolo no `efi.rs` e a chamada) aumentou o `.efi`:

| alvo, perfil | antes | depois | cresceu |
|---|---|---|---|
| x86_64, release | 84 480 | 91 136 | 6 656 (7,9 %) |
| x86_64, debug | 250 368 | 263 168 | 12 800 (5,1 %) |
| aarch64, release | 67 584 | 73 728 | 6 144 (9,1 %) |
| aarch64, debug | 208 384 | 219 136 | 10 752 (5,2 %) |

O iniciador não tem teto próprio — a ESP tem 48 MiB; o teto citado
(`MAIOR_KERNEL`, 32 MiB) é o do kernel que ele lê. Nenhum `unsafe` novo além
das chamadas dos protocolos do firmware e da leitura do registro, cada um com o
`SAFETY`; o iniciador não decide nada com o que lê.

**O que não foi medido.** A bancada real (com o kernel, a rede e os discos
de verdade) — a máquina enxuta tem os mesmos dispositivos que o firmware vê, mas
não a mesma linha de comando; o OVMF da CI (2025.11); o OVMF com o Secure
Boot ligado (`OVMF_CODE_4M.secboot.fd`, que pede a máquina `q35` com SMM); um
TPM físico. Para o ARM, qual dos dois (o AAVMF da CI, ou o do metal) mede a
imagem é a pergunta que o comando responde em qualquer máquina nova.

##### I1 — as políticas medidas no `ancora`

> **Blocos, não decisão.** `ancora/src/medida.rs` tem o que a I4 vai usar, e
> nada o usa ainda: o kernel não chama o módulo, e nenhum selo de produção
> (o cofre do ICP-5, a identidade do B2) muda. A seleção de PCR é um
> parâmetro; a seleção {0, 2, 4, 7} + 8 só aparece nos testes, como dado.

- **Os blocos.** `Ancora::estender_pcr` (o `TPM2_PCR_Extend` pela sessão
  salgada: o sucesso volta autenticado, e um fecho não se finge; e a leitura
  autenticada do PCR depois confere que o banco SHA-256 dele está alocado —
  um banco não alocado, e o `TPM_RH_NULL`, o TPM pula em silêncio e responde
  sucesso); `Ancora::registrar_evento_pcr` (o `TPM2_PCR_Event` pela mesma
  sessão — o do fecho, desde o FECHO-EVENT, abaixo: o TPM calcula o resumo
  do evento e estende **todo** banco alocado; a resposta, um resumo por
  algoritmo de hash que o TPM **implementa** (na referência da TCG, `count =
  HASH_COUNT`), e não por banco alocado, volta autenticada e é conferida —
  cada algoritmo conhecido (SHA-1, SHA-256, 384 e 512, SM3-256 e SHA3-256,
  384 e 512) com o tamanho dele, uma vez só, nada sobrando, e o SHA-256 nela
  com o `H(evento)` —, e a leitura autenticada depois, que é o que prova o
  banco SHA-256 alocado, como no extend; um algoritmo que a âncora não
  conhece recusa a resposta com o PCR já estendido — a falha é fechada, e
  o fecho fica `failed`; o evento vazio, o maior
  que o `TPM2B_EVENT` (1024 bytes) ou que o quadro da âncora (931) e o PCR
  fora dos 24 são recusados antes do TPM);
  `Ancora::ler_pcrs` (a leitura autenticada); `Medicao::politica` (a conta
  em software, pura); `medida::provar` (os mesmos passos, mandados a uma
  sessão de política ou de teste); `Ancora::selar_medido`,
  `Ancora::abrir_medido` e `Ancora::conferir_selo_medido` (o `TPM2_Load`
  com a parte pública refeita da política esperada: o TPM só carrega o
  bloco privado com a parte pública com que ele nasceu).
- **A política.** `H(H(0…0 ‖ CC_PolicyPCR ‖ seleção ‖ H(valores)) ‖
  CC_PolicyCommandCode ‖ CC_Unseal)`, no banco SHA-256. O
  `PolicyCommandCode` restringe a sessão ao `TPM2_Unseal`. Para o modelo do
  selado (dados, `fixedParent`, `adminWithPolicy`) é defesa em profundidade,
  e não a única barreira — medido: o TPM já recusa o papel ADMIN
  (`TPM2_ObjectChangeAuth`) a uma sessão sem o `PolicyCommandCode` do
  próprio comando (`TPM_RC_POLICY_FAIL`; com o do `Unseal`,
  `TPM_RC_POLICY_CC`, `0x9A4`), e o `TPM2_PolicySecret` a uma sessão que não
  prova a senha do objeto (`TPM_RC_MODE`). O caso
  `politica_sem_unseal_nao_administra` mostra os dois recusados e o
  `TPM2_Unseal` aberto. O `PolicyPCR` leva o resumo
  dos valores **esperados**: com os PCR diferentes, o TPM recusa no próprio
  `PolicyPCR` (`TPM_RC_VALUE`, `0x1C4`) — o `POLICY_FAIL` da I0 era o do
  resumo vazio, só no comando autorizado.
- **A leitura autenticada [B].** O `TPM2_PCR_Read` com a sessão salgada da
  âncora como sessão de **auditoria**: o comando não tem entidade a
  autorizar, e o atributo `audit` é o que deixa a sessão entrar e o TPM
  devolver a resposta com o HMAC dela. A alternativa (`PolicyPCR` vazio numa
  sessão de teste e `PolicyGetDigest`) dá só um resumo — "é esta medição?" —
  e a resposta dela também precisaria da auditoria; a leitura dá os
  valores, que o registro de eventos (I3) e o diagnóstico precisam. Uma
  seleção que o TPM não lê inteira numa resposta (mais de oito PCR) é
  recusada, e não lida em partes: entre duas leituras os PCR mudariam.
- **Os casos** (`ancora/tests/medida.rs`, contra o `swtpm`, e a unidade em
  `medida.rs`): a política igual à de uma sessão de teste em cinco seleções,
  dos três bytes da máscara, e à de uma de política; o selo que abre só na
  medição, com cada PCR da seleção trocado um de cada vez (e um de fora,
  que não conta); o fecho que fecha, e o boot seguinte que abre de novo;
  a política que não administra nem empresta a autorização; selar depois do fecho para a medição da
  versão seguinte, conferir pelo nome, recusar a conferência com outra
  política e com um selado que mente a política (`TPM_RC_INTEGRITY`), e
  abrir no boot daquela versão; a leitura que recusa o byte trocado, a
  resposta de antes do fecho repetida e a resposta sem sessão; o sucesso do
  `PCR_Extend` repetido, recusado; o extend num banco desalocado (o
  `TPM2_PCR_Allocate` com a senha vazia da plataforma do `swtpm`) e no
  `TPM_RH_NULL`, recusados, e o selo que então não abre — com o mesmo
  `0x1C4` de uma medição diferente, que é diagnóstico e não decisão (o
  `PolicyPCR` vai sem sessão); a leitura de mais de oito PCR, recusada; o
  `PCR_Event` que estende o SHA-256 com o valor do extend e anda também no
  SHA-1, no SHA-384 e no SHA-512 (lidos por um `PCR_Read` cru do caso, os
  dois últimos conferidos pela conta), enquanto o extend os deixa parados;
  a resposta dele com um resumo trocado, a lista truncada, sem o SHA-256 ou
  com ele repetido, e a de um evento anterior, recusadas pelo HMAC; e o
  evento fora dos limites, que não vai ao TPM. A conta em software tem vetores
  calculados fora do pacote (o `hashlib`); a conferência da lista do
  `PCR_Event`, casos de unidade com cada forma malformada (o HMAC não as deixa
  chegar a ela no `swtpm`) e com os SHA-3 (o de 32 bytes passa; com o tamanho
  de outro, ou repetido, não); e o parâmetro cifrado mal montado — com um
  `resto` depois dele, ou sem os bytes que o tamanho promete —, recusado
  pela sessão com `Err`, sem pânico e sem ir ao TPM.
- **As mutações** (uma de cada vez, restauradas): ver o relatório da I1. Todas
  morreram.
- **O que fica para a I3 e a I4.** O fecho no pânico e na falha fatal, e
  quando estender (I3); a forma da política dos selos — com ou sem o
  `PolicyNV` da identidade (C-2), com ou sem a configuração (C-1) —, a
  seleção final, e onde o selo medido mora no disco (I4).

## As outras

Na ordem recomendada. Cada uma: o problema, as alternativas, a
recomendação provisória e o que destrava; as do lote rápido — a AUD-ANEL,
a P-HISTORIA, a AUD-JUNTO, a AUD-FALHA e a AUD-CAMPO — e a R12-CERT também
os riscos, o impacto e o plano de validação, para se decidirem sem outra
rodada.

### AUD-ANEL

> **Decidida em 30/11/2026** — ver [a fechada](#aud-anel-fechada). O texto
> abaixo é o registro da proposta, com as evidências, como estava antes da
> decisão; a recomendação dele não vale no lugar do que o dono aprovou.

**Os registros do boot que saem do anel antes do journal** — o achado 4
do adversário do B4 da auditoria.

- **O problema.** A continuação leva só o anel da cadeia do boot: mais de
  1024 decisões antes de o journal ser lido perderiam as primeiras, sem
  lacuna. Hoje o boot faz uns poucos registros antes
  ([PERSISTENCIA](PERSISTENCIA.md#a-reconstrução-da-auditoria-no-boot-b4),
  "O que o adversário achou").
- **A área de 5.3.** A semântica da auditoria: uma lacuna nova na cadeia.
- **As alternativas.** (a) Marcar a perda — "uma lacuna com o elo de
  outra numeração — semântica nova, uma decisão [C]". (b) Aceitar, como
  limitação escrita: o de hoje.
- **Os riscos.** (a) muda a cadeia: um registro de lacuna, com o elo de
  outra numeração, que o `audit.verify`, a reconstrução do boot, o NSF —
  que já lê a lacuna do anel como degradação — e a bancada de persistência
  precisam reconhecer; uma lacuna marcada errado esconde uma perda de
  verdade. (b): a perda continua possível, e calada, se um incremento
  puser mais de 1024 decisões no boot antes de o journal ser lido.
- **O impacto.** (a): `politica::auditoria` — a cadeia e o registro de
  lacuna —; a reconstrução da auditoria no boot, na persistência — a
  continuação e a adoção do B4, numa tomada só, que o `cargo xtask
  invariantes` confere —; o `audit.verify`; o NSF; o PERSISTENCIA. (b):
  nada.
- **O plano de validação.** (a): um caso que põe mais de 1024 decisões
  antes de o journal ser lido — por um gancho da suíte — e confere a lacuna
  marcada, a cadeia que se verifica de ponta a ponta e o NSF que a vê; a
  bancada de persistência com o corte de energia no meio da reconstrução;
  a mutação, a perda sem a marca; as duas arquiteturas. (b): **(minha)** um
  caso que conta as decisões do boot antes do journal e reprova perto do
  anel — o aviso, [B], de que a (a) ficou necessária.
- **A recomendação provisória.** (b), enquanto o boot fizer poucos
  registros antes do journal; (a) se um incremento puser decisões no boot
  antes dele.
- **Destrava.** Nada do roteiro.

### P-HISTORIA

> **Não aprovada — segue aberta** (30/11/2026). O dono não aprovou a
> proposta: autorizou a investigação, as medições e a preparação de uma nova
> proposta [C], sem mudar a semântica da persistência e sem bloquear as outras
> frentes. A nota abaixo, "O que foi autorizado", diz o que comparar.

**A história da autoridade que cresce sem fim** — do 7.6 e do 7.7.

- **O problema.** A base do journal carrega todas as mudanças de
  autoridade, com as decisões, desde a instalação — "é assim que nenhuma
  revogação se perde" —, e só a política é deduplicada. Uma instalação com
  muitas operações acaba com uma base que não cabe na outra região: a
  compactação não acontece, a região enche, e a persistência fica
  indisponível — fechada, mas parada. Com regiões de 8 MiB, são dezenas de
  milhares de operações ([PERSISTENCIA, Como ficou
  (7.6)](PERSISTENCIA.md#como-ficou-76), "O que fica para depois").
- **A classificação.** O PERSISTENCIA não a chama de decisão — "fica para
  quando for preciso" —; resumir a história muda o que a persistência
  guarda das decisões: pela 5.3, [C]. A classificação é deste dossiê.
- **As alternativas.** (a) Resumir a história — o estado final de cada
  credencial, com a decisão que o fixou —, "uma mudança de formato"; as
  lápides ficam inteiras (R1). (b) Aceitar, até uma instalação chegar
  perto do teto.
- **Os riscos.** (a): a base resumida não pode perder uma lápide (R1) nem
  deixar a âncora ver um estado anterior (R6); as decisões que levaram a
  um estado, e não o fixaram por último, saem da base; e uma base no
  formato de hoje precisa migrar. (b): uma máquina com muitas operações
  para — fechada, mas parada —, e a saída é reinstalar, que perde tudo.
- **O impacto.** (a): o formato da base do journal de estado — uma versão
  nova —, a compactação, a reposição no boot e a migração, na persistência
  e no `diario`; o PERSISTENCIA. (b): nada — a medida é [B] e não espera.
- **O plano de validação.** (a): a bancada de persistência com uma
  história longa sintética — dezenas de milhares de operações —,
  compactada e resumida, e o boot que repõe o mesmo estado; as lápides
  inteiras; o corte de energia em cada fronteira da compactação; a
  migração de uma base no formato de antes; as mutações — a lápide que sai
  do resumo, a credencial que volta a um estado anterior —; as duas
  arquiteturas. (b): a medida de quanto a base cresce por operação, na
  bancada.
- **As fechadas.** A R1 e a R6, e a 1.7 — a auditoria e a proveniência
  existentes: a (a) tira da base as decisões que não fixaram o estado
  final.
- **A recomendação provisória.** (b), medindo quanto a base cresce por
  operação, para saber quando a (a) vira necessária.
- **Destrava.** A vida longa de uma máquina.

- **O que foi autorizado (30/11/2026).** A investigação, as medições e a
  preparação de uma nova proposta [C], comparando: (1) manter a arquitetura;
  (2) aumentar a capacidade; (3) checkpoints verificáveis; (4) histórico
  segmentado; (5) consolidação do estado, com a preservação integral das
  lápides.
- **O que a proposta nova traz.** As evidências de crescimento, de
  capacidade, de recuperação, de desempenho, de migração e de resistência à
  restauração indevida de credenciais revogadas (R1 e R6, fechadas).
  Reinstalar não é solução definitiva.
- **O que não se autorizou.** Mudar a semântica da persistência: a
  implementação da alternativa que a proposta nova recomendar é [C], com a
  aprovação do dono. Nada disso bloqueia as outras frentes.

##### I2 — o iniciador mede o kernel e entrega o registro (feito)

> **Implementação [B] da direção fechada, sem decisão nova.** Nenhuma raiz de
> confiança nova, nenhum selo mudado, nenhuma política: o iniciador mede um
> dado, e o kernel de hoje só aceita o campo novo da entrega.

- **O evento.** `atualizacao::medicao` (uma função pura, a mesma no iniciador
  e, na I3, no kernel): `domínio ‖ arquitetura (1 byte: 1 x86_64, 2 aarch64)
  ‖ resumo (32 bytes)`. No slot, o domínio é `Duke manifesto v1` e o resumo é
  o **M** — o BLAKE2s-256 do manifesto **lido do cabeçalho do slot**, e nunca
  o que o controle guarda —, 50 bytes. Num disco sem os slots, o domínio é
  `Duke kernel da ESP v1` e o resumo é o BLAKE2s-256 do ELF lido da ESP, 54
  bytes. Nenhum domínio é prefixo do outro, e os tamanhos diferem. O tipo
  no registro é `EV_IPL` (`0x0D`), o PCR é o 8, e o dado medido é o próprio
  evento: o resumo no registro é o hash dos bytes dele.
- **Quando.** `iniciador/src/medida.rs`: **depois** do resumo do kernel
  contra o manifesto, de `elf_carregavel`, da carga e do mapa — nos dois
  caminhos (x86 e ARM), o último passo antes de `fim do relatorio` e do
  `ExitBootServices` —, e **uma vez só** por boot, em todo caminho que carrega
  um kernel: a tentativa, o bom, o sem controle e a ESP. A tentativa recusada
  volta para o bom dentro de `slots::carregar`, antes de medir; por isso a
  volta no mesmo boot deixa um evento só no PCR 8.
- **Sem TPM, boota e relata.** Sem o `EFI_TCG2_PROTOCOL`, ou com o
  `HashLogExtendEvent` falhando, o iniciador diz na serial
  (`medicao: sem tcg2` / `o HashLogExtendEvent falhou`) e no campo `estado` da
  entrega (`protocolo::estado_tcg`: `SEM_TCG2`, `MEDIDO`, `FALHOU`), e boota:
  recusar seria decidir a C-4(f), que é do dono. O caminho do
  `HashLogExtendEvent` que falha com o TPM presente não tem caso de bancada
  (o `swtpm` não o faz falhar); o caminho sem TPM tem.
- **A entrega.** `protocolo::Entrega` ganha `registro_tcg` (40 bytes; a
  entrega vai de 136 a 176) — um campo próprio, e não dentro do `Arranque`,
  para que um kernel novo, lendo a entrega de um iniciador de 136 bytes, não
  tome o arranque por ausente e perca o slot: `Entrega::completar` decide
  pelo tamanho, nunca pelo conteúdo, e é testada no hospedeiro. O campo traz o
  endereço físico e os tamanhos de um bloco com a cópia do registro de
  eventos (formato crypto-agile) e da tabela dos eventos finais **daquele
  instante**, o endereço da tabela viva (que ainda receberá os eventos do
  próprio `ExitBootServices`, no PCR 5) e o `estado`. O kernel de hoje só o
  aceita; usá-lo é a I3. Os bytes do registro são do firmware e do disco, sem
  autoridade nenhuma.
- **O relatório.** O iniciador repete o relatório do TCG2 depois de medir, com
  o rótulo `medicao:` (o mesmo formato do `tcg2:`), mais as linhas
  `medicao: evento origem=… status=… bytes=…` e `medicao: copia em=…
  eventos=… finais=… vivos=…`. O `cargo xtask medicao ler` lê o primeiro
  bloco; a bancada lê os dois.
- **A bancada.** `cargo xtask medicao medida` (`xtask/src/medida.rs`): um disco
  por caminho — `bom`, `tentativa-boa`, `tentativa-recusada-no-resumo`,
  `tentativa-recusada-no-elf` (a volta no mesmo boot, a parte da I2 do
  `a_volta_abre_a_ativa`), `sem-controle`, `esp` e `sem-tpm` —, nas duas
  arquiteturas, com o `swtpm`. Confere pelo registro e pelo PCR que o TPM
  devolve, com a conta feita no hospedeiro: o PCR 8 tinha zero antes; tem
  **um** evento, do tipo e dos bytes que o disco manda (o M do slot que
  bootou, ou o resumo do ELF da ESP, no domínio dela); o resumo dele, em cada
  banco, é o hash dos bytes; o PCR 8 do TPM é a extensão desse resumo sobre
  zero; o registro reproduz os 16 PCR de todo banco; a cópia que vai ao
  kernel tem o tamanho do registro despejado; e nenhum byte do M de um kernel
  recusado está no registro. A bancada do iniciador (`cargo xtask
  iniciador`) repete a conferência no boot do kernel de verdade, e exige
  que os kernels estragados de propósito **não** sejam medidos.
- **O que cresceu.** O iniciador de release, no x86 de 91 648 para 96 768
  bytes (+5 120) e no ARM de 73 728 para 78 848 (+5 120): a medição, a cópia,
  o relatório de depois e o leitor da tabela dos eventos finais. A entrega
  de 136 para 176 bytes.
- **Medido.** Nas duas arquiteturas, os sete casos de `medicao medida`
  conferem (o `swtpm` 0.7.3, o OVMF e o AAVMF do Ubuntu 24.04), e `cargo
  xtask iniciador` passa — no ARM, com os 1 190 casos da suíte sobre o mapa
  da UEFI. A tabela dos eventos finais **é** publicada pelos dois firmwares
  (`1e2ed096-30e2-4254-bd89-863bbef82325`, a entrada 6 da tabela de
  configuração do OVMF): a ausência que a I0 e a primeira rodada da I2
  relataram era o GUID errado do iniciador (os dois últimos bytes `22 47`
  em vez de `23 25`), e a entrega ia com `finais=0 vivos=0x0`. Corrigido pelo
  adversário da I2; a bancada (`conferir_os_finais`) agora exige, com o TCG2
  presente, que o iniciador ache a tabela nos dois relatórios, que a
  contagem dela cresça com o evento do Duke (no x86: de 0 para 1, a cópia com
  254 bytes) e que a entrega aponte a tabela viva no endereço que o firmware
  publicou.
- **As mutações**, uma de cada vez, restauradas, todas reprovadas: medir antes
  de conferir (`tentativa-recusada-no-resumo`: dois eventos no PCR 8); não
  medir no caminho sem controle (`sem-controle`); não medir no da ESP
  (`esp`); medir o resumo do controle no lugar do M (`bom` e
  `tentativa-boa`); a ESP com o domínio do manifesto (`esp`); a cópia do
  registro que não vai (`bom`); a arquitetura fora do evento, os dois
  domínios iguais e o campo novo da entrega sem o tamanho (os testes do
  hospedeiro).
- **O que a I2 não faz.** Não lê o registro (o kernel o confere na I3), não
  sela, não decide. Uma falha depois de medir para a máquina — nenhum caminho
  volta para outro slot depois do evento —, e a política da falha depois de
  medir (reiniciar) é da I3/I4.

##### I3 — o kernel fecha o PCR 8 e confere o registro de eventos (feito)

> **Implementação [B] da direção fechada, sem decisão nova.** Nenhuma raiz de
> confiança nova, nenhum selo mudado (o cofre do ICP-5 continua preso ao
> índice de geração, a identidade do B2 sem política), nenhum caminho novo até
> o TPM — o extend e a leitura autenticada da âncora da I1 —, um Gate, uma
> Policy. O resultado do registro é informação, como o DS-1: nada recusa nem
> rebaixa por ele (decidir é a C-4(f), do dono).

- **O evento do fecho.** `atualizacao::medicao::FECHO`, os 13 bytes fixos
  `Duke fecho v1`: um domínio próprio — nenhum dos três é prefixo de outro —,
  de tamanho diferente dos eventos de kernel (50 e 54 bytes). O kernel
  estende o PCR 8 com o SHA-256 dele, sem registro de eventos (depois do
  `ExitBootServices` não há a quem pedir um). Os vetores, calculados fora (o
  `hashlib`): `H(FECHO)` = `96eecd5f…`, e o PCR 8 de um boot que mediu o M
  `00..1f` no x86 e fechou, `54b25464…`; sem evento antes — o ARM pelo
  `-kernel` —, `E(0, H(FECHO))` = `8448a6bc…`.
- **Onde, e uma vez só** (`kernel/src/fecho.rs`):
  - no boot, logo depois de `persistencia::abrir` — a última abertura, as
    sementes —, **com qualquer desfecho dela** (aberta, recusada,
    indisponível, sem identidade), e antes da reconciliação da atualização,
    dos serviços, dos núcleos secundários, dos programas, das portas e dos
    canais;
  - no pânico (`kernel/src/main.rs`, depois do relato e antes de encerrar o
    emulador, reiniciar a tentativa ou parar) e na falha fatal
    (`traps::fatal`, antes de reiniciar a tentativa ou servir o
    post-mortem), se o boot ainda não o fez (`fecho::no_fim`), com as travas
    do TPM, da persistência e do gerador soltas e sem o log;
  - idempotente: o fecho do boot toma a vez por uma troca atômica, e o
    segundo pedido só diz que já foi; o do fim tenta uma vez — uma falha de
    dentro dele não volta a tentar — e não tenta um fecho já feito.
- **Como.** Pela âncora da persistência aberta (a EK conferida contra a
  fixada no journal), ou, sem ela, por uma conectada só para o fecho, que sai
  do TPM no fim (`persistencia::com_uma_ancora`). O PCR 8 é lido antes e
  depois pela leitura autenticada, e o depois tem de ser o antes estendido
  pelo fecho; um PCR que andou de outro jeito é um fecho que falhou. No boot
  e no fim, se a primeira âncora falha — a sessão dela pode ter ficado fora
  de passo com o TPM, ou a falha veio no meio de um comando dela —, uma nova
  (`fecho::estender_com_recuo`), com a EK conferida contra a da persistência
  aberta, quando ela está aberta: um barramento que mente não troca a falha
  da primeira por um "fechado" forjado. Dois fechos só afastam mais o PCR.
  **Todo banco alocado do PCR 8 se fecha** (o FECHO-EVENT, achado 3 do
  adversário da I3, [B]): o fecho é um `TPM2_PCR_Event(8, FECHO)`
  (`Ancora::registrar_evento_pcr`), e o TPM calcula o resumo do evento em
  cada banco — o `swtpm` aloca o SHA-1, o 256, o 384 e o 512 — e estende
  todos. Na primeira forma, um `TPM2_PCR_Extend` com o resumo SHA-256 só,
  os outros bancos ficavam com o valor de antes do fecho: sem efeito enquanto
  as políticas da âncora só selecionam o SHA-256, mas a I4 vai depender do
  fecho. No SHA-256 o valor é o mesmo, `E(antes, H(FECHO))`: a conferência,
  os vetores e o `xtask` não mudam. A conferência segue no SHA-256; os outros
  bancos o kernel não lê, e a resposta autenticada — um resumo por algoritmo
  que o TPM implementa — não prova banco nenhum: o banco SHA-256 alocado,
  prova-o a leitura autenticada. O `ler` do fecho deixou o `?` sobre a
  `Medicao` pelo `and_then`, 784 bytes a menos no pior caminho da pilha do
  fim. Medido no x86 com a sonda de pilha somada (`sub $0x1000,%rsp`
  repetido nos quadros de mais de uma página), o pior caminho de
  `fecho::no_fim` fica em 19 600 bytes em depuração, 24 256 com
  `modo-teste` e 11 888 em release; o do tratador do double fault inteiro,
  que passa pelo post-mortem (`agent::servir`), em 37 816, 42 536 e 17 896.
  A pilha da IST do double fault tem 48 KiB (`TAM_PILHA_DOUBLE_FAULT`,
  `kernel/src/arch/x86_64/gdt.rs`); a menor folga, a da depuração com
  `modo-teste`, é de uns 6,6 KiB.
  Sem TPM, o
  fecho não se faz e o kernel diz isso (`sem TPM: o fecho do PCR 8 nao se
  faz`).
- **O que roda antes do fecho** — a TCB do boot até ele, além do firmware,
  das option ROMs e do iniciador (a lista da R13-BOOT), na ordem de
  `kernel/src/main.rs`:
  - as exceções, as interrupções, os frames, a paginação, o heap, o relógio
    e os fios — o escalonador já troca de fio daqui em diante;
  - o PCI e os dispositivos: a tela (bochs, virtio-gpu), o virtio-blk, o
    NVMe, o TPM, o RTC, as placas de rede (virtio-net, e1000), o teclado e o
    console virtio, a entropia e o gerador, o mouse e o xHCI com o USB —
    cada um lê o que o hardware descreve;
  - **a pilha de rede**: o fio dela pede o endereço ao DHCP e processa os
    pacotes que chegam enquanto o boot segue — bytes de fora da máquina,
    antes do fecho. Nenhuma porta de agente nem canal está aberto ainda (o
    canal TCP e o da serial sobem depois);
  - os sistemas de arquivos: os programas embutidos em `/bin`, o volume do
    armazém, a GPT, a janela de escrita, a conferência do slot (o cabeçalho,
    o manifesto e a assinatura) e a raiz em Btrfs, com o pacote por cima;
  - o que se lê do disco que acabou de montar: a rede de `/etc/duke/rede`,
    os registros de identidade, a imagem, as chaves de assinatura, as fontes
    de hora, a política e as pessoas;
  - o selo da identidade (`selo::estabelecer`): a área, a decisão, a
    abertura ou o nascimento;
  - a abertura da persistência: o journal lido e conferido contra a âncora,
    o cofre e as sementes, e o coletor, que já roda.

  Cada um, com uma falha explorável e dados de fora (do disco, da rede, de
  um dispositivo), roda com os PCR ainda bons. Mexer na ordem — a rede
  depois do fecho, por exemplo — é uma escolha à parte, que esta I3 não
  faz: ela inventaria, e o fecho vem no primeiro ponto em que a última
  abertura já passou.
- **O registro conferido, depois do fecho** (`kernel/src/registro_tcg.rs`;
  o adversário da R13-BOOT, 1(a): o leitor não é TCB antes do fecho):
  - **na adoção da entrega**, só os números (`protocolo::RegistroTcg::faixas`,
    contra o mapa da mesma entrega, sem ler byte nenhum): os tamanhos com o
    teto de 64 KiB e as somas sem estouro; o bloco inteiro em regiões
    `DO_INICIADOR`, sem tocar nenhuma de outro tipo (memória que o kernel não
    dá ao alocador); a tabela viva começando numa região `RESERVADA` (no EDK
    II, `EfiACPIMemoryNVS`), com o cabeçalho dentro dela e o teto no fim
    dela; nenhum endereço sem tamanho, nem tamanho sem endereço;
  - **depois do fecho**, e só com ele feito (sem TPM, nada se lê: não há
    contra que conferir; com o fecho falho, também não): os bytes copiados
    para o heap antes de qualquer leitura — cada página conferida mapeada
    para ela mesma; a viva copiada até o teto e medida pela contagem dela;
  - **o leitor** (`atualizacao::registro_tcg`, `no_std`, sem alocação): o
    Spec ID, os eventos `TCG_PCR_EVENT2` e a tabela dos finais, com toda
    conta conferida — o tamanho que mente, o corte, o algoritmo desconhecido
    ou não declarado, o resumo repetido, a conta de resumos que estoura, o PCR
    fora da faixa e o evento medido sem o SHA-256 são recusas, sem pânico;
  - **a junção sem dobrar** (o adversário da I2): o evento do Duke está na
    cópia do registro e na cópia da tabela dos finais; o registro inteiro é o
    registro copiado mais os eventos da viva **a partir da contagem da
    cópia** — os do `ExitBootServices`, no PCR 5 (o adversário, 1(b)) —, e a
    viva tem de começar, byte a byte, pelos eventos da cópia;
  - **a conferência**: os PCR 0–15 reproduzidos contra os lidos pela leitura
    autenticada, em duas leituras de oito; o 8 com o fecho por cima;
  - **o PCR 8 esperado, do M e não do registro**: `E(E(0, H(ev(M))),
    H(fecho))`, com o M que o kernel conferiu no slot, comparado com o lido.
    O byte `estado` da entrega é a palavra do iniciador e não entra na conta:
    com o TPM presente e o PCR 8 sem o evento do M, o resultado é
    `unexpected` ("o TPM esta presente e o PCR 8 nao tem o evento do M deste
    boot"), e nunca "sem boot medido".
- **O resultado.** Uma linha no log — `boot medido: fecho=… registro=…
  pcr8=… pcr8_lido=… eventos=… finais_somados=… eventos_do_pcr8=…`, um
  aviso quando o registro não fecha ou o PCR 8 não é o esperado — e o objeto
  `measured_boot` do `system.info`: `loader_said` (a palavra do iniciador:
  `measured`, `no_tcg2`, `failed`, ou `no_handoff`), `closure` (`done`,
  `no_tpm`, `failed`, `pending`), `closure_via` (`boot`, `panic`, `fatal`),
  `closure_after_opening`, `closure_error`, `event_log` (`verified`,
  `mismatch`, `refused`, `absent`, `no_handoff`, `no_tpm`, `not_read`),
  `event_log_reason`, `event_log_mismatch_pcr`, `event_log_events`,
  `final_events_added`, `pcr8_events`, `pcr8_event_is_m`, `pcr8`
  (`expected`, `unexpected`, `no_expectation`, `unknown`), `pcr8_reason`,
  `pcr8_value`, `pcr8_before_closure` e `pcr8_after_closure`.
- **Os casos.**
  - Suíte (`kernel/src/testes/fecho.rs`), lendo sempre o PCR **8** escrito
    no caso, e não a constante do módulo: `o fecho do boot` (feito uma vez,
    pelo boot, depois da abertura, e o PCR 8 de agora é o de antes estendido
    pelo fecho e o que a conferência leu); `registro_confere_com_os_pcrs`
    (com o iniciador dizendo que mediu, tem de conferir, e com o M de um
    slot, um evento só no PCR 8, o do M; sem entrega ou sem registro, a
    informação diz por quê); `o_fecho_fecha_um_selo_descartavel` (um segredo
    sorteado selado para o PCR 8 de agora abre; depois do fecho de um boot de
    teste, pela mesma função do boot, o TPM recusa no `PolicyPCR`; o selado
    para o PCR 8 fechado abre — a recusa vem do fecho, e não da conta); e o
    fecho idempotente, pelo boot e pelo fim. Funciona no ARM pelo `-kernel`,
    sem firmware: o selo descartável é do PCR 8 deste boot, qualquer que ele
    seja.
  - Hospedeiro: o leitor com entradas hostis — o corte em todo ponto, o
    tamanho do dado e o do Spec ID que mentem, o algoritmo desconhecido, a
    conta que estoura (0, 3, 9, `u32::MAX`), o resumo repetido, o PCR 24, o
    evento sem o SHA-256, o primeiro evento errado, a viva que não continua a
    cópia, que tem menos eventos, de outra versão, com bytes a mais, ou com a
    contagem `u64::MAX`, e vinte mil registros e tabelas estragados e
    cortados ao acaso —, sem pânico; as faixas da entrega (o bloco na RAM, no
    buraco do mapa, cruzando a reservada, num mapa que dá dois tipos aos
    mesmos bytes; a viva fora da reservada ou sem lugar para o cabeçalho); os
    vetores do fecho; a linha do boot medido conferida pelo `xtask`.
  - Bancadas: `cargo xtask iniciador`, nas duas arquiteturas, confere pela
    linha do kernel que ele fez o fecho, conferiu o registro, e que o PCR 8
    lido é `E(E(0, ev(M)), ev(fecho))` com o M do slot A, a conta feita no
    hospedeiro — no x86, a sonda agora espera essa linha, e não a da tela;
    `cargo xtask persistencia`, o cenário `a falha logo antes do fecho`: um
    plano de queda novo cai logo antes do fecho, pela falha fatal (o
    `system.info` do post-mortem diz `closure: done`, `closure_via: fatal`)
    e, no x86, pelo pânico (a serial diz o fecho depois do relato); `cargo
    xtask identidade`: no boot recusado (o disco clonado, a cópia estragada,
    sem o selo) o fecho foi feito pelo boot, e sem o TPM, `no_tpm`.
- **Medido.** No x86, pela suíte (o OVMF, o iniciador e o `swtpm`): o
  registro conferido — 29 eventos copiados, 2 somados da tabela viva (os do
  `ExitBootServices`, no PCR 5), 1 evento no PCR 8, o do M —, e o PCR 8 o
  esperado. No ARM pelo AAVMF (`cargo xtask iniciador`, a suíte inteira, 1194
  casos, sobre o mapa da UEFI): 24 eventos, 2 somados, o PCR 8 esperado. No
  x86, o kernel de produção da mesma sonda: o PCR 8 lido igual à conta do
  hospedeiro. No ARM pelo `-kernel`, sem entrega: `event_log: no_handoff`,
  `pcr8: no_expectation`, e o PCR 8 `8448a6bc…`, o vetor de `E(0,
  H(FECHO))`. `cargo xtask medicao medida` continua passando nas duas
  arquiteturas (os 7 casos), e o cenário novo da persistência nas duas
  (no ARM, só a falha fatal: a serial do pânico é a do canal).
- **As mutações**, uma de cada vez, restauradas, todas reprovadas:
  - o fecho pulado: `o fecho do boot` (o boot não fechou), o registro (o PCR 8
    não é o esperado) e o idempotente;
  - o fecho no PCR 9: `o fecho do boot` (o PCR 8 do TPM não é o que o fecho
    deixou) e o registro;
  - o fecho antes do selo e da abertura: `o fecho do boot` (antes de a
    abertura terminar);
  - o fecho só com a persistência disponível: `cargo xtask identidade`, o
    disco clonado (o fecho `pending` no boot recusado) — a suíte, com a
    persistência aberta, não o vê;
  - o pânico sem o fecho e a falha fatal sem o fecho, cada um: o cenário da
    persistência (a serial do pânico sem o fecho; o post-mortem com o fecho
    `pending`);
  - o leitor que dobra os eventos finais (a viva lida do começo): o caso da
    junção no hospedeiro, e `registro_confere_com_os_pcrs` no x86;
  - a validação da entrega desligada, em quatro: o bloco sem a cobertura pelo
    iniciador, o bloco sem a conferência das outras regiões, a viva fora da
    reservada e a viva sem a conferência das outras regiões — os casos das
    faixas no hospedeiro. A primeira rodada da terceira **sobreviveu**: a
    conferência das outras regiões cobria também a da própria tabela, e a da
    região era redundante; agora a das outras exclui a da tabela, e cada uma
    vale por si.
- **O que a I3 não faz.** Não sela nada com política medida, não muda a
  conferência dos selos, não decide nada pelo registro nem pelo PCR 8 (a
  C-4(f)), não reordena o boot (a rede antes do fecho fica inventariada), e
  não trata a falha depois de medir no iniciador (o adversário, 1(c)): fica
  para a I4.

##### I4.0, I4.1 e o barramento cifrado (feitos, 7/12/2026)

A primeira parte da C-1 (b) e da C-2 (b') fechadas em 7/12/2026 — ver [a
fechada](#r13-boot-a-c-1-a-c-2-a-c-3-e-a-c-4-fechadas). Nada sela pela
configuração medida ainda: isso é a I4.2 e a I4.3.

- **O barramento (A1).** O bloco privado de todo selado da âncora anda
  cifrado pela sessão salgada: o `inPrivate` do `TPM2_Load` e o `outPrivate`
  do `TPM2_Create` — as sementes do ICP-5, o selado da identidade e o selo
  medido. O selo e o formato não mudam. O teste de transcrição confere que
  nenhum quadro traz o bloco em claro.
- **I4.0.** O `TPM2_PCR_Reset` (`Ancora::reiniciar_pcr`) só existe com a
  feature `modo-teste` da âncora, que só a `modo-teste` do kernel liga; a
  suíte simula boots no PCR 23. A seleção dos selos medidos é a constante
  {0, 2, 4, 7, 8} (`selo::PCRS_DOS_SELOS`), e a âncora recusa selar,
  conferir e abrir com o PCR 16 ou o 23 fora da `modo-teste`
  (`Erro::SelecaoReiniciavel`). A compilação de produção é a sem
  `modo-teste`, `quedas` e `imagem-de-bancada` (feature nova, sem efeito até
  a I4.3); só ela se publica (`cargo xtask publicar`), sem herdar os
  `RUSTFLAGS` do ambiente, com o config do cargo conferido antes e o ELF
  conferido depois — nenhum símbolo `duke::testes::`, `duke::quedas::`,
  `reiniciar_pcr` nem `trocar_de_teste`. O `cargo xtask invariantes`
  confere as features da âncora pelo grafo resolvido (`cargo tree` do
  kernel nos dois alvos), e não pelo texto dos manifestos.
- **I4.1.** O kernel lê `/etc/duke` uma vez no boot, inteiro menos `rede` e
  `imagem`, numa instantânea; calcula o `C` na forma da §1.2
  (`atualizacao::configuracao`, os vetores congelados) e estende o PCR 8 com
  `Duke configuracao v1 ‖ arquitetura ‖ C` antes de qualquer leitor e de
  qualquer selo, fora do braço da GPT. A medição é uma por boot: a segunda
  chamada só avisa. Os leitores — o registro das chaves de atualização, os
  agentes, os administradores, os editores, os domínios, as fontes de hora,
  a política, as pessoas e a chave da imagem — leem os bytes medidos pelo
  `Arquivo`, e os caminhos são privados ao módulo; os dois segredos saem uma
  vez, e o resumo fica. A raiz que existe e não se lista (um link, um nó de
  dispositivo) é o estado 2, ilegível, e não ausente. Os limites da
  instantânea (64 entradas, nível 4, 255 bytes de caminho) são os do
  hospedeiro, conferidos nas bordas.
- **O PCR 8 esperado** passa a `E(E(E(0, H(ev(M))), H(ev(C))), H(FECHO))`
  (com o slot) e `E(E(0, H(ev(C))), H(FECHO))` (pelo `-kernel`, agora
  `expected`). A fórmula é uma só: o `ev(C)` entra na conta estendido ou
  não, e um `ev(C)` que o TPM não estendeu dá `Diferente`. Os vetores da I3
  acima (`54b25464…`, `8448a6bc…`) eram sem o `ev(C)`; o novo vetor do
  `xtask`, M `00..1f` e C `22..22` no x86_64, é
  `655f6c762b7f1651e1f5832fe19bb0b13c22714624e96193d7b6812188341f69`. O C do
  disco de testes da suíte é
  `280834dc565ca01dce497aa55374c2f310cc291add0a7d77ebe0812f414bb52f` (10
  entradas). `cargo xtask iniciador` no x86_64: o PCR 8 lido é
  `E(E(E(0, ev(M)), ev(C)), fecho)`.
- **`system.info`**: `measured_boot.configuration` com o `C`, o evento, a
  raiz e as entradas (sob `privado/`, só o caminho e o estado).
- **A revisão adversarial.** O adversário do lote achou o barramento
  correto e nenhum símbolo de teste no ELF de produção, e seis baixos (B1 a
  B6). O B1, o B2, o B3, o B5 e o B6 foram corrigidos, com dez mutações
  mortas; a linha de rodadas se encerra aqui (6.2), porque só achou o que é
  baixo. Ficam como requisitos da I4.3:
  - (B4) a decisão sobre o arquivo da chave vem da lista da instantânea —
    uma entrada `privado/chave`, ou um ancestral no estado 2, não é
    "ausente" —, e não do erro do leitor;
  - (I1) a abertura do selo exige `Evento::Estendido`, e a EK fica fixada
    antes de `medir()`;
  - (I3) a precedência de `/etc/duke/privado/chave` sobre o selo vai para
    baixo da `imagem-de-bancada`.
- **A CI 621 (8/12/2026).** Três jobs reprovaram no `0e91697`, por duas
  causas, as duas reproduzidas na máquina local antes da correção:
  - o cenário da persistência "o TPM que demora a responder", pela CRB: o
    `medir()` vinha antes da régua do civil, e sem a frequência do contador
    a espera do evento no PCR 8 era o teto em voltas, não os 30 s — o TPM
    parado venceu o teto e o PCR 8 saiu fora do esperado. A régua passou a
    ser medida logo antes (`hora::iniciar_a_regua`);
  - o caso "o unseal que mente no barramento", na suíte 3/3 das duas
    arquiteturas: o injetor de falhas perdia a resposta anterior do
    `TPM2_Unseal` (dezesseis vagas para mais de dezesseis códigos), e a
    repetição armada não acontecia. A âncora nunca aceitou uma repetição;
    o injetor tem agora 32 vagas, sai a usada há mais tempo, e a repetição
    sem resposta anterior é um erro, nunca a resposta boa.
- **A CI 623 (8/12/2026).** Um job reprovou no `5b27600`: o caso "a janela
  de outro principal não cobre o terminal da senha" (`Tela virtio-gpu
  (aarch64, 2/2)`) leu o pixel "de antes" no meio do redesenho do Terminal.
  A janela se redesenha inteira a cada linha nova — a moldura pinta tudo na
  cor da borda e só depois o título —, sem quadro duplo, e a proteção que
  sobe a janela compunha o título pela metade. Era o teste, não a proteção:
  o caso agora espera a descrição do Terminal terminar no pedido da senha
  (o último passo do desenho, depois do dano) antes de ler o pixel, e
  registra os dois pixels se reprovar. Uma sonda local, com o redesenho
  atrasado de propósito, reprovou o caso antigo em 2 de 3 rodadas e passou
  o novo nas 3. A CI 624 (`7b38a79`, sem a correção) reprovou o mesmo caso
  no x86_64; a CI 625 (`b866f02`) passou nele nas duas arquiteturas.
- **A CI 625 (9/12/2026).** Um job reprovou no `b866f02`: o caso "a base no
  teto não se compacta em laço" (`Testes (x86_64, suite 1/3)`) achou a
  partição de estado cheia. Era o teste: toda tentativa de compactação
  audita um `persistence.compact`, também a que não cabe, e o laço do caso
  não gravava essas auditorias; com uma tentativa que não coube e duas que
  couberam, os três registros pendentes não cabiam na folga de um ou dois
  setores do teto. Cada tentativa agora parte de uma região inteira, com a
  auditoria gravada, e no teto só fica pendente a da última compactação.
  Uma sonda local, com o laço forçado a começar abaixo da base, reprovou o
  caso antigo com a partição cheia e passou o novo.
- **A CI 626 (9/12/2026).** Verde no `ae1f7df`, com a correção acima: os 48
  jobs passaram, entre eles `Testes (x86_64, suite 1/3)`, o do caso da base
  no teto.

##### I4.2, os blocos do selo em dois estágios (feitos, 8/12/2026)

A segunda parte da C-2 (b') fechada em 7/12/2026, com a (e2) — ver [a
fechada](#r13-boot-a-c-1-a-c-2-a-c-3-e-a-c-4-fechadas). São blocos da âncora:
o kernel ainda não os usa, e `selo.rs`, o boot e o nascimento ficam como
estavam, até a I4.3.

- **As políticas** (`ancora::estagios`). Uma lista de passos faz a conta e
  manda os comandos: o S1 é `[Pcr, SoUnseal]`, a política da I1 sem mudança,
  e guarda a senha `P` do índice de geração; o S2 é `[Pcr, Nv, SoUnseal]`, a
  identidade presa à medição e ao `PolicyNV` **igual** à geração, autorizado
  por `P` pela sessão salgada da âncora. O índice é o do ICP-5, com o mesmo
  nome, os mesmos atributos e a mesma senha: nada migra. Os passos são os da
  I1 e o do cofre, as mesmas fórmulas (`medida::passo_pcr`,
  `cofre::passo_nv`); a conta do S2 confere com a feita à mão, com as
  constantes da especificação.
- **Selar e abrir.** `selar_s1` sela a senha de um `Geracao`; `abrir_s1`
  devolve o índice com a senha que saiu, ainda **não** conferida — a leitura
  autenticada do índice com ela é a conferência (`TPM_RC_BAD_AUTH`, sem
  bloqueio). `selar_s2` não pede `P`, nem que o índice esteja na geração: o
  S2 de `k+1` se sela antes do avanço. `abrir_s2` prova os três passos numa
  sessão de política salgada nova. O caminho do TPM é o de todo selado da
  âncora — o `TPM2_Create` e o `TPM2_Load` passam por um só lugar
  (`Ancora::selar_pela_politica`, `Ancora::carregar`), com o segredo e o
  bloco privado cifrados; o barramento não foi refeito. `Geracao::tem_a_senha`
  compara a senha em tempo constante, sem expô-la: é a segunda conferência
  do boot (a identidade dá a `P` do S1 que abriu).
- **A área v2** (`ancora::area`). Duas cópias de 16 setores; o tamanho da
  entrada sai da versão do cabeçalho (`area::tamanho_da_entrada`), e não de
  uma constante no meio do código — o ponto de extensão, se a C-ORIGEM
  pedir um campo novo antes de o lote I4.3–I5.2 ir à linha. Uma versão
  desconhecida é cópia estragada. `ler` recusa o reservado, o tipo, a
  geração num S1, os tamanhos e todo byte fora dos campos; `DUKEIDT1` num
  dos dois setores da v1 é `Leitura::SemMedicao`.
- **A decisão v2** (`area::decidir`). A v1 recusa antes de tudo
  (`Recusa::SemMedicao`, "reinstale"); duas cópias inteiras com a EK ou a
  pública diferentes recusam; entradas e sequência diferentes não. O resto
  é a tabela da v1. `Decisao::Abrir` não escolhe cópia: as duas se **unem**
  (`area::unir`), as da primeira na ordem e as da segunda que faltam, as
  iguais uma vez só, até 32.
- **As candidatas** (`area::abrir_pelas_candidatas`, A12), função pura sobre
  o resultado de cada tentativa: cada S1 com o `d₂` de agora, na ordem da
  união; para o que abre e lê o índice, cada S2 da geração lida com o `d₃`
  dela. Uma tentativa que falha descarta só aquela candidata, a senha do S1
  sai de uso antes do seguinte, e a recusa vem só depois de todas —
  "nenhum S1" (a versão ou a configuração não são as aprovadas) ou "nenhum
  S2" (nenhum selo da identidade confere) —, com as contas para a auditoria.
- **Os casos** (`ancora/tests/estagios.rs`, contra o `swtpm`; `tests/area.rs`,
  sem TPM). O S1 abre só na medição, também depois do avanço do índice; o
  S2 recusa com o índice avançado (`TPM_RC_POLICY`), com outro `k` escrito ao
  lado (antes do TPM, ou `TPM_RC_INTEGRITY` com a política refeita), com
  outra medição (`TPM_RC_VALUE` no `PolicyPCR`) e com outra `P`
  (`TPM_RC_BAD_AUTH`, o contador do bloqueio parado); o `TPM2_NV_ChangeAuth`
  do índice é recusado pela política e pela senha, e a senha continua a de
  antes; a transcrição não traz `P`, a identidade, a semente nem o bloco
  privado do S1, do S2 e de uma semente, em `selar` e em `abrir`; o bloco de
  uma semente abre com `P` fora da medição (o resíduo da §8.2: o que guarda
  as sementes é o bloco não vazar); a forjada na frente não esconde a
  verdadeira; as cópias unidas abrem no meio da gravação; e, no avanço do
  índice, com `S2(k)` e `S2(k+1)` lado a lado, abre exatamente um em cada
  geração.
- **As mutações**, uma de cada vez, restauradas e conferidas pelo SHA-256 —
  as dez mortas, cada uma por um caso que confere o efeito: o S2 sem o
  `PolicyPCR` (a outra medição abre); o S2 sem o `PolicyNV` (o índice
  avançado, outro `k` ao lado, a `P` errada e o avanço abrem); `EQ` →
  `UNSIGNED_GE` (o S2 de `k` abre depois do avanço); o S1 com o `PolicyNV`
  (o S1 não se faz, e nada abre); a união trocada pela primeira cópia (o S2
  de `k+1`, só na cópia nova, some); a EK não comparada (as cópias de outra
  EK se unem); o `TPM2_Load` sem a cifra e o `TPM2_Create` dos estágios sem
  a cifra (a transcrição); e a ordem parando no primeiro S1 e no primeiro S2
  que falham (a forjada na frente esconde a verdadeira).
- **A revisão adversarial** (8/12/2026). Nenhuma falha no código; um achado
  médio de teste e dois baixos, os casos em `ancora/tests/adv_i42.rs`:
  - (M1) a segunda conferência — `Geracao::tem_a_senha(HKDF(I'))` — não
    tinha caso: em todos, a pública da área era a da identidade verdadeira,
    e `tem_a_senha` sempre dava `true`. Contra o swtpm, quem escreve no
    disco e tem o dono com a senha vazia sela `S2'(μ, k; I')` sem `P` e
    troca a pública da área nas duas cópias; o S1 verdadeiro dá a `P` que
    abre `S2'`. Só com a pública, o boot abre com a identidade do atacante —
    a pública da área não é autenticada; a derivação pega. Dois casos novos
    matam as duas mutações que viviam: `tem_a_senha` → `true`, e
    `tem_a_senha` comparando só os 16 primeiros bytes;
  - (B1) `s2_descartados` contava tentativas: com duas cópias, cada uma com
    o seu S1 da mesma medição, o mesmo S2 se tentava de novo, e a conta da
    auditoria chegava a 16 × 16. Cada S2 agora se tenta uma vez só, pelo
    primeiro S1 que lê a geração — todo S1 que lê o índice dá a mesma senha
    e a mesma geração —, e a conta é de candidatas;
  - (I1) o `Debug` de `Aberta` mostrava a identidade; agora mostra só as
    contas.

  O resto resistiu: o índice pela senha (`NV_Write` 0x82; os outros 0x282),
  pelo dono (0x149) e pela semente do journal (0x9A2, o bloqueio parado);
  `ler` com 40 000 cópias hostis, sem pânico, e as aceitas canônicas; a
  ordem em 5 000 uniões sorteadas, contra uma referência escrita a partir
  da §2.3. A linha de rodadas se encerra aqui (6.2): depois da correção, só
  ficam os baixos abaixo, para a I4.3.
- **O que fica para a I4.3**, sobre estes blocos:
  - o boot lê as duas cópias de 16 setores, `decidir` v2, a EK da `Uniao`
    na conexão, e chama `abrir_pelas_candidatas` com o TPM nas tentativas:
    no S1, `abrir_s1` e a leitura autenticada do índice com a senha; no S2,
    `abrir_s2` e as duas conferências — a pública da área e
    `Geracao::tem_a_senha(HKDF(I'))`;
  - a `Geracao` de cada tentativa sai de uso dentro da tentativa ou no fim
    da ordem, e apaga a senha ao sair; nenhuma cópia dela fica fora;
  - as contas de `Aberta` e de `RecusaDasCandidatas` vão para a auditoria,
    depois do `policy.load` do boot;
  - a área v1 no disco é recusa (`Recusa::SemMedicao`): o nascimento e a
    abertura v1 saem do boot junto com `selo.rs`;
  - o S2 de `k+1` se sela antes do avanço, e a área com os dois se grava
    antes dele (a ordem da §2.4 do desenho);
  - (B2 da revisão) só a recusa que é da candidata a descarta — `BAD_AUTH`,
    `POLICY`, `VALUE`, `INTEGRITY`, o selado estranho e as duas
    conferências. O índice apagado, `TPM_RC_RETRY`, a memória do TPM e o
    transporte interrompem a ordem com o erro deles (as tentativas passam a
    `Result<Option<_>, Erro>`), e não viram "a versão ou a configuração não
    são as aprovadas";
  - o caso de boot tem a pública da área trocada, para chegar à segunda
    conferência;
  - a mutação de `tem_a_senha` entra na lista das mutações do boot.

##### I4.3, o nascimento e a abertura medidos no kernel (feitos, 8/12/2026; lote da troca)

A terceira parte da C-2 (b') fechada em 7/12/2026, com a (e2) e a C-4
(a)+(b)+(f1)+(g) — ver [a
fechada](#r13-boot-a-c-1-a-c-2-a-c-3-e-a-c-4-fechadas). **Do lote da troca**
(I4.3 a I5.2): vai à linha oficial com a I4.4, a I5.1 e a I5.2, depois da
validação do lote inteiro. Sozinha, ela quebra a atualização A/B com a
identidade nascida: a versão nova não abre o selo da velha até a (b1) (a
I5.1).

- **A abertura** (`kernel/src/selo.rs`, `persistencia::abrir_o_selo_medido`).
  As duas cópias de 16 setores, `area::decidir` v2, a união; a conexão com a
  EK da área; o `ev(C)` deste boot estendido (o I1); a medição de agora pela
  leitura autenticada de {0, 2, 4, 7, 8}; e `abrir_pelas_candidatas` com o
  TPM: no S1, `abrir_s1` e a leitura autenticada do índice com a senha; no
  S2, `abrir_s2` e as duas conferências — a pública da área e
  `tem_a_senha(HKDF(I'))`. A `Geracao` de cada tentativa vive dentro dela e
  da ordem, e apaga a senha ao sair: nenhuma cópia de `P` sai da abertura.
  A área v1 é recusa, "reinstale"; o nascimento e a abertura v1 saíram do
  kernel (o `SeladoDaIdentidade` da âncora fica, sem uso no kernel). A área
  **não se repara no boot**: com as cópias diferentes, a abertura pede o
  reparo na auditoria, e reparar é reconstruí-la do journal (o passo R, a
  I4.4).
- **O B2** (`ancora::area`). As tentativas passam a
  `Result<Option<_>, E>`, e a ordem a `Result<Aberta, FalhaDasCandidatas<E>>`:
  só a recusa da candidata a descarta (`da_candidata`: `BAD_AUTH`,
  `POLICY`, `VALUE`, `INTEGRITY`, pelo código base, e o selado estranho; as
  duas conferências), e o resto — o índice apagado, `TPM_RC_RETRY`, a
  memória do TPM, a resposta que não autentica, o transporte — interrompe
  com o erro dele.
- **O nascimento medido** (§2.5, `persistencia::nascer_no_selo_medido`):
  a configuração sem estado 2 (A11); a EK deste boot; a chave sorteada; a
  `μ₀` lida; o gancho da C-4 e a fórmula do PCR 8 antes de qualquer escrita;
  o índice de geração **definido aqui**, avançado e lido (`k₀`); o S1 e o
  S2 selados e abertos de volta (o S1 dá a `P` e lê `k₀`, o S2 dá a `I`); a
  cópia 0 gravada, descarregada e relida; a 1. A persistência acha o índice
  e o journal sem geração, e segue sem mudança. Os pontos de queda novos:
  `IndiceDefinido` (41), `SelosFeitos` (42), `PrimeiraCopiaV2` (43) e
  `SegundaCopiaV2` (44); os 27 a 29, do nascimento v1, saíram e não voltam.
- **O gancho da C-4** (`kernel/src/boot_medido.rs`). A compilação de
  produção — sem `modo-teste`, `quedas` e `imagem-de-bancada` — recusa todo
  nascimento até a (g) ("a conferência do boot medido não existe nesta
  versão"). As de bancada aplicam o mínimo: o `ev(C)` estendido e os PCR 0,
  2, 4 e 7 diferentes de zero. A fórmula do PCR 8 (`E(E(0, H(ev(M))),
  H(ev(C)))`, com o `M` do slot, pelo `registro_tcg::evento_esperado`) vale
  em toda compilação. Na suíte, os dois vereditos são injetados
  (`injetar_de_teste`), e as funções puras se conferem com medições
  sintéticas.
- **O arquivo 9** (A2 (a), e o B4). A decisão sobre
  `/etc/duke/privado/chave` vem da lista da instantânea
  (`configuracao::presenca`: listada, ausente, ou ilegível por ela, por um
  diretório acima ou pela raiz), e não do erro do leitor
  (`identidade::decidir_a_chave`). Na produção, todo arquivo que não é
  ausente é recusa, antes do selo; nas de bancada, o listado se lê, e o
  ilegível recusa. As imagens de bancada do `xtask` (`build` sem a suíte, a
  fumaça da rede principal, a bancada da atualização) passam a
  `imagem-de-bancada`; a de produção é só a do `publicar` e a dos cenários
  de produção da bancada da identidade.
- **A EK deste boot** (o I1). Antes da medição, `selo::fixar_a_ek_do_boot`
  fixa a EK da área; o `ev(C)` se estende numa âncora só dele, com a EK
  conferida antes de qualquer sessão (`fecho::estender_evento_com_recuo`,
  agora com a EK), nas duas tentativas. Sem área, a EK que respondeu fica
  fixada, e o nascimento conecta com ela. O fecho não usa esta EK: ele
  fecha com qualquer TPM que responda — senão uma área com outra EK
  deixaria o PCR 8 aberto.
- **A auditoria e o `system.info`** (A2 (b)). Como `system.identity`,
  depois do `policy.load`: o nascimento ("nascida neste boot"); a abertura
  sem estado anterior ("aberta sem estado anterior: reinstalacao ou
  injecao"), quando a partição não tem journal **desta** identidade — nenhum,
  ou só o de outra, que não abre com a cifra dela; as candidatas descartadas
  (o tipo e o número); o pedido de reparo; e a recusa, com as contas das
  candidatas no detalhe. O `system.info` diz `identity.previous_state` e
  `identity.notice`. É aviso, e não decide nada.
- **A linha de base `C_a`** (§2.5, passo 6, e §8.1). A entrada
  `ATUALIZACAO_ESTADO` ganha um quarto campo, as configurações aprovadas
  (`C_a`, e o `C_c` depois dele): as do journal, ou, num journal sem elas, o
  `C` medido neste boot — a linha de base. Só servem às funções de selar;
  nada aceita ou recusa uma configuração por elas. Uma entrada de três
  campos se lê como antes, sem elas.
- **[B] desta entrega**: a abertura sem estado anterior pela falta de
  journal desta identidade na partição
  (`persistencia::ha_journal_desta_identidade`: um registro que abre com a
  cifra que ela dá), que é o que "a persistência não acha journal" diz — a
  magia de um registro (`ha_journal`) só decide a área (`decidir`); o reparo
  fora do boot; o índice da suíte (`0x0180_D0EE`)
  para os nascimentos de teste, apagado no fim de cada caso.
- **O resíduo da C-ORIGEM** (§8.6, pendente com o dono): a identidade
  injetada por quem tem o dono do TPM abre, e só o aviso e a pública a
  denunciam. O caso `a_identidade_injetada_abre_sem_estado_anterior` o
  documenta; nenhuma alternativa da §8.6 foi implementada.
- **Os casos** (`kernel/src/testes/selo_medido.rs` e
  `testes/configuracao.rs`; `ancora/tests/area.rs` e `estagios.rs`). Nove
  casos novos da suíte, nas duas arquiteturas; os quatro da identidade v1
  saíram, cobertos por eles. A bancada da identidade (`cargo xtask
  identidade`), na área v2, com onze cenários nas duas arquiteturas: as
  quedas em `IndiceDefinido` e `SelosFeitos` e a primeira descarga perdida
  recusam, "reinstale"; com uma cópia, a abertura sem estado anterior e o
  pedido de reparo; o disco velho no TPM limpo, nenhum S1; e os dois
  cenários da compilação de produção — não nasce pelo firmware com o TCG2,
  e recusa a chave em arquivo; a de bancada nasce no mesmo TPM e usa a
  chave.
- **As mutações**, uma de cada vez, restauradas e conferidas pelo
  SHA-256 — as quinze mortas, cada uma pelo caso que confere o efeito: sem
  `HKDF(I) = P` e com `tem_a_senha` → `true` (o S2 forjado passa); sem a
  pública (a pública trocada abre); o nascimento sem o gancho e sem a
  fórmula (o veredito injetado não recusa); a fórmula pura que aceita
  qualquer PCR 8; o 9 lido na produção (a tabela); a produção nascendo com
  o mínimo (a bancada: a produção nasce pelo TCG2); sem o aviso (a
  abertura sem journal e a injetada não o dizem); o estado 2 aceito; todo
  erro da candidata (o índice apagado e o barramento viram "a versão não é
  a aprovada"); a abertura sem o `ev(C)` estendido; o ancestral ilegível
  como ausente; o mínimo sem os PCR zerados; e o `ev(C)` sem a EK fixada.
- **O que não se fez**: o programa EFI das extensões no AAVMF
  `no-secboot` (pede um programa EFI novo; o mínimo que não é a (g) fica
  documentado pelo cenário da produção, que recusa mesmo com o TCG2
  medindo); a injeção pela bancada no disco legítimo (fica o caso da
  suíte, que faz o mesmo contra o TPM da suíte, sem o `tpm2-tools`); a
  configuração com estado 2 no primeiro boot pela bancada (a imagem do
  `provisionar` não monta um link; fica o caso da suíte).
- **O que fica para a I4.4**: o passo R — a área reconstruída de `L` e de
  `k`, depois de `persistencia::abrir`, com o reparo que este boot só
  pede; o S2 de `k+1` selado antes do avanço, e a área com os dois gravada
  antes dele (a ordem da §2.4); as contas das candidatas na auditoria (o B4
  da revisão abaixo); e a bancada da atualização (`cargo xtask
  atualizacao`), que muda a versão com a identidade nascida, só volta a
  passar com a (b1) da versão (a I5.1).
- **A revisão adversarial** (9/12/2026). Um achado médio e quatro baixos;
  nenhum abre autoridade, nenhum é [C]:
  - (M1) o aviso da abertura sem estado anterior sumia se quem injeta a
    identidade (a C-ORIGEM) deixasse o journal de antes no disco: a magia do
    registro bastava para "com estado anterior", o `system.info` dizia
    `previous_state: true`, e a persistência, sem nenhum registro que abrisse
    com `I'`, começava um journal novo por cima do de antes. O aviso agora sai
    da falta de journal **desta** identidade. O resíduo da §8.6 continua o
    mesmo, e o aviso volta a denunciá-lo; o journal de antes, sobrescrito pela
    identidade injetada, é parte dele e fica com a C-ORIGEM;
  - (B1) um bloco privado malformado numa candidata forjada (`TPM_RC_SIZE`,
    `TPM_RC_INSUFFICIENT`) interrompia a ordem e escondia a verdadeira: o
    privado sem a forma da integridade é `SeladoEstranho` antes do `Load`
    (`ancora::medida`);
  - (B2) a escuta do barramento no caminho do kernel tinha saído com os casos
    v1: `o_selo_medido_nao_passa_pelo_barramento` procura a identidade e a
    `P` no nascimento e na abertura;
  - (B3) o I1 não tinha caso de ponta a ponta:
    `a_ek_da_area_vale_para_a_medicao_e_o_nascimento` mata as duas mutações
    que viviam (a EK da área sem efeito, e o nascimento sem a EK do boot);
  - (B4) as contas das candidatas na auditoria não têm leitor (a mutação que
    as tira sobrevive), uma ordem interrompida as perde, e a recusa
    `NenhumS2` diz sempre "s1 0": fica para a I4.4.

  O resto resistiu: a abertura, a vida de `P`, a produção contra a bancada
  (o arquivo 9 incluído), a área v1, as quedas 41 a 44, a EK antes da
  medição, a `C_a`, e a ordem e os segredos da auditoria. A linha de rodadas
  se encerra aqui (6.2): depois das correções, só fica o B4, baixo.

##### I4.4, a geração com a identidade (feita, 9/12/2026; lote da troca)

A quarta parte da C-2 (b') fechada em 7/12/2026 — ver [a
fechada](#r13-boot-a-c-1-a-c-2-a-c-3-e-a-c-4-fechadas) —, pelo desenho da
R13-I4, §2.4, §8.3 e §8.4. **Do lote da troca**: vai à linha oficial com a
I5.1 e a I5.2, depois da validação do lote inteiro. Tudo [B] dentro da
decisão fechada: nenhum tipo de evento, nenhum registro do journal e nada do
índice do ICP-5 (o nome, os atributos, a senha) mudam de semântica.

- **O selo ativo** (`kernel/src/selo.rs`, `Ativo`). A identidade que veio
  do selo — aberta ou nascida — deixa onde ela mede e sela, a medição deste
  boot (`μ_boot`, que `persistencia::abrir_o_selo_medido` e o nascimento
  agora devolvem) e se a área pede o passo R (as cópias diferentes, ou
  candidatas descartadas). Com a chave da imagem, nada muda: a geração anda
  sem a área.
- **O conjunto vivo** (§3.1). `selo::conjunto_vivo` é
  `L = {M_a, M_c?} × {C_a, C_c?}`, do estado da atualização e das
  configurações aprovadas do journal; sem estado, a versão deste boot, e
  sem configurações, o `C` medido — as linhas de base. **A área nunca é a
  fonte de `L`**: a área nova é selada inteira a partir dele, com a EK da
  âncora e a pública em uso, e nenhuma entrada do disco passa para ela. A
  previsão (`selo::prever`) é a dos PCR do firmware lidos pela âncora e do
  PCR 8 pela fórmula do nascimento (`boot_medido::pcr8_esperado`, a mesma
  conta), com o `ev(M)` montado só na conferência do registro
  (`registro_tcg::evento_do_manifesto`) e o `ev(C)` só na configuração
  (`configuracao::evento_de`) — o que o `cargo xtask invariantes` confere. **Nesta versão a área sela só `(M_a, C_a)`** (`selo::selados`):
  a (b1) da versão (a I5.1) acrescenta o `M_c`, e a da configuração (a
  I5.2), o `C_c`.
- **A ordem A1–A6** (`persistencia::concluir_a_proxima`), com a ordem das
  gravações na mão do começo ao fim: o A1 é o registro da operação de hoje
  [A]; o **A2** (`area_da_proxima`), a área com o S1 e os S2 de `k` e de
  `k+1` para cada medição viva, a cópia 0 gravada, descarregada e relida, e
  depois a 1 (A10) — uma escrita que falha deixa a persistência
  indisponível, sem avançar, e o boot completa; o A4 e o A5, os de hoje; o
  **A6** (`limpar_a_area`), a área só com o S1 e o S2 de `k+1`, dos mesmos
  selados — uma falha só avisa, e o passo R refaz. O A3 (o controle de
  boot) é da I5.1. **Um pendente por vez**: o `Selagem::pendente` posto com
  o A1 e tirado com o A5, e um avanço com outro pendente é recusa — a
  segunda rede, porque toda falha depois do A1 já deixa a persistência
  indisponível.
- **O gatilho pela transição** (§8.4). `selar_para_a_proxima` avança na
  lápide de uma chave **ou** quando o estado da atualização que o registro
  grava encolhe `L` contra o do journal (`conjunto_vivo_depois`): a
  transição, e não o tipo da entrada. Crescer não avança. O A2 sela para
  esse `L₁` — o do estado que o registro grava —, e não para o da memória,
  que só vira o novo depois da gravação (`Proxima::vivos`). Neste lote, pelo
  caminho das operações (a armação e o cancelamento pelo quórum); a
  confirmação e a volta, que o kernel grava em registro próprio
  (`slots::registrar_no_journal`), ganham o gatilho com o A3 na I5.1.
- **O passo R** (`abrir_a_selagem`). Antes de completar um avanço
  (`(Some(c), Some(p))` com o índice em `c`), a área reconstruída de `L₁` e
  do journal — o S1 e os S2 de `c` e de `p` — nas duas cópias relidas; sem
  ela, a geração não avança e a persistência fica indisponível neste boot.
  Depois do avanço — ou sem nenhum —, a área conferida com o conjunto vivo
  (`a_area_confere`: as duas cópias iguais, a EK e a pública, e só um S1 e
  um S2 da geração de agora por medição) e reconstruída se não é a que ele
  pede, ou se a abertura pediu: o reparo que a I4.3 só pedia. Uma falha
  depois do avanço não impede o boot.
- **A auditoria do passo R** (A15). Como `system.identity`, pelo kernel,
  antes do registro de boot — que leva a auditoria que falta gravar, e é o
  A5 do boot: "a área do selo reconstruída do journal" (com as gerações), "o
  avanço da geração completado neste boot, de `c` a `p`", "a medição deste
  boot fora do conjunto vivo" (A4 (d): só sinaliza; o que o boot fora de
  `L₁` deixa de fazer é da I5.1 e da I5.2) e "a área do selo não foi
  refeita".
- **O B4 da revisão da I4.3** (`ancora::area`, `selo.rs`). A ordem
  interrompida leva as descartadas até o erro
  (`FalhaDasCandidatas::Interrompida(E, Descartadas)`), e a recusa vai à
  auditoria com elas ("descartadas antes do erro: s1 …, s2 …"); o
  `NenhumS2` diz os S1 descartados antes do que abriu, e não zero; e um
  caso lê o registro das descartadas da abertura na auditoria.
- **Os pontos de queda novos**: `AreaDaProximaSelada` (45, entre o A1 e o
  A2), `AreaDaProximaNaCopia0` (46, no meio do A2 e do passo R),
  `AreaAntesDaLimpeza` (47, entre o A5 e o A6) e `AreaLimpaNaCopia0` (48,
  no meio do A6). Os 18 (`GeracaoPendente`, entre o A2 e o A4) e 19
  (`GeracaoAvancada`, entre o A4 e o A5) ficam.
- **Os casos** (`kernel/src/testes/geracao_da_identidade.rs`, e um em
  `testes/selo_medido.rs`; `ancora/tests/area.rs`). Sete casos novos da
  suíte, nas duas arquiteturas, com o selo ativado sobre a identidade da
  suíte (`selo::ativar_de_teste`), o índice do cofre e um boot simulado no
  PCR 23 — o conjunto vivo é essa medição, e a previsão do PCR 8 se confere
  pura: a ordem A1–A6 vista logo antes do avanço, e a cópia de antes da
  morte que não abre mais; a morte com um corte em cada passo de A1 a A6
  (as escritas da área, o incremento recusado e o sem resposta, a
  confirmação que não grava), com o índice e a área da tabela das quedas
  logo depois e o passo R no boot seguinte; o passo R que reconstrói antes
  do avanço e vai para a auditoria no registro de boot; o registro da morte
  que falha sem área nova; duas mortes e uma anulação pelo quórum ao mesmo
  tempo; o conjunto vivo, o gatilho e a previsão puros; e o B4 (as contas
  na auditoria, no `NenhumS2` e na ordem interrompida). Os cortes de
  energia de verdade são da bancada da identidade (`cargo xtask
  identidade`), com o cenário novo da morte de uma chave e a energia
  caindo nos pontos 45, 46, 18, 19, 47 e 48: a identidade abre nos dois
  boots seguintes, a morte vale, a viva volta selada, e a área fica só com
  `k+1`. A política dessa bancada dá ao `sistema` as chaves de assinatura
  para isso. Os dois cenários da I4.3 que conferiam que o boot não mexia na
  área — uma cópia só depois da queda, e a cópia estragada — passam a
  conferir o reparo: o pedido e o passo R na auditoria, e as duas cópias
  inteiras e iguais depois do boot. A bancada da persistência usa a chave
  da imagem: nela a geração anda sem a área, como antes.
- **As mutações**, uma de cada vez, restauradas e conferidas pelo SHA-256 —
  as dez mortas, cada uma por um caso que confere o efeito: o avanço antes
  da A2 e a A2 com uma cópia só (as duas cópias com `k+1` antes do avanço;
  o corte no meio do A2 sem avanço); a A2 antes da A1 (o registro que falha
  não deixa área nova); o boot que só tenta o S2 da geração mais velha da
  área (o corte entre o A4 e o A5, e o caso do hospedeiro); o passo R que
  não reconstrói antes do avanço (as duas cópias com `k` e `k+1` depois
  do R); as três do B4 (a auditoria das descartadas, o `NenhumS2` com s1 0
  e a interrompida sem as contas); o gatilho pelo tipo da entrada (crescer
  não avança); e sem a limpeza (a área só com `k+1`).
- **O que não se fez**: o A3 e o boot fora de `L₁` com as sementes
  fechadas, o reinício ou a parada (A4 (b) e (c)) — da I5.1 e da I5.2; o
  gatilho na confirmação e na volta, gravadas fora das operações; e a
  medida do custo de selar de novo a cada transição na bancada (§8.4): a
  morte de uma chave com o selo sela três objetos a mais e grava a área
  quatro vezes.
- **A bancada da atualização** (`cargo xtask atualizacao`, x86_64): 18
  dos 20 cenários passam — os da chave da imagem, o cancelamento incluído,
  que agora avança a geração (§8.4); os dois da imagem de produção, com a
  identidade nascida (a versão nova que se confirma, e a que entra em pânico
  na tentativa), reprovam, como o desenho diz (§6): a versão nova não abre o
  selo da velha até a (b1) da versão.
- **O que fica para a I5.1**: o `M_c` em `selo::selados` (os selos de
  crescimento, S1 e S2 de `k`, na armação), o A3 com a `Vez` de `slots`
  tomada antes da `em_ordem`, o gatilho na confirmação e na volta
  (`slots::registrar_no_journal`), o boot fora de `L₁` (sem abrir as
  sementes, reinício) e o `cancel` da `μ` corrente; e a bancada da
  atualização, que só volta a passar com ela. A confirmação e a volta, quando
  avançarem, selam a área para o `L₁` do registro (`Proxima::vivos`), como o
  cancelamento.
- **A revisão adversarial** (9/12/2026, Opus, esforço máximo): dois
  achados baixos, nenhum [C], nada que abra autoridade.
  - **B1, latente:** o A2 selava a área para o conjunto vivo da memória
    (`L₀`), e não para o do registro (`L₁`, §2.4); o passo R do boot usa o
    do journal. Sem janela hoje (a área só sela `(M_a, C_a)`); na I5.1, com
    o `M_c`, uma cópia guardada da área manteria a versão cancelada abrindo
    a identidade em `k+1`. Corrigido: `selar_para_a_proxima` calcula `L₁`
    das entradas e o guarda em `Proxima::vivos`; a mutação que volta ao
    `L₀` morre pelo caso do gatilho, que ganhou a confirmação.
  - **B2:** quatro mutações (o gatilho só pela lápide, o R que avança sem
    as duas cópias, o R que sela para a medição do boot, o R sem a
    auditoria fora de `L`) sobreviviam aos casos da I4.4; três casos novos
    as matam.
  - **Resistiram:** os cortes e as falhas em cada passo de A1–A6 e do R; o
    índice à frente da área; o `S2` de uma geração morta; o nascimento por
    cima; uma área forjada ou de outro boot; um journal antigo dirigindo o
    R (a âncora recusa antes); a previsão contra a medição; a concorrência;
    a auditoria do R (depois do `policy.load`, sem segredo); a AUD-INUNDA
    (c) — a lápide vai no A1 e nada a reverte; a `I` zerada em todo
    caminho de `area_para`; a política da bancada, só da bancada e
    enumerada. O `pendente` é equivalente em todo caminho alcançável (toda
    falha depois do A1 rebaixa a persistência), e o boot fora de `L₁` não é
    alcançável na produção da I4.4.
  - A linha de rodadas da I4.4 se encerra (6.2 do `CLAUDE.md`).

##### I5.1, a (b1) da versão com a identidade (feita, 9/12/2026; lote da troca)

A quinta parte da C-2 (b') fechada em 7/12/2026 — ver [a
fechada](#r13-boot-a-c-1-a-c-2-a-c-3-e-a-c-4-fechadas) —, pelo desenho da
R13-I4, §2.4, §3.3, §3.5 e §6 (o bloco I5.1). **Do lote da troca**: vai à
linha oficial com a I5.2, depois da validação do lote inteiro. Tudo [B]
dentro da decisão fechada: nenhum tipo de evento, nenhum registro do
journal e nada do índice do ICP-5 (o nome, os atributos, a senha) mudam de
semântica; as operações e os nomes da auditoria são os de antes.

- **A área sela a candidata** (`selo::selados_de`): `{M_a, M_c?} × {C_a}`
  — a ativa e a candidata, na configuração ativa. O `C_c` é da I5.2.
- **A instalação (G1–G3, §3.5).** O registro da armação pelo quórum é o
  crescimento (`persistencia::Transicao::Crescimento`, de `selo::cresce`):
  sem morte e sem encolher, a área passa a selar um membro novo. Depois do
  registro (G1), a área com o S1 e o S2 da geração de agora para os membros
  do estado **que o registro grava** — a versão do slot conferido, e não a
  do controle — nas duas cópias relidas (`crescer_a_area`, o G2); e só
  então o controle aponta para a tentativa (`slots::depois_da_gravacao`, o
  G3). A área que não grava deixa a persistência indisponível, e o
  controle não aponta para a tentativa: o boot seguinte, na versão de
  antes, refaz a área pelo passo R e completa o controle pela reconciliação.
  A vez do slot é a da conferência da instalação, tomada antes da ordem.
- **A confirmação, a volta e o cancelamento (A1–A6, §2.4 e §3.3).** Os três
  encolhem o conjunto vivo, e o gatilho da I4.4 (a transição do estado no
  registro) os pega: a confirmação e a volta, gravadas pelo kernel num
  registro próprio (`slots::registrar_no_journal` →
  `persistencia::gravar_atualizacao`), levam no mesmo registro as vivas
  seladas para `k+1` e `SELAGEM_PENDENTE` (A1), como a morte de uma chave;
  o cancelamento já ia pelo registro da operação. Depois, a previsão de
  `L₁` — e se a medição deste boot está fora dele —, o **A3** — o controle
  de boot passa a dizer o estado do registro (`Proxima::estado`,
  `slots::controle_do_avanco`): na confirmação, "a nova"; na volta e no
  cancelamento, sem a versão que sai —, o A2 para o `L₁` do registro
  (`Proxima::vivos`, o B1 da I4.4), e só então o A4, o A5 e o A6. **O A3
  vem antes do A2** (a revisão adversarial da I5.1, M-1): `L₁` está contido
  em `L₀`, e toda medição para que o controle passa a apontar abre a área
  de antes em `k`; com a área primeiro, uma queda entre os dois deixava o
  controle dizendo a versão velha com a área só da nova — na confirmação
  da última tentativa, o iniciador bootava a velha, que não abria mais a
  identidade, a cada boot. Com a chave da imagem (sem o selo), o A3 fica
  onde estava, depois do registro.
- **A vez antes da ordem (A13).** O A3 só grava com a vez do slot na mão,
  tomada antes de `persistencia::em_ordem`: a instalação (já tomava, na
  conferência), o cancelamento pelo quórum (`slots::vez_para_cancelar`) e
  o registro do kernel (`Vez::esperar`, no boot). Sem a vez, o A3 recusa
  depois do A1 — a persistência indisponível, o índice parado — e o boot
  seguinte completa. A vez passa a guardar o fio que a tem, e entra na
  conferência da ordem das travas como uma classe
  (`ordem_das_travas::VEZ_DO_SLOT`): pedida com a ordem na mão, fecha o
  ciclo com quem a pede antes. O passo R, já dentro da ordem no boot, a
  toma sem esperar e sem aresta (`Vez::no_passo_r`), como um `try_lock`.
- **O passo R com o A3.** Antes de completar um avanço no boot, o boot
  fora do conjunto vivo fica anotado logo que a previsão o vê, o controle
  passa a dizer o estado do journal (`slots::controle_do_passo_r`), e só
  então a área é reconstruída — nessa ordem (a revisão adversarial da
  I5.1, M-1 e M-2); sem o controle ou sem a área, a geração não avança, e
  um boot fora larga a chave do mesmo jeito.
- **O boot fora do conjunto vivo (A4 (b)).** A medição deste boot fora do
  `L` do journal — com um avanço por completar ou sem nenhum — completa o
  avanço (A2, A3, A4) **sem abrir as sementes** e sem migrar; o registro de
  boot leva o A5 e a auditoria do passo R; depois dele, a persistência fica
  indisponível com o motivo próprio (`selo::FORA_DO_CONJUNTO_VIVO`), a
  âncora encerrada, a cifra do journal e a chave da identidade zeradas
  (`identidade::largar_a_chave`). A reconciliação
  (`slots::fora_do_conjunto_vivo`) recusa a autoridade e, **na dimensão da
  versão** — a versão deste boot fora das de `L₁` (`selo::dimensao_de`) —,
  reinicia, com o controle dizendo o journal (gravado ali se ainda não
  dizia); fora dela (a dimensão C é da I5.2) ou com o controle que não
  grava, a máquina para, sem laço.
- **O `cancel` da versão em que se está rodando (A4 (c)).** O avanço que
  revoga a medição deste boot vai à auditoria no registro do A5 e, depois
  dele — ou da falha que deixa o avanço para o boot seguinte —, faz o mesmo
  caminho: a persistência fora, a chave fora da memória, o reinício. Na
  dimensão M ele não é alcançável pelo quórum (a candidata só roda numa
  tentativa, sem autoridade até a confirmação, que a faz ativa): fica como a
  defesa do desenho, coberta pela suíte.
- **O estado "fora de `L₁`"** é o do log (`identidade`), o da persistência
  (`unavailable`, com o motivo dele) e o do `system.info`
  (`identity.outside_live_set`), distinto do journal recusado.
- **O ponto de queda novo** `AreaAntesDoControle` (49): na instalação, a
  área gravada (o G2) e o controle (o G3) não; num avanço, nem o controle
  (o A3) nem a área (o A2). O 45 e o 46 valem também no G2.
- **O que a suíte pegou no lote** (`fix:` e `hardening:` desta parte):
  - o `L₁` do registro (o B1 da revisão da I4.4) lia o estado da
    atualização das entradas sempre, antes de olhar a morte: numa morte de
    chave com uma entrada da atualização ilegível na fila, a selagem
    recusava — e o caso "chaves: a montagem que falha deixa a execução da
    morte na auditoria" não chegava ao ponto da montagem. A correção do
    lote (`e6ba118`) deixava a morte gravar com a entrada ilegível — um
    registro que o boot não reaplica, e o journal recusado inteiro no boot
    seguinte (a revisão adversarial da I5.1, B-1). Ficou a recusa, com ou
    sem morte, como toda entrada que não se monta antes do disco — a morte
    valendo até o boot —, e o caso da montagem anota uma entrada legível;
  - no passo R com um avanço por completar, o boot fora do conjunto vivo só
    ficava anotado depois do avanço: uma falha do A3 ou do A4 deixava a
    chave na memória. Agora ele fica anotado logo que a previsão o vê,
    antes do A3 e da área — com a área que não grava, também (a revisão
    adversarial da I5.1, M-2).
- **Os casos** (`kernel/src/testes/geracao_da_identidade.rs`), seis novos
  da suíte, com o estado da atualização de teste — a ativa no slot A, a
  candidata no B — e o controle de boot devolvido como era no fim: a
  confirmação e a volta com o gancho de antes do avanço vendo o A1, o A2 e
  o A3 (o controle dizendo o estado do registro), e o boot seguinte com as
  sementes abertas na geração nova; o cancelamento com a vez antes da ordem,
  a vez dentro da ordem como uma inversão que a conferência vê, e sem a vez
  o A3 que recusa e o passo R que completa; a instalação que sela a
  candidata na geração de agora pelo estado do registro, e a área cortada
  que o R refaz; a cópia de antes da confirmação que não abre — o S1 velho
  dá só `P`; a revogação no corte (o boot fora completa o avanço sem as
  sementes, a persistência fora, o controle dizendo o journal, e a versão
  cancelada não abre mais, nem com a cópia de antes); e o `cancel` na
  versão do boot que força o reinício. Os puros ganham a área com o `M_c`,
  o crescimento e a dimensão do boot fora, e o caso da I4.4 do boot fora
  confere a persistência fora.
- **As bancadas.** A da atualização (`cargo xtask atualizacao`) volta a
  passar os dois cenários da imagem de produção com a identidade nascida
  (a versão nova que se confirma, e a que entra em pânico e volta), e
  ganha três de queda nela: a energia caindo em cada passo da instalação
  (entre o G1 e o G2, no meio do G2, entre o G2 e o G3) e da confirmação
  (entre o A1 e o A3, entre o A3 e o A2, no meio do A2, entre o A2 e o A4,
  entre o A4 e o A5, entre o A5 e o A6) — a máquina termina na versão 2
  com a identidade nascida —, e a confirmação na última tentativa com a
  energia caindo antes do A3, no meio do A2 e antes do A4 — a máquina
  termina na 2, e não fica na 1 sem a identidade —; a revogação no corte
  — o cancelamento cortado entre o A1 e o A3 com o controle ainda na
  tentativa da 2, o boot dela
  completa o avanço sem as sementes e reinicia na 1, a 2 forjada de novo
  volta para a 1, e a cópia da área de antes não abre —; e a cópia de
  antes da confirmação na versão superada (o S1 da 1 abre, nenhum S2). A
  da identidade passa inteira (os boots pelo selo ficam no conjunto vivo:
  a previsão confere), e a da persistência, nos cenários de chave e de
  geração.
- **As mutações**, uma de cada vez, restauradas e conferidas pelo SHA-256,
  no x86 — as sete mortas, cada uma por um caso que confere o efeito: a
  confirmação sem o avanço e o controle depois do avanço (o caso da
  confirmação e da volta: o gancho de antes do avanço); a instalação que
  sela para o `M` do controle (o caso da instalação: os membros do
  crescimento); o passo R que não avança fora de `L₁` (a revogação no
  corte: a cópia de antes abre); o R abrindo as sementes fora de `L₁` (a
  revogação no corte: as sementes abertas); a vez tomada dentro da ordem
  (o caso do cancelamento e a conferência da ordem das travas); e o A2 da
  confirmação para o `L₀` (o caso do gatilho pelo registro).
- **O que não se fez**: a dimensão C (a I5.2); a medida do custo de selar
  de novo a cada transição (§8.4), que nenhuma bancada mede ainda.
- **O que fica para a I5.2**: o `C_c` em `selo::selados_de` (hoje só o
  `C_a`); a parada do boot fora do conjunto vivo na dimensão C
  (`selo::Dimensao::Outra` hoje só recusa a autoridade e para, sem o motivo
  "escreva C = …"); o A3 que lá é a raiz, do operador; e o `cancel` da
  `C_c` na própria, que é alcançável (o da versão não é, pelo quórum).

##### I5.2, a (b1) da configuração e a atualização conjunta (feita, 10/12/2026; lote da troca)

A sexta parte da C-2 (b') fechada em 7/12/2026 — ver [a
fechada](#r13-boot-a-c-1-a-c-2-a-c-3-e-a-c-4-fechadas) —, pelo desenho da
R13-I4, §1.5, §2.4, §3.2, §3.4, §3.5, §6 (o bloco I5.2) e §8.1; a (b1) e a
precedência do journal (A5) são as decisões [B] do coordenador no desenho.
**Do lote da troca**: vai à linha oficial com a I4.3–I5.1, depois da
validação do lote inteiro. Tudo [B] dentro da decisão fechada: nenhuma
permissão nova (a encenação e as ações pedem o `system.update` que existe,
pelo Gate, e o quórum é o mesmo), nenhum registro do journal novo (o `C_c`
vai no campo das configurações do `ATUALIZACAO_ESTADO`, que já existia), e
nada do índice do ICP-5 muda.

- **A encenação** (`configuration.stage`, `configuracao_nova::encenar`): um
  comando de agente pelo Gate, com `system.update` e sem quórum; `path` e o
  anexo, ou `absent`, ou `clear`. Fica só em memória, zerada ao sair. Recusa
  sem a autoridade de mudar a atualização (os slots, a persistência, o
  estado no journal), com uma versão ou uma configuração novas armadas, num
  caminho fora da forma, nas exceções da medida e em `privado/chave`.
- **O `C_c` pelos resumos** (`configuracao::vista_com`, A6 e A7): a
  instantânea medida deste boot com o encenado por cima — um arquivo novo
  traz os diretórios do caminho, um ausente sai e os diretórios ficam —,
  pela forma canônica, **sem reler o disco** e sem os segredos já tomados.
  A vista diz o estado 2 que fica (uma entrada ilegível, a raiz ilegível, as
  entradas demais), e as trocas que de fato mudam a instantânea.
- **As ações do quórum** (`agent/administracao.rs`): `configure`,
  `confirm-configuration` e o `cancel` sem `manifest`, todas com
  `configuration` — o alvo assinado é o `C_c` quando o `manifest` não vem
  (`alvo_de`; o `xtask` escolhe igual). O `configure` confere que o `C_c`
  do encenado é o assinado (o encenado trocado depois da aprovação dá outro
  `C`, e é recusado), e `paths`, se vier, tem de ser a lista das trocas. O
  `C_c` vai ao lado do `C_a` no estado da atualização do registro da
  operação (`slots::anotar_com_as_configuracoes`); a memória só muda
  gravada. A confirmação e o cancelamento tomam a vez do slot antes da
  ordem (A13), como o cancelamento da versão.
- **A conferência sobre o efetivo** (`configuracao_nova::conferir`), depois
  do quórum e dentro da ordem das gravações; não decide autoridade, recusa
  o que não teria o efeito aprovado ou trancaria a governança:
  - cada arquivo trocado se interpreta **inteiro** pelos interpretadores do
    boot, os mesmos — o de chaves (`identidade::interpretar_chaves`), o de
    editores, o de pessoas (`pessoas::interpretar`), o de domínios, o de
    fontes de hora, o da política com os administradores que vão vigorar
    (`autorizacao::politica_que_vigora_com`), e o registro de atualização
    linha a linha —: a linha que o boot pularia é a recusa;
  - o estado 2 da configuração alvo (A11); um caminho que a versão ativa
    não lê, fora do pedido conjunto;
  - **a sobreposição do journal** (`persistencia::Sobreposicao`, a tabela
    da §1.5): a `politica` com uma `POLITICA` no journal ("mude-a pelo
    `policy.write`"); mudar, acrescentar ou tirar a entrada de agente cuja
    chave ou nome o journal cita; acrescentar uma chave de administrador com
    lápide (o R1); mudar a pessoa cujo identificador ou nome o journal cita
    — comparadas pelo resumo da linha na forma do registro, guardado no
    boot sem a credencial (`pessoas::resumidas_do_arquivo`);
  - **a governança que vai vigorar**: a política — a do journal, quando
    ele tem uma `POLITICA`; senão, a dos arquivos —, com o alcance aos
    administradores e os tetos conferidos contra os papéis do grupo que
    vai vigorar (`autorizacao::conferir_diante_dos_administradores`, a
    função do boot; também na do journal, que o boot repõe sem conferir —
    a revisão adversarial, M-2), a linha `quorum system.update`, o grupo
    que vai vigorar com o N dela (o cenário A da A5) e pelo menos M
    administradores sem lápide com `system.update`;
  - o registro de atualização que vai vigorar com a chave que assinou cada
    versão do conjunto vivo (A9) — a deste boot, que a conferência do slot
    guardou (`slots::assinada_por_publica`), e a da candidata no pedido
    conjunto.
- **A sobreposição é a mesma no replay e na gravação**: uma classificação
  pura de cada entrada (`Sobreposicao::citar`), chamada pelo replay de cada
  registro e pela gravação de cada registro em tempo de execução, com a
  posição dele na leitura deste boot. Nada de um segundo interpretador: a
  linha de agente e a de pessoa se leem pelos leitores do replay.
- **A confirmação** só num boot cuja `C` medida é o `C_c` — a condição da
  operação, como a da versão —, com a conferência **refeita** sobre o
  efetivo de agora: a instantânea deste boot inteira pelos interpretadores,
  a governança da memória (o efetivo: a raiz com o journal por cima) e o
  registro. Do journal, o que ele citou **depois** do registro do
  `configure` (a posição dele na sobreposição): uma `POLITICA`, ou um
  agente ou uma pessoa que a `C_c` traz, recusa — a conta é conservadora,
  porque a instantânea da `C_a` não está neste boot para dizer se a mudança
  aprovada os tocava —, e o operador cancela ou configura de novo. O
  journal compactado depois do `configure` recusa sempre: a base leva as
  entradas de autoridade na ordem da história e o estado da atualização
  no fim, e na leitura dela o que o journal citou entre o `configure` e a
  compactação fica na posição dele ou antes — "depois" não se sabe mais.
  A sobreposição anota que o `configure` veio de uma parte de base
  (`Sobreposicao::configure_na_base`), e o operador cancela e configura de
  novo: o `configure` novo confere o journal inteiro (a revisão
  adversarial, M-1). Então `C_a := C_c`, e o conjunto vivo encolhe pelo
  avanço. Não há confirmação automática.
- **`L` = o produto** (`selo::selados_de` sela o conjunto vivo inteiro): o
  `configure` cresce (G1–G2, a área com a `C_c` na geração de agora, sem
  controle), a confirmação e o cancelamento encolhem (A1–A6, com o A3
  antes do A2 — que na dimensão C não muda o controle: o estado da
  atualização é o mesmo).
- **O pedido conjunto** (`configuracao_nova::armar_junto`): a instalação
  com `configuration` e `pairs` (`["<M>:<C>", …]`); a configuração encenada
  se confere com a chave da candidata no registro, e os pares assinados têm
  de ser o conjunto vivo que o registro grava, `{M_a, M_c} × {C_a, C_c}`,
  sem tirar nem pôr (A9). A instalação sozinha com uma configuração armada
  é recusada [B]: ela não conferiu o registro de atualização da `C_c`
  contra a versão nova.
- **A dimensão C do boot fora do conjunto vivo**
  (`selo::Dimensao::Configuracao`): a versão deste boot ficou em `L₁`, e a
  configuração medida não, com ela. O `C` a escrever é o de `L₁` para a
  versão deste boot (`selo::configuracao_a_escrever`), dito no log, na
  auditoria — o recurso do `system.update.refuse`, porque o detalhe tem 96
  bytes — e no `system.info` (`identity.write_configuration`). No passo R
  (A4 (b)), a máquina **para**; no `cancel` da `C_c` no boot dela (A4 (c)),
  o reinício é forçado depois do A5, como na versão, e o boot seguinte, com
  a raiz ainda em `C_c`, não abre nada.
- **A auditoria do `configure`**: o recurso é o `C_c`; cada arquivo
  trocado vai num registro do kernel `system.update.configuration` — o
  caminho no recurso, e o tamanho e o resumo no detalhe (sob `privado/`, só
  "trocado"; o ausente, "ausente") —, porque o detalhe da execução do
  quórum tem 96 bytes.
- **A invariante da 8.1** (`cargo xtask invariantes`,
  `conferir_aprovadas_so_para_selar`): nenhuma função do kernel, fora da
  suíte, lê a medida deste boot **e** as configurações aprovadas do journal
  (`configuracoes_do_journal`, `configuracao_ativa`,
  `campo_das_configuracoes`), menos a lista: as duas que usam a medida só
  na falta do campo (a linha de base) e a condição da confirmação.
  `selo::ficar_fora` compara a medida com os membros de `L₁` para dizer a
  **dimensão** de um boot que o TPM já pôs fora — a parada ou o reinício, e
  o motivo —, e não para aceitar ou recusar uma configuração.
- **A ferramenta do operador** (`xtask/src/configuracao.rs`): `cargo xtask
  configuracao c <dir>` (o `C` de um `/etc/duke` novo pela forma do
  kernel), `cargo xtask operar … configuration.stage --configuracao <dir>`
  (encena o que difere do que a máquina mediu, os de `privado/` sempre, e
  diz o `C_c`), e `cargo xtask configuracao escrever <dir> <raiz> --c <C>`
  (troca o `/etc/duke` da raiz montada, as exceções intocadas, conferindo o
  `C` antes e depois). Um link, um caminho fora da forma ou uma exceção no
  diretório recusam antes de escrever; um link em `etc` ou em `etc/duke`
  da raiz montada também — a escrita sairia dela, no hospedeiro (a
  revisão adversarial, M-3).
- **O X5 da revisão da I5.1**: a guarda do G3 em
  `slots::depois_da_gravacao` ganhou o caso que a mata ("versao: a
  instalacao com a area que nao grava nao aponta o controle para a
  tentativa (G3)").
- **Os casos** (`kernel/src/testes/configuracao_nova.rs`, e os dois da
  dimensão C em `geracao_da_identidade.rs`), com a sobreposição do journal
  de teste em cada um (`persistencia::trocar_a_sobreposicao_de_teste`) e
  um que confere a de verdade: a vista pelos resumos, os segredos pelo
  resumo (A7) e o estado 2; a encenação pelo Gate e as recusas; a
  conferência — a `politica` com e sem `POLITICA`, o agente citado e o
  novo, a lápide, a pessoa citada, o cenário A, a política que muda o N
  com o grupo (só a raiz a deixaria passar), a política sem o quórum, o
  estado 2, o caminho sem leitor (e no conjunto, aceito), o arquivo que não
  se interpreta inteiro e o registro sem a chave do `M_a` —; o `configure`
  pelo quórum, o encenado trocado depois e outro `C`, o `cancel`; a
  confirmação fora do boot sob a `C_c`, com uma `POLITICA` gravada depois
  do `configure`, e a que passa; os pares do pedido conjunto; a
  sobreposição pela gravação e pelo replay; o `cancel` da `C_c` no boot
  dela (A4 (c)); e o passo R fora na dimensão C (A4 (b)). Os puros: a área
  sela o produto, o `configure` cresce, a configuração que sai encolhe, e a
  dimensão. Passaram no x86; no ARM, onde a suíte sobe sem slot, os que
  pedem o estado da atualização e a chave do boot não se aplicam, e o
  resto passou.
- **A bancada da atualização**, na imagem de produção com a identidade
  nascida: a configuração nova pelo quórum (a política de exemplo inteira
  encenada pelo agente, sem o registro de pessoas — o `C_c` do kernel é o
  que o `xtask` calcula dos arquivos, A7 —, o encenado trocado depois da
  aprovação recusado, a raiz escrita pela ferramenta do operador, o boot
  sob a `C_c` abrindo a identidade, a confirmação, e a raiz de antes que
  não abre mais); e o cancelamento da `C_c` cortado entre o A1 e o A4 (o
  ponto 49) com a raiz nela — o boot seguinte completa o avanço e para com
  o `C_a` a escrever (`identity.write_configuration`), sem laço; outro boot
  em `C_c` não abre; a `C_a` escrita de volta abre, e a auditoria diz o
  boot fora. A raiz que saiu recusa pelo S1 ("a versão ou a configuração
  não são as aprovadas") ou pelo S2 morto: os dois valem.
- **As mutações**, uma de cada vez, restauradas e conferidas pelo SHA-256,
  no x86 — as treze mortas, cada uma por um caso que confere o efeito:
  aceitar o caminho 9 (a encenação: `privado/chave` aceito); não conferir o
  N (o cenário A passa); a conferência sobre a raiz (a `politica` com
  `POLITICA` passa, e a confirmação não refaz contra o journal); aceitar a
  `politica` com uma `POLITICA` no journal; a confirmação automática (o
  `configure` não deixa o `C_c` candidato); a confirmação sem refazer a
  conferência; o `C_c` do disco e não do encenado (o encenado "não muda
  nada", e o configure não executa); o quórum aceitando outro `C` que o
  encenado (o encenado trocado depois é aceito); selar para `L` lido da
  área (o passo R sela para a medição do boot, e a versão cancelada abre);
  uma decisão que compara a raiz com o `C_a` do journal (a invariante da
  8.1); aceitar o estado 2; o A2 antes do A3, a regressão da M-1 da I5.1
  (o caso da confirmação com o controle antes da área); e o X5.
- **A ordem na base, proposta ao dono** (com a P-HISTORIA e a
  C-COMPACTA): a compactação de hoje já dobra o journal — a C-COMPACTA
  (a), pelo coletor e por quem toma a ordem, quando a região passa do
  ponto —, e não uma consolidação futura. Levar o estado da atualização,
  na base, para o lugar do `configure` na história, numa parte só dele,
  guardaria a ordem e dispensaria a recusa da confirmação depois de uma
  compactação; a revisão adversarial a fez e a validou (duas compactações
  seguidas, e as da compactação da suíte). Mas é uma ordem nova de
  persistência, que a C-COMPACTA não autoriza sem a validação e a decisão
  correspondentes: não entrou, e vai ao dono com a P-HISTORIA (3). Até lá,
  a recusa só de leitura (acima, na confirmação).
- **O que não se fez**: a medida do custo de selar de novo a cada
  transição (§8.4); as mutações no ARM; a (b2) do adversário (a
  confirmação gravando a `POLITICA` da raiz nova) não se adota.
- **A revisão adversarial da I5.2** (10/12/2026; Opus, esforço máximo):
  três médios, corrigidos; dois baixos, um corrigido e um registrado; as
  lacunas de teste; nenhum alto, nenhuma decisão fechada reaberta.
  - **M-1** — a compactação automática dobrava a citação feita depois do
    `configure` para antes dele: com uma `POLITICA` gravada depois do
    `configure` (um `policy.write` de um administrador sozinho) e o
    journal compactado antes do boot sob a `C_c`, a confirmação passava, e
    a política aprovada não vigorava — vigorava a do journal, com a linha
    do quórum de antes. A correção é só de leitura (a recusa da
    confirmação, acima); a compactação e a base não mudam. Os casos: a
    confirmação depois de duas compactações recusa, e o `C_c` continua
    candidato; sem compactação, com o journal lido de novo, ela passa.
  - **M-2** — com uma `POLITICA` no journal, a conferência usava a
    política da memória sem conferir o alcance aos administradores nem os
    tetos: um administrador novo com o papel da serial — um teto exercido
    — passava, e o boot sob a `C_c` repunha a do journal sem conferir
    nada. Agora a governança aplica as duas invariantes à política que vai
    vigorar, qualquer que seja (acima).
  - **M-3** — `cargo xtask configuracao escrever` seguia um link em `etc`
    ou `etc/duke` da raiz montada: esvaziava um diretório do hospedeiro do
    operador e escrevia a configuração nele. Recusado, com o teste do
    hospedeiro.
  - **B-1** (registrado para o `agent.register` e o `person.register`;
    **corrigido** para a pessoa tirada, na [segunda
    rodada](#a-revisão-adversarial-do-lote-da-troca-10122026) da revisão do
    lote da troca) — a confirmação só olha o que a `C_c` traz: uma
    entrada que a `C_c` tirou e que o journal registra de novo depois do
    `configure` — um `agent.register`, um `person.register`, a rotação da
    credencial da pessoa tirada — volta pelo journal, e a confirmação
    passava. O registro dizia: quem o faz tem a permissão, e o mesmo
    estado se alcança depois da confirmação. Isso vale para o
    `agent.register` e o `person.register` — só um administrador os faz, e
    o registro novo é só do journal —, e **não vale para a rotação da
    credencial da pessoa tirada**: a própria pessoa troca a senha, com o
    papel mais baixo, e depois da confirmação ela não existe mais (nem no
    arquivo, nem no journal) para trocar senha nenhuma; o replay a repunha
    ativa por cima da `C_c` aprovada, para sempre. É o mesmo modelo de
    ameaça que torna necessária a recusa da troca de senha de uma pessoa
    da `C_c` (a M-2 da revisão do lote da troca, abaixo). A recusa pede a primeira posição de cada
    citação — a pessoa tirada nunca foi citada antes do `configure`, ou
    ele a teria recusado —, e a sobreposição a guarda agora
    (`primeiras_pessoas`, com as registradas pelo journal à parte): a
    confirmação recusa a pessoa ativa que o arquivo da `C_c` não tem,
    citada pela primeira vez depois do `configure` e que o journal nunca
    registrou. Os agentes continuam registrados como acima.
  - **B-2** — o anexo do `configuration.stage` (o registro de pessoas
    inteiro, quando é ele) e a cópia das pessoas na conferência agora se
    zeram, como o encenado.
  - **B-3** — as lacunas de teste: a auditoria sob `privado/` sem o
    tamanho e o resumo; o M dos administradores ativos e as lápides fora
    dele; o agente citado depois e a `C_c` interpretada inteira, na
    confirmação. Ganharam casos. A recusa da instalação sozinha com uma
    configuração armada segue sem caso: só a bancada instala, e nenhum
    cenário a pede.
  - **Os informativos**: a invariante da 8.1 é uma heurística de texto
    (uma função que lê a medida e as aprovadas) — um ajudante, um `use` ou
    a `vista_com(&[])` a contornariam, e nenhum caminho de hoje o faz; um
    caminho sem leitor aprovado no pedido conjunto se confirma pela `M_a`
    se a `M_c` sai (o resíduo de toda versão nova que passa a ler um
    arquivo da `C_a`; o quórum aprovou os bytes); a auditoria por arquivo
    sai antes do registro — no pedido conjunto, antes da anotação —, e
    numa enxurrada pode sair do anel antes da fotografia, com a lacuna
    dita (a execução guarda o `C_c`); a ferramenta e o kernel divergem num
    diretório vazio (o `configure` recusa: negação de serviço).
  - **As mutações**, uma de cada vez, restauradas e conferidas pelo
    SHA-256, no x86: o `privado/` com o tamanho e o resumo na auditoria, o
    M dos ativos sem conferir, as lápides contando no quórum, a
    confirmação sem o agente citado depois e sem interpretar a `C_c` — as
    cinco sobreviviam aos casos da I5.2 e morrem pelos novos —; os pares
    do pedido conjunto sem o conjunto vivo, morta pelo caso da I5.2; a
    recusa da compactação tirada, morta pelo caso da compactação; e a
    marca da base também ao vivo, morta pelo caso sem compactação, pelo da
    compactação e pelo da confirmação.
  - **A validação** (o compilador oficial): a suíte filtrada — a lista
    da I5.2, os casos novos e os 18 da compactação — passou inteira no x86
    e no ARM (lá sem slot: os casos da configuração nova voltam cedo); o
    Clippy do kernel nas duas arquiteturas, com e sem `modo-teste`, o
    `invariantes` e o `cargo doc`, limpos.

##### I4.5, a consolidação do lote da troca (10/12/2026)

A última parte do lote da troca (I4.3 a I5.2), pelo desenho da R13-I4, §6
(o bloco I4.5). Só texto e medidas: nenhum código mudou. O lote vai à linha
oficial inteiro, depois da validação dele, com a CI completa.

- **A documentação consolidada**, o estado final e não a história:
  - [PERSISTENCIA, Como ficou
    (R13-I4)](PERSISTENCIA.md#como-ficou-r13-i4-o-selo-medido-da-identidade-e-a-geração):
    a área v2, os dois estágios, o conjunto vivo e a previsão, o
    crescimento (G1–G3), a ordem A1–A6 com o A3 antes do A2, a revogação no
    A4, o passo R, o boot fora do conjunto vivo, as quedas ponto a ponto e o
    que a compactação leva; o texto do I1, do fecho e do B2, que dizia a
    identidade sem política, aponta para ela;
  - [ATUALIZACAO](ATUALIZACAO.md#a-configuração-nova-pelo-quórum),
    conferida contra o código: a precedência do journal arquivo por arquivo
    (`f(M, C, J)`), as recusas da encenação e o `paths`, as configurações no
    estado e na base, as quedas e a concorrência com o selo, o
    `system.update.configuration` e o `system.identity` na auditoria, e o
    pedido conjunto no caminho do operador;
  - o documento das classes, a C-4 (a), em [PLATAFORMAS](PLATAFORMAS.md): o
    QEMU com o `swtpm` (o mecanismo, nenhuma garantia física), o TPM
    discreto e o do firmware; o interpositor ativo (A1), o firmware que
    repete as medições e o limite da abertura (A3 (c)), o iniciador que
    boota sem medir (A16), a identidade injetada (A2 (d), até a C-ORIGEM) e
    a memória sem IOMMU, cada um com o código ou o caso; e a produção, que
    hoje não faz nascer identidade nenhuma até a (g);
  - em [OPERACAO](OPERACAO.md#a-identidade-do-duke), a identidade no estado
    do lote (o selo medido, as recusas novas, o reparo pelo passo R, o boot
    fora do conjunto vivo), a **(e2)** — a área `DUKEIDT1` recusada com
    "reinstale", sem migração, com os casos que a provam — e **a regra de
    operação até a C-3**: trocar o firmware, o iniciador ou as variáveis do
    Secure Boot tranca a identidade e as sementes; voltar ao que era (o
    mesmo arquivo do iniciador, não o mesmo commit) abre de novo; sem volta,
    reinstalar.
- **As medidas** (o compilador oficial, `nightly-2026-11-15`, `rustc
  1.102.0-nightly (5f4effd57 2026-11-13)`; cada uma por script, no
  `flock` da máquina):
  - **o kernel**, sem símbolos (o `--strip-all` do slot, contra o
    `MAIOR_KERNEL` de 32 MiB), o lote (`bb65d80`) contra a linha oficial
    (`ae1f7df`), cada um compilado de um `git archive` num diretório de
    nome do mesmo tamanho — os caminhos entram nas localizações de pânico:

    | | release (produção) | depuração |
    |---|---|---|
    | x86_64 | 5 625 128 → 5 895 432 (+270 304, +4,81%) | 10 393 064 → 10 848 128 (+455 064, +4,38%) |
    | aarch64 | 4 768 000 → 4 982 296 (+214 296, +4,49%) | 7 950 600 → 8 324 640 (+374 040, +4,70%) |

    Nas dez configurações da CI, na worktree do lote, o maior é o da suíte
    do x86 em depuração, 25 472 408 bytes, 75,9% do teto (o aviso é aos
    90%); o de produção em release fica em 17,6% (x86) e 14,8% (ARM).
    Nenhuma instrução de ponto flutuante ou SIMD no x86, nas cinco
    configurações;
  - **o iniciador**: os mesmos bytes nos quatro (x86 e ARM, depuração e
    release: 280 576, 97 280, 230 912 e 79 360), no mesmo comprimento de
    caminho — o lote só acrescentou uma função de `atualizacao::configuracao`
    que ele não usa. O SHA-256 difere, pela hora da ligação no PE
    (`CLAUDE.md`, 4.4);
  - **os programas**: nenhum fonte deles nem das dependências mudou (`git
    diff ae1f7df bb65d80` vazio em `programas/`, `protocolo/`, `toolkit/`,
    `tls/`, `http/`, `web3/`, `tipografia/`, `aparencia/` e `sigilo/`). Dos
    118 contra a proveniência da CI 626, 26 têm o mesmo SHA-256 — o `ola`
    do x86, `96c4e32a…`, o `eco` do ARM, `abf99af9…` —, os que não guardam
    o caminho do checkout; nos outros, a diferença é esse caminho
    (`/home/user/rust-os` contra o da worktree), e 115 têm o mesmo tamanho
    (os três outros, uma página a mais);
  - **a pilha da rodada da hora** ("hora: a rodada cabe na pilha de um
    fio", a suíte filtrada a ele, restaurada e conferida pelo SHA-256): 42 016
    (x86) e 43 888 (ARM) bytes dos 61 440 em depuração, os mesmos da CI 626;
    em release, 19 968 (x86; a CI 626 mediu 21 120) e 20 384 (ARM, o mesmo);
  - **o custo de selar de novo (§8.4)**, da serial da bancada da atualização
    no x86 (depuração, `swtpm`), pelas marcas de tempo do log (10 ms de
    resolução), sem código novo: a confirmação da versão — da linha "N de M
    nucleo(s) ligado(s)" até "a versao nova e a ativa" — leva 90 ms com a
    chave da imagem (o registro, o índice e a confirmação) e de 100 a 120 ms
    com o selo (o A3, o A2 com três selos e duas cópias, e o A6 a mais), em
    quatro confirmações; a abertura do cofre ("cofre aberto … em N ms") leva
    de 10 a 30 ms num boot comum, de 50 a 80 ms com o passo R que só
    reconstrói a área, e de 80 a 110 ms com o passo R que completa um avanço
    (as duas gerações na área, o controle e o índice), em quatro boots. Sem
    chave de assinatura viva nesses cenários: cada uma soma um
    `TPM2_Create`, que estas medidas não pegam. Um TPM de verdade é mais
    lento por comando que o `swtpm`.
- **O que precisaria de código**: medir o A1–A6 de uma morte de chave com N
  sementes vivas, ou o custo por passo, pediria uma marca de tempo do
  kernel no fim de `concluir_a_proxima` (hoje o caminho feliz não escreve
  no log). E dois textos do código ficaram para trás, para quem pode mexer
  nele: o cabeçalho de `kernel/src/selo.rs` ("a área sela `{M_a, M_c?} ×
  {C_a}` … o `C_c` é da (b1) da configuração (a I5.2)": desde a I5.2 ela
  sela o produto); o nome do cenário "uma copia do selo estragada … sem
  mexer na area" de `xtask/src/identidade.rs`, que desde a I4.4 confere o
  reparo pelo passo R.
- **O que não rodou**: a CI completa e as mutações do lote inteiro (a
  validação do coordenador); a suíte inteira (só a filtrada da pilha); a
  bancada da atualização no ARM e os outros cenários (só os três do custo);
  e nenhuma medida num TPM físico.
- `cargo xtask invariantes` passou no fim, com a árvore do README e a
  tabela dos comandos.

##### A revisão adversarial do lote da troca (10/12/2026)

O adversário do lote inteiro (I4.3 a I5.2; Opus, esforço máximo) mirou as
interações entre os incrementos: a versão e a configuração juntas, a morte
de chave contra a confirmação, as quedas cruzadas, a sobreposição do
journal, a Policy e o quórum, a custódia, a auditoria e a ferramenta do
operador. Dois médios, cinco baixos e cinco informativos; nenhum alto,
nenhuma decisão fechada reaberta. As correções, uma por commit, com o
caso de cada uma:

- **M-1, a parte [B]** — qualquer pessoa da `C_c` trancava a confirmação
  para sempre trocando a própria senha no boot sob a `C_c`: a
  confirmação conferia contra a sobreposição de agora, e o que o próprio
  boot sob a `C_c` cita parte do efetivo `f(M, C_c, J)` e não desfaz
  nada. Agora `persistencia::abrir` guarda a fotografia da sobreposição
  quando o replay termina (`persistencia::sobreposicao_do_replay`), e
  `contra_o_journal_depois` confere contra ela. A fotografia guarda a
  última posição de cada citação até o fim do replay: a de um boot da
  `C_a` depois do `configure` — que desfaz de verdade uma troca aprovada —
  fica nela, mesmo citada de novo depois sob a `C_c` (tirar da de agora
  só as citações deste boot a esconderia). A marca da compactação
  (`configure_na_base`) continua, na fotografia e na de agora; o que um
  boot anterior sob a `C_c` citou também conta (conservador: confirme no
  primeiro). O caso grava de verdade e lê o journal de novo: a senha no
  boot sob a `C_c` passa; o `policy.write` nele passa; a senha num boot da
  `C_a` depois do `configure` recusa; a mesma pessoa citada nos dois
  recusa. O ramo das pessoas da confirmação, que não tinha caso (B-2),
  ganhou o do adversário (a citação pelo id e pelo nome).
- **M-2 e o resto da janela — [C], com o dono**: uma `POLITICA` gravada
  por um administrador sozinho depois do `configure` tranca o quórum
  inteiro no boot sob uma `C_c` que muda o grupo (o `admin.revoke`
  inclusive), e a troca de credencial de uma pessoa da `C_c` num boot da
  `C_a` depois do `configure` tranca a confirmação — esta recusa é
  necessária, porque ali a troca aprovada se desfaria. A proposta (a
  recusa do `policy.write`/`policy.assign` com uma `C_c` armada, a (a)) é
  da autorização: não se implementou. Até a decisão, a limitação está
  escrita em [ATUALIZACAO](ATUALIZACAO.md#a-configuração-nova-pelo-quórum)
  e em [OPERACAO](OPERACAO.md#a-identidade-do-duke): confirmar logo no
  boot sob a `C_c`, não gravar política nem trocar credencial de pessoa da
  `C_c` num boot da `C_a` depois do `configure`, e a volta pela `C_a`
  guardada.
- **B-1** — o pedido conjunto aprovava `privado/chave/<x>`: a raiz escrita
  teria o diretório `privado/chave`, que a lista da instantânea traz, e a
  produção recusaria a identidade em todo boot sob a `C_c`.
  `caminho_encenavel` recusa todo caminho abaixo de `privado/chave`, e a
  conferência do pedido conjunto passa por ela.
- **B-3** — `cargo xtask configuracao escrever` apagava a `C_a` sem
  cópia, e toda volta antes da confirmação pede os bytes exatos dela. Ele
  guarda agora o `/etc/duke` de antes em `<diretório>.antes-<C>`
  (`privado/` só para o dono, conferido pelo `C`), e diz como voltar.
- **B-4** — o `cancel` da `C_c` num boot sob ela, com a tentativa de uma
  versão no controle, forçava o reinício na tentativa fora do conjunto
  vivo, e a volta desfazia a versão. Recusa, com o motivo ("cancele a
  versão antes, ou escreva a `C_a` e cancele num boot sob ela"), como a
  confirmação. A invariante da 8.1 (`cargo xtask invariantes`) ganhou
  `cancelar` ao lado de `confirmar` na lista das funções que leem a medida
  e as aprovadas: as duas a comparam para aceitar ou recusar a
  **operação**, e nenhuma para decidir autoridade pela raiz.
- **B-5** — a reconciliação do boot apontava o controle para a tentativa
  mesmo com o passo R deste boot sem refazer a área para ela. O critério é
  o do G3 ao vivo (`slots::depois_da_gravacao`): a falha do passo R deixa
  o selo pedindo o passo R (`selo::area_nao_refeita`, o mesmo `refazer`
  da abertura), e o controle que **acrescenta** uma tentativa não se grava
  enquanto ele pede; o boot seguinte refaz e completa. O caso corta o G2,
  falha o passo R do boot seguinte, e confere a reconciliação sem a
  tentativa e sem reinício, e a do boot depois completando.
- **I-2** — os parâmetros assinados que a ação não usa (`pairs` fora da
  instalação conjunta, `configuration` num `cancel` com `manifest`,
  `paths` fora do `configure`) eram ignorados em silêncio; o pedido os
  recusa, com o motivo, antes de qualquer efeito, pelo mesmo Gate.
- **I-3** — `pessoas::interpretar` zera no lugar o sal e o verificador das
  `Pessoa` que monta (e das linhas que descarta), sem mudar o formato.
- **I-5** — a bancada da atualização conjunta (o plano da §7) existe:
  "a atualizacao conjunta pelo quorum" — o pedido com os quatro pares, o
  `configure` que tira a chave de `M_a` recusado, os quatro boots
  `(M_a|M_c) × (C_a|C_c)` abrindo (os de `M_a` com o controle sem a
  tentativa; os de `M_c` pela tentativa, que confirma a versão), a
  configuração confirmada no `(M_c, C_c)`, e então a raiz de antes não
  abre —; e "a volta da tentativa da atualizacao conjunta com a raiz
  nova" — a versão 2 em pânico nas três tentativas volta para a 1 sob a
  `C_c`, com a identidade, e a configuração se confirma nesse boot.
- **Os resíduos escritos**: o **I-1** — a auditoria do pedido conjunto não
  diz o `C_c` no detalhe (o teto de 96 bytes; ele está nos parâmetros
  assinados e no estado do journal) —; e o **I-4** — a previsão do A2
  sela para os PCR do firmware lidos agora, sem conferir que são os deste
  boot: um TPM reiniciado em execução (o resíduo físico da C-4 (a))
  selaria para uma medição que nenhum boot reproduz; conferir os PCR 0,
  2, 4 e 7 contra os do boot antes do A2 trocaria a perda por um "não
  avança". Não implementado.
- **O texto do código**: o cabeçalho de `kernel/src/selo.rs` diz o produto
  inteiro, e o cenário das cópias estragadas de `xtask/src/identidade.rs`,
  o reparo pelo passo R.

**A segunda rodada: as correções revistas** (10/12/2026). Um adversário
das correções acima (`bea6929..775cc0b`; Opus, esforço máximo) tentou
quebrar cada uma, e a suíte inteira da integração mostrou um acoplamento
entre casos. Um médio, dois baixos e dois informativos; nenhuma decisão
fechada reaberta, nada no `policy.write`, no `policy.assign`, nas
credenciais ou na ordem da persistência. As correções, com o caso de cada
uma:

- **A M-1 resiste** — a fotografia velha, ausente ou de outro journal, a
  compactação no meio do boot, a mistura da fotografia com a de agora: a
  fotografia é um prefixo da sobreposição de agora, com a mesma
  numeração, e o resíduo do segundo boot sob a `C_c` é só falso positivo.
  **Mas a pessoa que a `C_c` tira voltava pelo journal (médio, [B])**: a
  troca da própria senha num boot da `C_a` depois do `configure` gravava
  a linha inteira, o replay a repunha por cima do arquivo, e a
  confirmação passava — a justificativa do B-1 da I5.2 não vale para ela
  (corrigida no registro do B-1, acima). A sobreposição guarda a primeira
  posição de cada identificador de pessoa e as registradas pelo journal,
  pela mesma classificação na gravação e no replay, e a confirmação recusa
  a pessoa ativa de fora do arquivo da `C_c`, citada pela primeira vez
  depois do `configure` e nunca registrada pelo journal ("o journal
  trouxe depois do configure uma pessoa ativa que a configuracao nova nao
  tem"). Só recusa a mais. O caso da confirmação ganha a pessoa tirada (e
  as três que não recusam: a citada antes, a registrada, a sem citação
  depois), e um caso novo confere a primeira citação e as registradas
  pela gravação e pelo replay.
- **O B-4 e a exceção da 8.1 resistem.** A recusa fecha na falha, lê a
  mesma medida que o selo, e não tranca: o `cancel` da versão não olha a
  configuração. A exceção do `cancelar` na lista
  `APROVADAS_COM_A_MEDIDA` é **[B]**: a mesma categoria do `confirmar`, já
  aprovada — uma pré-condição da operação do quórum, que só recusa e
  fecha na falha, sem decidir autoridade pela raiz —, por arquivo e
  função, de modo que outra função que leia a medida e as aprovadas
  continua recusada. O conferidor textual não confere que o corpo das
  duas só recusa: isso fica para a revisão de cada mudança nelas.
- **O B-5 resiste na reconciliação; o resíduo (baixo)**: o A3 do passo R
  antes de um avanço — gravado antes da área, de propósito — e o controle
  do boot fora do conjunto vivo (`slots::fora_do_conjunto_vivo`)
  acrescentavam a tentativa de uma instalação cujo G2 se perdeu, com a
  área que não grava. Agora o A3 do passo R diz o journal sem acrescentar
  uma tentativa que o controle não tem
  (`slots::controle_para_sem_tentativa_nova`), o boot fora do conjunto
  vivo faz o mesmo com a área por refazer, e a falha da área no passo R
  antes do avanço marca a área por refazer, como a do passo R depois. A
  tentativa espera o boot que refaz a área, e a reconciliação a
  acrescenta. A ordem da persistência não muda: só o que o controle diz,
  e um sinal em memória. Os casos: o A3 do passo R antes do avanço; o
  boot fora com a área que não grava no passo R depois do avanço e no de
  antes.
- **Informativo, registrado**: no `Recusar { reinicio: SeGravou }` da
  reconciliação (`atualizacao::estado`), o guarda do B-5 barra o controle
  inteiro — inclusive o conserto do `bom` —, e com o passo R falhando em
  todo boot a máquina fica sem autoridade e sem reinício até alguém
  religá-la; antes do B-5, ela reiniciava na tentativa sem a área, que
  acabava. Pede um controle velho num slot recusado **e** a área que não
  grava. Não mudou.
- **O I-2 resiste** — o pedido recusado não se reenvia (o desafio sai
  antes), a recusa fica na auditoria, e nenhum parâmetro usado é recusado.
  **A lacuna (baixo)**: o `manifest` num `configure` ou num
  `confirm-configuration` não é usado pela ação, passava, e virava o alvo
  do registro, da auditoria e da resposta (o `alvo_de` o prefere): o
  quórum assinava a configuração e o registro dizia um manifesto. Recusado
  como os outros. As chaves desconhecidas continuam ignoradas: o I-2 é uma
  lista, não um esquema.
- **O I-3 não cumpria o que dizia (informativo)**: o vetor das pessoas
  realocava, e o alocador do kernel não zera o bloco solto; e o resumo de
  cada pessoa (`Resumida::de`) montava o sal e o verificador em texto em
  três `String` soltas sem zerar. O vetor nasce com o teto
  (`MAIOR_REGISTRO`), e a linha se escreve num texto reservado com a maior
  linha (`sigilo::pessoas::escrever_linha`, `Credencial::escrever_em`,
  `MAIOR_LINHA`), byte a byte a mesma, e se zera; um teste do `sigilo`
  confere o teto e que a escrita não realoca. A leitura de uma linha no
  `citar` e na reposição põe a credencial na pilha: fora.
- **O que a suíte inteira expôs**: os três casos da confirmação reprovavam
  na suíte inteira do x86 ("a politica que vai vigorar da system.update a
  1 administradores ativos, e o quorum pede 2"), e passavam nas
  filtradas. A governança da confirmação conta os administradores ativos
  pelas lápides do journal; os casos do `admin.revoke` deixam no journal
  da suíte, para sempre, as de `adm-2` e `adm-3`, as chaves fixas do grupo
  de teste, que os casos da confirmação punham de novo no registro. Não é
  defeito de produção — fora da suíte, o registro em memória tem as
  lápides do journal aplicadas, e as duas contas concordam —; o conserto é
  só da suíte: os casos da configuração nova usam um grupo próprio, de
  chaves que nenhum caso revoga, e o ajudante reprova o caso, com o
  motivo, se uma delas tiver lápide. A conta da governança não mudou.
  Com eles consertados, a suíte inteira mostrou o segundo acoplamento do
  mesmo tipo: os cenários da janela usavam as sementes `0x61` a `0x64`
  para o agente novo da `C_c`, que são as dos agentes de teste das portas
  (`teste-1` a `teste-4`); um caso anterior grava o `teste-2` no journal
  da suíte, e a conferência recusava — com razão — o `configure` que
  mudava a entrada de um agente citado. Os agentes dos casos da
  configuração nova passaram a sementes que nenhum outro caso usa, e o
  ajudante do `configure` reprova o caso, com o motivo, se o journal já
  cita o agente dele.

**A terceira rodada, curta, e o fim da linha** (11/12/2026). Um adversário
(Opus, esforço máximo) tentou quebrar a segunda rodada (`775cc0b..f8bcaa8`).
A recusa da pessoa tirada resiste: nem a citação antes do `configure`, nem
uma `PESSOA_REGISTRADA` que não venha de um administrador, nem a 65ª
pessoa, nem a compactação no meio dão um falso negativo, e nenhum falso
positivo fica sem saída. Os consertos da suíte não tornam nenhum caso de
segurança vacuamente verdadeiro. **Um resíduo baixo, [B]**: o A3 de um
avanço em tempo de execução (`slots::controle_do_avanco`) era a quarta
porta que escreve o controle, e a única sem o guarda — o `cancel` só da
`C_c` de um pedido conjunto cujo G2 se perdeu, num boot cujo passo R não
refez a área, apontava o controle para a tentativa sem a área selada para
ela. Com a área por refazer, ele agora diz o journal sem acrescentar a
tentativa, como o A3 do passo R e o boot fora do conjunto vivo; a gravação
depois do avanço, com o A2 feito, ou a reconciliação do boot seguinte a
acrescenta. A ordem da persistência não muda. O caso
(`o_a3_do_avanco_nao_acrescenta_a_tentativa_sem_a_area`) reprovou sem a
correção (33 de 34 na suíte filtrada do x86) e passou com ela (34 de 34).
Informativo: as sementes do grupo novo dos casos da configuração são as dos
dispositivos 1 a 3 da suíte, que os casos do enlace revogam — hoje sem
efeito, em espaços de nomes separados. **A linha de rodadas adversariais
do lote da troca se encerra aqui** (6.2 do `CLAUDE.md`): esta rodada só
achou o que é baixo.

**A CI 627** (11/12/2026). Verde no `644c749`: os 48 jobs passaram. A
bancada da atualização ficou mais lenta: no ARM, 167 minutos, contra 112 na
CI 626, dentro do teto de 240; no x86, de 23–26 para 59–68 minutos. A
margem do ARM caiu para 73 minutos, e a causa fica para investigar antes
que ela se esgote.

#### A proposta nova (1/12/2026)

> **Decidida em 7/12/2026** — ver [a fechada](#a-persistência-a-p-historia-e-a-c-compacta-fechadas). O texto
> abaixo é o registro da proposta, como estava antes da decisão.

As medidas saem do `cargo xtask historia` (`xtask/src/persistencia/historia.rs`). Ele roda no x86_64, no QEMU, com o
`swtpm`, e lê a base compactada de verdade no hospedeiro. Cada número diz se foi medido ou se é conta.

**O problema, medido.**
- **O crescimento.** Cada operação que muda autoridade deixa na base, para sempre, de 255 a 470 bytes, medido.
  Mais da metade é a decisão copiada (`AUDITORIA_HISTORICA`). Alguns exemplos:
  - `policy.assign`: 301 B;
  - `credential.rotate`: 468 B;
  - o ciclo de um agente: 604 B;
  - o ciclo de um dispositivo (parear e esquecer): 787 B.

  Não crescem: o commit do armazém, as mensagens, o login e as leituras. O anel da auditoria é constante, uns
  165 KB. O registro de pessoas tem teto de 64.
- **A capacidade.** Com a região de 8 MiB, numa mistura realista de 325 B por operação, a base passa de 3/4 da região
  em umas 18 800 operações e deixa de caber em umas 25 200. É conta, com o crescimento medido, conferida numa região
  de 1 MiB, onde a conta deu umas 2000 operações e a medida também. A 10, 100 ou 1000 operações administrativas por
  dia, isso dá uns 5 anos, 6 meses ou 19 dias. Uma automação que registra e revoga um agente por tarefa está no
  último caso.
- **O fim.** Em 100% a operação falha, dizendo que não ficou gravada, e a persistência fica indisponível. **O boot
  seguinte não recupera**: a base cabe, mas o registro do boot não cabe mais, em todo boot. Isso foi medido numa
  região de 210 KiB, em release. A única saída hoje é reinstalar, que o dono já recusou como solução.
- **O tempo e a memória não são o limite.** Ambos medidos em três tamanhos:
  - o tempo é linear, uns 0,29 ms por setor; a conta dá uns 3,6 s por compactação no teto, em release, sem KVM;
  - a memória é constante, com o pico do heap entre 1,55 e 1,62 MB.

  O limite é o espaço.
- **Um defeito [B] à parte, já em correção.** Com a base entre 3/4 e 100% da região, o coletor a recompactava sem
  parar. Foram 25 compactações em 60 s com a máquina ociosa, cada uma avançando o contador NV do TPM. A correção muda
  **quando** compacta, e não o que se guarda. Ela não decide esta proposta.

**O que o contador já cobre, e o que não cobre** (as cinco alternativas, a R1 e a R6):
- O contador cobre a cópia antiga. Uma base, uma região, um checkpoint ou um disco de antes da revogação, devolvidos,
  têm a âncora menor que o contador e são recusados pelo mecanismo de hoje, sem código novo. As bancadas da fotografia
  antiga já conferem isso.
- O contador **não** cobre uma base escrita errada pelo próprio kernel: o MAC e a âncora estão certos, e a lápide
  sumiu. Esse é o risco de toda alternativa que resume. Ele é de correção do consolidador, e não de rollback.
- **O achado que vale para qualquer resumo.** O `AGENTE_REVOGADO` não é uma lápide em memória: `identidade::revogar`
  tira o agente da tabela, e nada mais. Um agente da imagem continua revogado só porque a entrada é reaplicada
  depois da imagem, em todo boot. Um consolidador que monte a base pela memória faria esse agente voltar.

**As alternativas.**
1. **Manter**, com a correção do laço (o [B] acima) e um aviso que só sinaliza perto do teto.
   - Semântica: nenhuma mudança. A R1 e a R6 ficam intactas.
   - Fim: a máquina para, fechada, em umas 25 mil operações, e a saída é reinstalar.
2. **Aumentar a capacidade.** Por exemplo, uma partição de 64 MiB, que dá umas 80 mil operações.
   - Semântica: nenhuma mudança.
   - Alcance: só para instalações novas. A partição de estado está colada à do armazém e não cresce no lugar, e
     migrar uma máquina instalada seria trocar o layout do journal sob a âncora.
   - O tempo cresce junto: uns 14 s por compactação no teto e uns 20 s a mais no boot.
   - **Só adia**: o fim continua existindo, mais longe.
3. **Checkpoints verificáveis.** A base dobra a história que substitui. Ela guarda:
   - o estado final de cada entidade e **todas** as lápides;
   - a decisão que fixou cada estado final;
   - um compromisso encadeado (SHA-256) sobre as decisões dobradas, com a contagem.

   Fica assim:
   - Crescimento: a base cresce com as **chaves distintas**, e não com o número de operações. Um agente ou
     dispositivo revogado custa uns 250 a 285 B, com a decisão; um `policy.assign` repetido, nada.
   - Formato: é um tipo de entrada novo, só para frente, e o kernel do slot antigo recusa a base nova.
   - Recuperação: nenhuma fronteira de queda nova, porque o checkpoint é a própria base.
4. **Histórico segmentado.** O ativo guarda o estado dobrado, e a história vai para segmentos selados, com o hash de
   cada um no índice ancorado.
   - Nada se descarta, mas é um modelo novo de armazenamento e de leitura da auditoria.
   - Precisa de uma área nova, só em instalações novas.
   - Traz fronteiras de queda novas.
   - A área dos segmentos enche como a região de hoje, um andar acima.
   - Contém a 5 inteira e é a mais cara.
5. **Consolidação** com as lápides inteiras e a decisão que fixou cada estado.
   - É a 3 sem o compromisso, e sem tipo de entrada novo: o leitor de hoje lê a base nova, e o rollback A/B continua
     funcionando.
   - As decisões intermediárias saem sem deixar rastro verificável.

**Os riscos.**
- **(1) e (2):** a máquina para, só mais tarde na (2).
- **(3) e (5):**
  - a dobra errada: a lápide ou o `AGENTE_REVOGADO` que sai, o estado anterior que volta, a ordem da reposição;
  - as decisões intermediárias que deixam a base. Isso toca a 1.7, a auditoria e a proveniência existentes: na (3)
    elas viram um compromisso verificável contra uma cópia de fora; na (5) somem.
- **(3):** o formato só para frente, a amarrar ao piso da atualização A/B.
- **(4):** o custo, a superfície nova e a área que enche.

**O impacto.**
- **(1):** nada além do [B].
- **(2):** o tamanho da partição no `xtask` e na imagem de produção.
- **(3) e (5):** a compactação (`grupo_da_base` e `compactar_sozinho`) e a reposição. Na (3), também o `diario`, com o
  tipo novo, e o PERSISTENCIA.
- **(4):** o layout, o `diario`, o boot e a leitura da auditoria.

**A recomendação: a (3)**, com quatro condições:
- **A dobra só acontece quando é preciso.** Ela entra quando a base passa de metade da região, e não em toda
  compactação. Uma máquina comum nunca dobra, e guarda toda a história como hoje.
- **Nada de decisão some sem prova.** Cada estado final leva a decisão que o fixou, e as decisões dobradas ficam no
  compromisso encadeado. Hoje não há exportação da auditoria, só o `audit.read`. O compromisso se confere contra
  qualquer cópia da história que alguém leia por ele antes da dobra. A dobra não espera essa cópia, e a falta dela
  só tira a prova, sem tirar autoridade nem lápide. Uma exportação própria seria um mecanismo novo, e fica fora
  desta proposta.
- **As lápides são todas explícitas.** Isso vale para `LAPIDE`, `DISPOSITIVO_REVOGADO`, `CHAVE_MORTA` e
  `PESSOA_REVOGADA`, e para um `AGENTE_REVOGADO` por chave revogada. Nada vem da tabela em memória.
- **O formato novo só depois do slot novo confirmado.** A primeira dobra espera a atualização A/B confirmar o slot,
  como na migração do ICP-5.

A (5) é a mais barata, mas perde as decisões intermediárias sem rastro, e a 1.7 pede que a proveniência exista. A (4)
preserva tudo, mas só muda o fim de lugar e custa o maior conjunto de testes. A (2) pode vir depois, como [B], para
instalações novas, se a (3) não bastar.

**O plano de validação** da (3):
- **Equivalência no hospedeiro.** A história reposta tem de dar o mesmo estado que a dobra reposta, sobre histórias
  sintéticas e por propriedade: agentes da imagem e novos, revogados e registrados de novo; papéis, pessoas,
  dispositivos, chaves, a lápide do quórum e a política.
- **A bancada de persistência:**
  - uma história longa, sintética, de dezenas de milhares de operações, dobrada;
  - o boot que repõe o mesmo estado;
  - a queda em cada fronteira da compactação.
- **As mutações:**
  - a lápide que sai;
  - o `AGENTE_REVOGADO` que sai, com um agente da imagem;
  - o estado anterior que volta;
  - o compromisso que não cobre uma decisão;
  - a dobra antes do limiar.
- **Os ataques do disco:** a fotografia de antes da dobra e a base de antes da revogação, devolvidas e recusadas.
- **O rollback A/B:** com o slot antigo antes da dobra, aceito; depois da dobra, recusado e fechado.
- **A cobertura:** as duas arquiteturas, depuração e release, e um adversário, porque toca a R1.

**O que esta proposta não muda sem a aprovação:** o formato, a compactação, a reposição e a semântica da
persistência ficam como estão. Até lá, valem a (1) e a correção do laço.

### AUD-JUNTO

> **Decidida em 30/11/2026** — ver [a fechada](#aud-junto-fechada). O texto
> abaixo é o registro da proposta, com as evidências, como estava antes da
> decisão; a recomendação dele não vale no lugar do que o dono aprovou.

**A decisão de uma mudança no mesmo registro do journal que ela, ou
antes** — o que a CI 509 mostrou, no pareamento.

- **O problema.** A documentação promete que a decisão que autorizou uma
  mudança de autoridade vai no mesmo registro do journal que a mudança —
  "a mudança e a decisão entram juntas, ou nenhuma entra" —, e nunca num
  anterior ([PERSISTENCIA](PERSISTENCIA.md#a-auditoria-no-journal), "A
  decisão vai no registro da operação"; o README, "A auditoria também"; e
  a documentação do módulo, de `gravar_sozinho` e de `concluir`, em
  `kernel/src/persistencia.rs`). O código garante menos onde a decisão é
  registrada antes de a ordem das gravações ser tomada. O gate registra a
  decisão antes de o handler tomar a ordem, e nessa janela o coletor — que
  grava a auditoria pendente a cada dois segundos, ou na hora, com meio
  anel esperando ou com um pedido de dados esperando lugar no caminho da
  auditoria — ou a gravação de outro fio pode levá-la num registro
  anterior: um só de auditoria, ou o da operação do outro fio. Depois,
  `gravar_sozinho` acha a decisão já gravada e grava a mudança sem ela,
  sem erro. A documentação de `gravar_com_a_decisao` chega perto — "junto
  — ou antes, num registro só de auditoria" —, sem o registro da operação
  de outro fio. Só o
  [ARMAZENAMENTO](ARMAZENAMENTO.md#a-ordem-de-uma-mutação) diz o que o
  código faz — a decisão pode ir antes, levada pelo coletor —, e o armazém
  o contorna: o registro da execução, que cita a decisão, é feito com a
  ordem na mão e vai no registro do commit (`kernel/src/armazem.rs`,
  `mudar_em_ordem`). As operações administrativas, a troca da própria
  senha e a gravação do pareamento registram a decisão com a ordem na mão,
  e o que se diz delas vale.
- **A evidência.** A CI 509: "pareamento: esquecer e parear de novo"
  reprovou no boot pela UEFI do ARM, na parte 2 de 2, porque um caso
  anterior deixou o coletor solto, e ele levou a decisão de um
  `device.forget` num registro só de auditoria, antes do da desfeita
  (`kernel/src/pareamento.rs`, `esquecer_pelo_comando`: a decisão é do
  gate, e a ordem é tomada depois). Com uma espera de 2,5 segundos posta
  antes da tomada da ordem, só numa rodada de experimento, e o coletor
  solto, o caso reprova sempre; com o coletor pausado, passa. A suíte
  pausa o coletor, e agora o confere depois de cada caso; fora dela, a
  janela é a de todo dia.
- **O que vale e o que não vale.** Vale: a decisão nunca vai depois da
  mudança; uma mudança no disco tem antes dela, na cadeia, a decisão — ou,
  se a decisão saiu do anel na janela, com mais de 1024 registros entre
  ela e a gravação, e outro escritor gravou primeiro a lacuna que a cobre,
  essa lacuna: a recusa de `gravar_sozinho` à decisão perdida só vê a
  lacuna que a própria gravação leva —; e a reposição refaz a cadeia de
  qualquer registro. Não vale a atomicidade: depois de uma queda entre os
  dois registros, o disco tem a decisão sem a mudança — como uma decisão
  cuja execução falhou, mas sem o registro da falha.
- **A área de 5.3.** A semântica da persistência e da auditoria: a
  garantia escrita do que o journal guarda junto.
- **As alternativas.**
  - (a) Escrever a garantia real — a decisão junto ou antes, nunca depois;
    perdida na janela, a lacuna antes —, e o que uma decisão sem a mudança
    quer dizer depois de uma queda, em todo lugar que promete o mesmo
    registro (ver o impacto). Só documentação.
  - (b1) O kernel cumprir o escrito: o gate registra a decisão de uma
    mudança com a ordem das gravações na mão — espera o journal em toda
    decisão de mudança —, como já fazem as operações administrativas, a
    troca da própria senha e a gravação do pareamento.
  - (b2) O coletor e as gravações de outros fios não levam a decisão de um
    comando ainda em execução.
  - (b3) O padrão do armazém: cada mudança decidida pelo gate grava, com a
    ordem na mão, a execução que cita a decisão, no mesmo registro da
    mudança — a decisão pode ir antes; a execução, nunca. A gravação exige
    a execução, e não a decisão, neste registro, e a documentação diz isso
    no lugar da promessa de hoje.
  - (c) Deixar como está.
- **Os riscos.** (a): nenhum no código; a garantia escrita fica mais
  fraca, e quem lê a auditoria depois de uma queda tem de saber que uma
  decisão sem a mudança pode ser a de uma mudança que não chegou ao disco,
  e que uma mudança com a lacuna antes pode ter perdido a decisão. (b1):
  latência e contenção no gate, serializado com o disco, em toda decisão
  de mudança. (b2): um comando longo ou suspenso segura a drenagem, e o
  anel pode perder registros; mais estado no caminho da auditoria. (b3):
  um registro de auditoria a mais por mudança de autoridade, que é rara; e
  cada caminho de mudança precisa gravar a execução dentro da ordem — um
  que esqueça volta ao de hoje, e o `xtask` pode conferir quem conclui sem
  ela. (c): a documentação continua prometendo o que o código não faz.
- **O impacto.** (a): a documentação dos caminhos em que a decisão é
  registrada antes de a ordem ser tomada — o PERSISTENCIA ("A decisão vai
  no registro da operação" e o `key.create`), o PAREAMENTO (o
  `device.forget`), o README ("A auditoria também", o `key.create` na
  tabela de comandos, a tabela e o roteiro do armazém), a documentação de
  `kernel/src/persistencia.rs` (o módulo, `gravar_sozinho`, `concluir`,
  `gravar_operacao` e `gravar_atualizacao`), de `kernel/src/slots.rs`, de
  `kernel/src/armazem.rs` e de `kernel/src/agent/commands.rs` — e o resumo
  do `key.create`, que o `agent.describe` mostra. (b1): o gate e a ordem
  das gravações, em `kernel/src/autorizacao.rs` e
  `kernel/src/persistencia.rs`, para toda decisão de mudança. (b2): o
  coletor, a drenagem e o anel da auditoria. (b3): os caminhos de mudança
  que concluem fora do padrão do armazém — o `device.forget`, o
  `key.create`, a atualização (`slots.rs`) e os que usam `concluir`,
  `gravar_operacao` e `gravar_atualizacao` —; `gravar_sozinho`, cuja
  exigência passa à execução; e a mesma documentação da (a), com a
  garantia nova.
- **O plano de validação.** (a): o revisor confere os textos contra o
  código; um caso da suíte solta o coletor na janela — por um gancho
  antes da tomada da ordem num handler — e confere que a decisão foi num
  registro anterior e que a mudança está no disco com a decisão antes
  dela; outro faz a decisão sair do anel na janela e confere a mudança com
  a lacuna antes. (b1), (b2) e (b3): os mesmos casos, conferindo o mesmo
  registro — a decisão na (b1) e na (b2), a execução que a cita na (b3)
  —; a bancada de persistência com os cortes de energia; a medida da
  latência do gate (b1) e da perda do anel sob carga (b2); e, na (b3), a
  mutação de um caminho sem a execução, que o caso e o `xtask` acusam.
- **As fechadas.** A 1.7 — a auditoria e a proveniência existentes: a (a)
  não muda nenhuma das duas; a (b1) e a (b2) mudam o caminho da
  auditoria, não o que ela registra; a (b3) acrescenta, por mudança, o
  registro de execução que o armazém já grava.
- **A recomendação provisória.** (b3). Ela usa o mecanismo que o armazém
  já usa e documenta, sem latência nova no gate nem estado novo no
  coletor, e dá uma garantia que o código cumpre e confere: a mudança e a
  execução que cita a decisão entram juntas, ou nenhuma; a decisão, junto
  ou antes. A (a) é a alternativa mínima — nada de segurança muda, porque
  a decisão nunca vai depois da mudança, e a que se perde fica marcada
  antes dela, como lacuna —, mas deixa implícita a ligação entre a mudança
  e a decisão, e a perde junto com a decisão que sai do anel.
- **Destrava.** Nada do roteiro; a documentação passa a dizer o que o
  código faz.

### AUD-FALHA

> **Decidida em 30/11/2026** — ver [a fechada](#aud-falha-fechada). O texto
> abaixo é o registro da proposta, com as evidências, como estava antes da
> decisão; a recomendação dele não vale no lugar do que o dono aprovou. Aqui o
> dono aprovou a (c), e não a (a) que o dossiê recomendava.

**A morte de um processo por uma falha, na auditoria** — do #451, no lote
B do #448.

- **O problema.** Um processo que lê o contador de ciclos — desde o #451,
  fora do anel 3 e do EL0 —, que executa uma instrução privilegiada ou
  que lê a memória do kernel morre pela falha — a de proteção, ou a de
  página, na leitura da memória do kernel. Desde o lote B2, toda exceção
  que o processo provoca no anel 3 e no EL0 o mata do mesmo jeito — a
  divisão por zero, o `ud2`, o passo do `TF`, o `brk` do ARM —, menos a
  verificação da máquina (`#MC`) e o SError do ARM, que são do hardware e
  continuam parando a máquina. O lote B3 acrescentou as mortes do que ele
  prende: o ponto flutuante e o SIMD (o `#NM` no x86, a classe 0x07 no
  ARM), o seletor do LDT (`#GP`), o `wfi` e o `wfe` do EL0 que iriam
  dormir (a classe 0x01), o `msr daif` do EL0 (a classe 0x18) e o
  `sysenter` (`#UD`; `#GP(0)` num Intel). E fechou os dois caminhos até a
  máquina parada que o adversário do lote B2 achou: o passo adiado por um
  `mov ss`, num processador — o `#DB` do anel 0 com o `BS` como única
  causa volta sem o `TF`, e o processo morre do passo na volta da
  chamada —, e o LDT do reset — o LDT nulo em todo núcleo faz do seletor
  do LDT um `#GP` que mata o processo, e a falha de página também culpa o
  processo pelo `CS` do quadro. O lote B4 acrescentou as mortes do que ele
  prende: o `str`, o `sldt`, o `smsw`, o `sgdt` e o `sidt` do anel 3 (o
  `#GP(0)` do UMIP, num processador que o tem), o `fwait` (o `#NM`, pelo
  `CR0.MP`) e o canal do depurador do EL0 (a classe 0x18, pelo
  `MDSCR_EL1.TDCC`).
  O log diz qual e onde (`processo morto por ... em pc=...`), e a
  contabilidade das falhas a conta (`traps`), mas a auditoria não diz
  nada: a morte por uma falha não é uma decisão, e nunca teve registro —
  nem a saída normal de um processo tem (`kernel/src/usuario/mod.rs`, só o
  log). O NSF, que lê a auditoria, não vê um processo que sonda o kernel
  por falhas.
- **A área de 5.3.** A semântica da auditoria: um registro novo, que não é
  uma decisão.
- **As alternativas.**
  - (a) Deixar como está: o log e a contabilidade das falhas, sem
    registro.
  - (b) Um registro do kernel para toda morte por falha — um método novo,
    com o processo, a falha e o pc. O registro não pode ser gravado no
    tratador da exceção, e vai adiado, pelo coletor.
  - (c) **(do especialista do lote)** Só as falhas de instrução
    privilegiada e de contador, adiadas e com teto: menos volume, e uma
    regra de seleção nova.
- **Os riscos.** (a): o NSF segue cego às sondagens por falha. (b) e (c):
  um método novo na auditoria, que o NSF, o `audit.verify` e a
  reconstrução do boot precisam reconhecer; o volume — um processo que
  lança filhos que falham em série enche o anel, limitado pela cota de
  processos do titular —; e o registro adiado, que uma queda entre a morte
  e a gravação perde.
- **O impacto.** (b) e (c): `politica::auditoria` (o método), os
  tratadores das exceções nas duas arquiteturas e a fila até o coletor
  (`traps`, `fios`), o NSF (`seguranca`, o sinal), os casos `contador:` e
  os das exceções do usuário (`excecoes:`), que os lotes B2 e B3
  acrescentaram.
  (a): nada.
- **As fechadas.** A 1.7 — a auditoria e a proveniência existentes: a (a)
  não muda nada; a (b) e a (c) acrescentam um registro, sem mudar os de
  antes, e o `audit.verify` e a adoção no boot têm de reconhecê-lo.
- **O plano de validação.** (b) e (c): os casos `contador:` e os das
  exceções do usuário conferem o registro, com o processo e a falha; as
  mutações — o registro ausente, e o registro sem o processo —; a cadeia,
  a adoção no boot e o volume sob uma rajada de mortes; as duas
  arquiteturas.
- **A recomendação provisória.** (a) agora; (c) se o NSF precisar do
  sinal. Antes do lote B2, no x86, uma exceção do anel 3 que não fosse #GP
  nem #PF — o `int3` já era um #GP — parava a máquina, e no ARM o `brk` do
  EL0 com os imediatos do estouro de propósito também — e com ela o fim da
  auditoria que ainda não tinha ido ao journal —; o lote B2 as faz matar o
  processo, como as outras — e o lote B3, que prende o ponto flutuante e
  o SIMD, faz morrer também o programa de fora que os use —, e é por eles
  que a morte por falha fica um evento comum, que esta decisão pergunta se
  a auditoria grava.
- **Destrava.** Nada do roteiro; um sinal novo para o NSF.

### AUD-CAMPO

> **Decidida em 30/11/2026** — ver [a fechada](#aud-campo-fechada). O texto
> abaixo é o registro da proposta, com as evidências, como estava antes da
> decisão; a recomendação dele não vale no lugar do que o dono aprovou.

**A chave de JSON que a Pessoa digita no console, no detalhe da auditoria**
— do achado A2 do adversário do kernel da rodada 5 de revisão, sobre o
lote EXECUTADO.

- **O problema.** Com alguém entrado, a linha do console com um objeto
  JSON cuja chave o comando não declara — `log.tail {"<texto>":1}` — é
  recusada pela validação dos parâmetros, e a recusa vai à auditoria por
  `autorizacao::auditar_invalido`, chamada no `despachar` de
  `kernel/src/interpretador.rs`, com o campo como veio no `detalhe` do
  registro `INVALID_ARGUMENT`. O registro vai ao journal, que não se
  reescreve; quem tem `audit.read` o lê, e o `security.explain` o explica.
  Desde o lote EXECUTADO, a linha `parametro invalido:` do log diz
  `(campo nao declarado)` no lugar dessa chave (`campo_para_o_log`), porque
  ela "é texto de quem digitou … e pode ser uma senha no lugar errado": a
  auditoria guarda o que o log não leva. A sonda do adversário — as cinco
  senhas da suíte digitadas como chave, com a pessoa de teste, nas duas
  arquiteturas — achou 0 no log, 37 ocorrências no `detalhe` de onze
  registros da auditoria e as 16 senhas e palavras procuradas no journal; o
  próprio caso do lote EXECUTADO deixa a chave dele (`graviola-madura`) lá.
  E dali ela vai à serial — na CI, ao log do job — por todo diagnóstico da
  suíte que diga os registros da auditoria em que ela está: numa falha que
  nada tinha com a chave, o mesmo registro gravado duas vezes, ela foi a uma
  linha dela (o informativo 2 do adversário do kernel da rodada 8); desde o
  lote ICACHE-7, não pelos diagnósticos dos casos que digitam um segredo,
  que não levam o texto — os de dez casos; os de outros três, desde o lote
  ICACHE-8 —, e o que a auditoria grava continua com esta decisão. E o
  `parametros` do registro, o BLAKE2s sem chave do que se digitou, vai à
  serial por todo diagnóstico que diga o registro em `{:?}` — 32 números —,
  também pelos que passam por `sem_segredo`, que não o vê, como a
  conferência não o vê (o informativo 3 do adversário do kernel da rodada
  9; ver os riscos). Sem ninguém entrado, nada disso vai à auditoria. O
  comportamento é anterior ao lote EXECUTADO, que só o deixou à vista. E o
  canal administrativo, que é de máquina, grava do mesmo jeito — com alguém
  entrado ou não — a senha que vem no lugar de um verificador: o
  `credential.rotate` recusado de `pessoas: os estados nao se confundem`,
  que a manda de propósito, vai à auditoria com o `parametros` igual ao
  BLAKE2s sem chave dos parâmetros como vieram, com a senha dentro — a
  recusa grava os `pedido.parametros` pelo `auditar_administracao`
  (`kernel/src/agent/administracao.rs`) —, em toda rodada do caso, sem
  regressão nenhuma; o resumo se adivinha por dicionário, dado o
  identificador da pessoa, que os outros registros dão. Não é o console de
  uma Pessoa entrada, o desta decisão, mas é o princípio que os riscos da
  (a) já dizem; desde o lote ICACHE-9, a senha do caso é uma das da suíte,
  `OUTRA_SENHA` (o informativo 2 do adversário do kernel da rodada 10).
- **A área de 5.3.** A semântica da auditoria: o que o registro de uma
  recusa grava do que a Pessoa entrada digitou. O N6 do passo 1 da
  continuidade e o I7 do lote B do #448 aplicaram como [B] a regra de que a
  senha não vai à auditoria à linha digitada num console sem ninguém
  entrado — o N6 à linha que não é comando, o I7 ao comando que existe —;
  com alguém entrado, o I7 manteve o comando com o resumo dos parâmetros.
  Estender a regra ao `detalhe` de quem entrou muda o que a auditoria diz de
  uma pessoa, e por isso este dossiê a trata como [C]. Se o dono a vir como
  a mesma regra, ela passa às [B].
- **As alternativas.**
  - (a) No console, o `detalhe` diz o que o log diz: o nome que o comando
    declara — texto do registro de comandos —, ou `(campo nao declarado)`.
    Os canais do agente e o nativo ficam como estão: lá a chave vem de uma
    máquina, e ajuda a depurar.
  - (a′) O mesmo nos três caminhos (`kernel/src/interpretador.rs`,
    `kernel/src/agent/mod.rs`, `kernel/src/nativo.rs`).
  - (b) Um resumo da chave digitada, como o `resumo_dos_parametros`
    (BLAKE2s sem chave): guarda a distinção entre chaves, mas é mais uma
    forma no registro, e um resumo sem chave se adivinha por dicionário.
    Com uma chave secreta, pede custódia nova — outro [C].
  - (c) Não mudar, e dizer no texto que a auditoria guarda a chave
    digitada.
- **Os riscos.** (a): a auditoria deixa de dizer qual chave desconhecida a
  pessoa mandou — a tela ainda diz, a quem digitou. E a chave digitada
  continua no registro por outro campo: o `parametros` da recusa é o
  BLAKE2s sem chave dos parâmetros como vieram — o resto da linha depois do
  nome do comando, o objeto JSON inteiro, com a chave dentro —, porque
  `auditar_invalido` recebe os parâmetros sem tratar (`params.0`, no
  `despachar`) e `auditar` grava o `resumo_dos_parametros` deles. Ele se
  adivinha por dicionário, como o de um comando aceito, que o I7 mantém; e a
  conferência dos segredos da suíte não vê resumo nenhum: ela lê os cinco
  campos de texto do registro (o informativo 1 do adversário do kernel da
  rodada 6). (a′): também tira a ajuda de depuração dos canais de máquina,
  onde não há senha digitada. (b): mais uma forma no registro, e o
  dicionário. (c): o texto de quem digita continua no journal.
- **O impacto.** (a): uma linha do `despachar` — a chamada de
  `auditar_invalido` passa `campo_para_o_log(comando, campo)` —; o caso do
  lote EXECUTADO passa a conferir também a auditoria e o journal; os casos
  que conferem o `detalhe` de um `INVALID_ARGUMENT` do console com a chave
  como veio, se houver; o texto. Não mudam o formato do registro, a
  cadeia, o journal, o Gate, a Policy nem a decisão; os registros já
  gravados ficam como estão. A (a) muda só o `detalhe`: o `parametros` do
  mesmo registro continua o resumo dos parâmetros como vieram, com a chave
  digitada dentro — a recusa sem ninguém entrado, essa, grava o resumo do
  vazio (`recusar_sem_login`).
- **As fechadas.** A 1.7 — a auditoria e a proveniência existentes: a (a)
  muda o conteúdo de um campo de um tipo de registro do console, e não o
  formato nem a cadeia. O I7 — "com alguém entrado, o comando vai com o
  resumo dos parâmetros, como sempre", no caso dele — não se reabre: o
  resumo dos parâmetros de um comando aceito fica como está.
- **O plano de validação.** O caso do lote EXECUTADO confere a chave
  digitada fora da auditoria e do journal, e `(campo nao declarado)` no
  `detalhe` do registro; a mutação "o detalhe com a chave como veio" o
  reprova; a sonda das cinco senhas roda de novo, com e sem login; a suíte
  inteira nas duas arquiteturas, o job de lints e a CI completa.
- **A recomendação provisória.** (a): a correção menor que fecha a
  diferença entre o log e a auditoria, no único caminho em que a chave vem
  de uma pessoa.
- **Destrava.** Nada do roteiro. Desde o lote ICACHE-5, a conferência dos
  segredos da suíte procura cada palavra de seis bytes ou mais de cada
  senha na auditoria inteira e, nos dois casos que o leem, no journal. O
  caso do lote EXECUTADO deixa lá a chave dele, `graviola-madura`, que
  junta palavras de duas senhas da suíte, e fica no fim da tabela, depois
  dos casos que conferem essas senhas; até a decisão, um caso novo que as
  confira, na mesma parte e depois dele, reprova por este caminho.

### POL-RAIZ

> **Decidida em 7/12/2026** — ver [a fechada](#as-exposições-achadas-no-desenvolvimento-fechadas). O texto
> abaixo é o registro da proposta, como estava antes da decisão.

**A política gravada na raiz diante de uma versão que exerce permissões
novas.** Achada no sub-lote (b) da [DT-1](#dt-1-fechada), em 30/11/2026 (o
achado G do adversário do sub-lote (a)); nada implementado além do texto.

- **O problema.** A política vigente é lida de `/etc/duke/politica` no boot,
  tal como está: sem versão, sem migração, sem mescla com a embutida (a
  embutida, a de emergência, só vale quando o arquivo falta).
  `/etc/duke` mora na partição raiz, fora dos slots, e a atualização A/B não
  a toca ([ATUALIZACAO](ATUALIZACAO.md#o-que-fica-de-fora)). O
  `policy.write` muda a política só na memória, e o teto do administrador
  numa política dessas também não tem a permissão nova. Uma versão cujos
  programas do produto exercem uma permissão que a política da raiz não
  enumera regride em silêncio, e o operador não tem caminho em execução
  para corrigir. Com o `system.listen` da DT-1, o Terminal e o servidor de
  janelas ficam sem os nomes e sem o foco na abertura (falha fechada; o
  console físico continua).
- **As evidências.** As permissões que entraram depois da A/B — o
  `fs.restore`, o `device.suspend`, o `fabric.stream` e o `system.listen` —
  entraram só na política padrão e nos manifestos, sem migração nem nota de
  operação. Para as três primeiras, o efeito é uma função nova que não
  funciona; para o `system.listen`, é a regressão de uma função que já
  existia.
- **As alternativas.**
  1. **Conferir na instalação**: a instalação (e o `cargo xtask provisionar
     --imagem`) confere que as permissões declaradas pelos manifestos dos
     serviços do sistema estão no papel `sistema` da política da raiz, e
     recusa armar a versão, com o motivo. Não muda a semântica da política;
     acopla a instalação à política vigente, que o quórum já consulta.
  2. **A atualização traz a política**: o slot leva uma política, e a
     confirmação a grava na raiz. Muda a persistência (a raiz escrita por
     uma atualização) e a autoridade (quem publica a imagem passa a
     reescrever a política da máquina).
  3. **Uma operação administrativa persistente**: um `policy.write` que
     grava na raiz, com prova e quórum. É o caminho geral para qualquer
     permissão nova, mas abre a escrita da política em produção.
  4. **Aceitar**: a falha fechada documentada; o operador refaz a raiz.
- **Os riscos.** (1): baixo; a recusa chega antes da regressão. (2): o
  publicador da imagem vira administrador da política de toda máquina. (3):
  um vetor novo de escrita da política, que pede o seu próprio modelo de
  quórum e de auditoria. (4): a regressão silenciosa continua.
- **O impacto.** (1): `slots.rs`, o `xtask` e a bancada da atualização. (2)
  e (3): a persistência e a autoridade da política.
- **A recomendação.** (1) agora — a menor, não reabre nada e troca uma
  regressão silenciosa por uma recusa na instalação —; (3) como trabalho
  futuro, se o dono quiser políticas mantidas em campo. Não a (2).
- **O plano de validação de (1).** Um caso da bancada da atualização: a raiz
  com a política de antes da DT-1 e uma imagem com o Terminal que declara
  `system.listen` — a instalação recusa, com o motivo, nada armado; com a
  política certa, arma. A mutação que tira a conferência reprova o caso.

### R13-CONSENT

> **Decidida em 7/12/2026** — ver [a fechada](#r13-consent-e-alc-temp-direção-decidida). O texto
> abaixo é o registro da proposta, como estava antes da decisão.

**O consentimento — a Pessoa perguntada, e o registro que ela lê.**
Decidido com a [ALC-TEMP](#alc-temp) (DX-1).

- **O problema.** A fase 13 promete quem pediu, o que foi feito, e "um
  registro que a pessoa possa ler depois e desfazer". As duas primeiras
  existem: a auditoria grava o titular, a sessão, o processo e o programa
  de cada decisão, e o console diz `executado: … (agente N)` ou
  `(pessoa)`. Falta perguntar: "um `set_value` do agente troca o que a
  pessoa estava digitando, e nada pergunta a ela antes" ([Operar por uma
  pessoa](../README.md#operar-por-uma-pessoa), "O que ainda não há") —
  hoje, o que separa os dois é o arrendamento, e "pessoa e agente estão no
  mesmo nível" ([Coordenação](../README.md#coordenação)). E falta o
  registro que a Pessoa lê: o `audit.tail` exige `audit.read`, que o
  `observador` e o `operador` não têm ([OPERACAO, Os comandos de todo
  dia](OPERACAO.md#os-comandos-de-todo-dia)).
- **A exposição de hoje.** Baixa: um agente com `ui.act` edita o campo que
  a Pessoa largou — passado o arrendamento dela — sem perguntar, e a
  edição fica gravada; a Pessoa não lê o que fizeram em nome dela.
- **As alternativas.** (a) **(minha, pelo precedente do quórum)** A
  política marca as permissões que, pedidas por um agente sobre o que é da
  Pessoa, pedem a confirmação dela, no caminho dela (DT-1); o gate decide
  de novo com a confirmação — uma decisão que espera alguém, um desfecho
  novo no gate. (b) A expansão temporária — a [ALC-TEMP](#alc-temp) (DX-1),
  na forma que o relatório da continuidade recomendou, o papel com prazo
  —: consentir é dar o papel, e o gate decide como sempre. Quem o dá — só
  o administrador, com prova, ou também a Pessoa, contido no papel dela
  (**(minha)**, pelo precedente do [D8](PAREAMENTO.md#a-decisão-dn-1-opção-a),
  em que ela cria sem o administrador uma relação cujo papel cabe no dela)
  — é a pergunta que o consentimento traz à DX-1. (c) **(minha)** Só o
  registro: a Pessoa lê a auditoria do que foi feito em nome dela, ou no
  que é dela — um alcance novo de leitura —, e nada se pergunta antes. (d)
  Nada.
- **Os riscos.** (a) para a automação de um agente no humano; e a
  confirmação não é uma linha de credencial: sem a DT-1, ela se imita, e
  com a DT-1 recomendada também, a menos que seja pedida no console de
  verdade, depois da sequência da 2(d) — uma pergunta nova no kernel. (b)
  é autoridade dada por um tempo: o teto, a enumeração e o fim — o prazo
  pelo tempo lógico, que pode parar depois de um salto do civil para trás;
  a revogação de quem deu e de quem recebeu — têm de ser da própria
  política, e não de uma tabela ao lado, senão é uma segunda autorização.
  (c) não pode mostrar à Pessoa o que é de outros, nem o que uma resposta
  cala — o mesmo `DENY_RESOURCE` para o que não existe e o que é de outro.
- **A recomendação provisória.** (b) + (c), depois da DT-1; a (a) não, por
  ora: uma decisão que espera é um mecanismo novo no gate, e a (b) dá o
  mesmo controle sem ele. Não se delega identidade: o agente continua ele
  mesmo, com mais alcance por um tempo.
- **As fechadas.** Nenhum `ALLOW(*)`: o papel é enumerado. A Policy como
  fonte da decisão. Nenhuma autorização paralela. [O teto não é
  posse](../README.md#o-teto-não-é-posse). E a R1: a revogação não tem
  volta.
- **Destrava.** O título da fase 13; o [R13-DESFAZER](#r13-desfazer).

### ALC-TEMP

> **Decidida em 7/12/2026** — ver [a fechada](#r13-consent-e-alc-temp-direção-decidida). O texto
> abaixo é o registro da proposta, como estava antes da decisão.

**A expansão temporária de alcance, por titular** — a **DX-1** do
relatório da continuidade. Decidida com o [R13-CONSENT](#r13-consent),
alternativa (b).

- **O problema.** Hoje o alcance é do papel, e o que muda o papel é
  `policy.write` e `policy.assign`, com prova, até a próxima mudança. Uma
  expansão temporária, por titular — "esta pessoa, este recurso, por uma
  hora" — é um conceito que a política não tem: uma entrada com prazo, de
  uma identidade e não de um papel, que vence pelo tempo lógico e
  sobrevive a um boot. "Isso não se infere das invariantes" ([README,
  Decisões pendentes](../README.md#decisões-pendentes);
  [USABILIDADE](USABILIDADE.md#decisões-novas--para-quem-decide)).
- **As alternativas.** (a) A entrada com prazo, por identidade e por
  recurso, na política — a forma da USABILIDADE. (b) O papel com prazo — a
  atribuição que vence, o `policy.assign` com fim —, sem entrada por
  recurso: o alcance continua do papel. (c) Nada: o administrador muda o
  papel e o desfaz à mão.
- **A recomendação.** A dada no relatório: **esperar um consumidor;
  depois, o papel com prazo** — a (b). O consumidor à vista é o
  consentimento.
- **Destrava.** O consentimento da fase 13.

### R13-DESFAZER

**O desfazer** — "um registro que a pessoa possa ler depois e desfazer"
([Roteiro](../README.md#roteiro), fase 13).

- **O problema.** O que se desfaz hoje: as contenções, cada uma com o seu
  inverso ([USABILIDADE](USABILIDADE.md#a-contenção-reversível)), e uma
  subárvore do armazém, de uma cópia. O que não se desfaz, de propósito:
  uma revogação ([R1](PERSISTENCIA.md#r1-a-revogação-é-uma-lápide-permanente):
  não existe desrevogar), o journal
  ([R6](PERSISTENCIA.md#r6-restauração-de-um-estado-anterior): a âncora
  recusa um estado anterior), e o estado de autoridade de uma cópia
  ([B5-4](#b5-4)). O armazém guarda a versão de cada arquivo, e não o
  conteúdo de antes.
- **As alternativas.** (a) **(minha)** Desfazer como uma operação nova,
  para a frente, por tipo de operação reversível — a compensação, gravada
  com a decisão dela —, e nunca a volta do journal. (b) **(minha)** Guardar
  por um tempo o conteúdo de antes dos arquivos do armazém, para desfazer
  uma escrita — muda o que o armazém guarda, e as cotas. (c) Só o que
  existe.
- **A recomendação provisória.** (a), só para dados e para operações
  reversíveis, depois do [R13-CONSENT](#r13-consent); a (b) se a (a)
  precisar.
- **Destrava.** Fecha a fase 13.

### R12-SIMD

**O SIMD nos processos** — "o contrato dos registradores"
([Roteiro](../README.md#roteiro), fase 12).

- **O problema.** Os programas não usam SIMD nem AES-NI: o kernel não
  salva os registradores de SIMD de um processo quando troca de processo.
  Até o lote B3 do #448, dois programas que os usassem passavam o estado
  de um ao outro, sem erro — um canal entre titulares, por fora do gate,
  que o adversário do lote B2 mostrou. Desde o lote B3, o kernel prende o
  ponto flutuante e o SIMD no anel 3 e no EL0 — o `CR0.TS` no x86, o
  `CPACR_EL1` em zero no ARM —, e o programa que os usa morre na primeira
  instrução, com a falha contada. Os alvos (`x86_64-unknown-none`,
  `aarch64-unknown-none-softfloat`) e as opções dos pacotes de cifra
  (`programas/.cargo/config.toml`) o garantem para os programas do
  repositório, e o `xtask` confere o kernel e os programas do x86 da
  imagem (`conferir_sem_simd`: o SIMD, o x87, o MMX e, desde o lote B4,
  as máscaras do AVX-512, o AMX, o Key Locker e o que o `llvm-objdump` não
  sabe ler). Desde o lote B4, o `XCR0` também é o
  do kernel em todo núcleo — o x87, o SSE e o AVX que o processador
  declara, e nada mais (`xcr0_do_kernel`) —: o AVX-512 e o AMX ficam
  desligados, e o AMX, que não confere o `CR0.TS`, é `#UD`. O `TPIDR_EL0`
  do ARM e os seletores de dados do x86, que o lote B4 passou a guardar
  por fio, não são estado de SIMD e não mudam o que esta decisão decide.
  O custo: o ChaCha20-Poly1305 em software, 317
  MiB/s no hospedeiro, contra 104 do AES-128-GCM — por isso ele vai
  primeiro ([O TLS de um programa](../README.md#o-tls-de-um-programa)) —, e
  o SHA-256 do BLS do IC, em software ([ICP](ICP.md#as-bibliotecas)).
- **O que a decisão fixa.** Se o kernel salva o estado de SIMD de cada
  processo, e quando; quais componentes do `XCR0` o kernel liga — hoje o
  x87, o SSE e o AVX —; quanto isso custa em memória por fio e em tempo de
  troca; e a forma binária dos programas — os alvos e as opções —, que o
  contrato v2 inclui.
- **As alternativas.** O roteiro só nomeia a decisão; as duas primeiras
  são **(minhas)**. (a) Salvar sempre, em toda troca de processo — o
  estado de um processo nunca fica no registrador enquanto outro roda: a
  troca preguiçosa é a do vazamento de estado de ponto flutuante entre
  processos conhecido desde 2018 (o LazyFP). (b) Salvar só para os
  programas que o declaram no manifesto. (c) Como hoje, desde o lote B3:
  o ponto flutuante e o SIMD presos, e o programa que os usa morre.
- **A recomendação provisória.** (a), medida — a memória por fio e o tempo
  da troca —, e só depois a mudança dos alvos dos programas, numa versão
  da interface nativa: num kernel que não o salva, um programa compilado
  com SIMD morre na primeira instrução.
- **As fechadas.** O DS-2: a forma binária do programa — o ELF dos dois
  alvos — é contrato (SDK.md:69-72), e o que não é crescer é só numa
  versão maior, por decisão própria (SDK.md:84-86): mudar os alvos é uma
  versão nova da interface nativa.
- **Destrava.** As otimizações de cifra da fase 12; o TLS e o IC mais
  depressa.

### R12-CERT

> **A RAIZ está decidida; a REVOGA, aprovada só provisoriamente**
> (30/11/2026). A RAIZ (a) passou às fechadas
> ([R12-CERT-RAIZ](#r12-cert-raiz-fechada)). A REVOGA (a) — nenhuma revogação,
> escrita — vale por enquanto, com o risco documentado, e se reavalia antes do
> mTLS, de certificados de longa duração ou de consumidores comerciais
> sensíveis; a ausência não é uma característica definitiva, e a decisão da
> REVOGA segue aberta aqui.

**A gestão de certificados** — "o NTP, a gestão de certificados e o mTLS,
nessa ordem" ([Roteiro](../README.md#roteiro), fase 12, os incrementos de
infraestrutura). O tempo está feito; a R12-mTLS espera esta. As linhas de
código desta entrada são as do `69cadac`, e não as do `7564758`.

- **O problema.** O roteiro põe a gestão de certificados entre o tempo e o
  mTLS, e não diz o que ela é. A gestão das âncoras existe e basta para os
  programas de hoje (as evidências, abaixo); faltam duas coisas, e as duas
  tocam a 5.3. (1) **A regra das raízes.** A arquitetura diz como uma raiz
  entra — pela imagem, nunca em execução —, e não por que critério, nem de
  quem é a palavra: "outra âncora é outra configuração da imagem, decidida
  à parte" ([ICP, O que fica de fora](ICP.md#o-que-fica-de-fora)), e o
  pré-voo da fumaça real chama a falta dela "o relatório de uma decisão que
  falta" (`xtask/src/rede_principal.rs:24-26`). E o caso já existe: a
  cadeia real de `icp-api.io` fecha na X2 só pela assinatura cruzada da
  ISRG Root YE ([ICP, A fumaça real](ICP.md#a-fumaça-real)); no dia em que
  o servidor deixar de mandá-la, a rede principal cai fechada
  (`TLS_UNTRUSTED`) até uma imagem com a Root YE — sem contorno em
  execução: desde a CERT-B, o `gestor` também só lê as âncoras da imagem,
  como o `livro`. (2) **A revogação**: nenhuma.
- **As evidências.** A avaliação, [B], está feita, e o que ela achou de
  [B] entrou na [CERT-B](#cert-b). As âncoras de um programa são um
  arquivo que ele lê pelo gate, o pacote `tls` não traz nenhuma
  (`tls/src/lib.rs:34-37`; `programas/src/tls.rs:107-137`), e o arquivo
  só tem certificados. Ninguém as escreve em execução: a política padrão e
  a de emergência não dão `fs.write` fora do armazém — `/dados/x` é
  `DENY_RESOURCE` até para o `sistema` (`politica/src/lib.rs:1094-1145`)
  —, e o armazém, o único sistema de arquivos gravável, recusa o caminho
  que não é dele mesmo depois do gate (`kernel/src/vfs/mod.rs:22-27`;
  `kernel/src/armazem.rs:386-395`); e o `gestor`, o único programa em que
  o pedido diz o arquivo, só o aceita de `/dados/tls`. A imagem de
  produção leva só a ISRG Root X1 e a X2, fixadas pela impressão no
  repositório (`PUBLICAS` e `publicas_de`, em `xtask/src/tls.rs`), no
  pacote do slot, que o manifesto assinado cobre e o kernel confere na
  instalação e em cada boot (`xtask/src/producao.rs:632-658`;
  `kernel/src/slots.rs:379-420`): trocá-las é uma imagem nova, pelo
  quórum `system.update` ([ATUALIZACAO](ATUALIZACAO.md#o-que-não-muda);
  [quem confia em quê](ATUALIZACAO.md#quem-confia-em-quê)), como no
  registro de editores, no de fontes de hora (`hora/src/registro.rs:1-7`)
  e no das redes do IC (`web3/src/icp/registro.rs:1-8`). A validação é a
  do `webpki`, pela hora da regra única: a cadeia até uma âncora, o nome, a
  validade da folha e dos intermediários, o `serverAuth` quando a folha
  declara os usos, as restrições de base e as de nome, no máximo seis
  intermediários e o perfil de algoritmos ([ICP, O TLS
  público](ICP.md#o-tls-público-icp-4a)). A validade da raiz não se
  confere: da âncora, o `webpki` guarda o sujeito, a chave e as restrições
  de nome (`rustls-webpki` 0.103.15, `src/trust_anchor.rs:89-99`), e nada
  mais vale na âncora: o uso, o `cA` e o `pathLen`, que ele confere na
  folha e nos intermediários (`src/verify_cert.rs:347-373`, `:411-443`),
  não se conferem nela, nem a extensão crítica desconhecida, que recusa um
  intermediário e na âncora se ignora (`src/cert.rs:53-55`) — uma folha
  comum serve de âncora, como mostrou o adversário da rodada 12. E não
  há revogação: nenhuma lista — o `with_root_certificates` monta o
  verificador sem ela (`rustls` 0.23.45,
  `src/webpki/server_verifier.rs:177-189`) —, o OCSP grampeado é pedido e
  não conferido (`src/client/hs.rs:233`; `server_verifier.rs:272-274`), e
  nenhuma transparência (CT).
- **As alternativas.** Duas decisões, cada uma com as dela.
  - **R12-CERT-RAIZ — quem admite uma raiz, e por que critério.**
    - (a) **(minha)** O modelo de hoje, escrito como regra: a imagem leva,
      por consumidor, as raízes que a cadeia real dele pede, cada uma
      fixada pela impressão no repositório e posta no pacote do slot; nada
      em execução, nada da rede; tirar é uma imagem nova. A raiz que uma
      âncora da imagem já assina de forma cruzada — a Root YE, pela X2 —,
      por um certificado cruzado sem restrição que a âncora perderia — da
      âncora, só as restrições de nome valem: o cruzado sem restrição de
      `pathLen`, e sem restrição de nome que o certificado da raiz não
      tenha; a de uso não pesa, porque o programa só confere servidores — a
      que mantém o `serverAuth` não restringe nada que ele aceite, e a que
      o tira não fecha a cadeia hoje —, é [B]: o que ela assina já fecha
      hoje, pelo cruzado, e como âncora só deixa de depender dele; o
      coordenador a admite com o cruzado conferido contra esse critério, o
      pré-voo e a impressão no commit. Uma
      autoridade nova — sem esse elo — é [C], do dono, uma a uma.
    - (b) **(minha)** O mesmo modelo, e toda raiz nova [C], a cruzada
      também.
    - (c) **(minha)** A lista da Mozilla inteira na imagem, para todo
      programa: cada autoridade dela passa a poder provar qualquer nome a
      um programa — uma confiança nova, muito maior que a de hoje.
    - (d) **(minha)** Âncoras instaláveis em execução, por um comando novo
      com permissão enumerada e auditoria: um caminho de confiança em
      execução, ao contrário dos registros de editores, de fontes de hora
      e de redes do IC, todos da imagem.
  - **R12-CERT-REVOGA — o que vale sem a lista de revogação.**
    - (a) **Nenhuma, escrita** — o de hoje: o certificado vale até vencer;
      a defesa é a validade curta, a hora autenticada, o gate, que decide
      o destino (o `policy.write` o tira, e o `net.block` o corta), e, no
      IC, a prova BLS da resposta.
    - (b) **(minha)** A CRL pelo verificador do próprio `rustls`
      (`with_crls`, sem verificador próprio), baixada pelo programa, pelo
      gate, do ponto de distribuição da autoridade — um destino novo,
      enumerado; a lista vem assinada pela autoridade, e o caminho dela não
      precisa de TLS.
    - (c) **(minha)** A CRL na imagem, baixada na montagem.
    - (d) O OCSP: não — o `rustls` não confere a resposta grampeada, e
      conferi-la pediria um verificador próprio, que o `xtask` proíbe
      (`xtask/src/main.rs:5931-5993`).
    - (e) **(minha)** A transparência (CT): não — uma confiança nova, a
      dos logs, para um cliente que fala com poucos destinos fixados.
- **As vantagens.** RAIZ (a): nada a construir; o caso da Root YE vira um
  commit [B] quando a cadeia mudar — se o cruzado dela pela X2 passar no
  critério, o que está a conferir; senão, ela vem ao dono como [C] —, sem
  a rede principal fechada esperando uma decisão; o crescimento da confiança — uma autoridade nova — continua
  do dono. RAIZ (b): nenhuma raiz entra sem a palavra do dono, e não há
  elo cruzado a conferir. REVOGA (a): nenhum insumo de confiança nem
  semântica nova, como na hora, em que bloquear uma fonte não tira a
  confiança nela e tirá-la é uma imagem nova ([O tempo](../README.md#o-tempo)).
- **Os riscos.** RAIZ (a): o elo se confere no certificado cruzado — o
  emissor dele é uma âncora da imagem, e a chave do sujeito é a da raiz
  nova —, nunca pelo nome; um erro aí admitiria como [B] uma autoridade
  nova. E a raiz, como âncora, não leva o que o cruzado tem — as
  restrições dele e o prazo: a âncora não vence —, nem o uso e o
  `pathLen` do próprio certificado dela, só as restrições de nome; um
  cruzado com uma restrição de `pathLen` — mesmo que a raiz tenha a
  mesma — ou com uma de nome que a raiz não tem faz dela uma confiança
  maior, e então é [C]. A restrição de uso a âncora perde sem aceitar
  cadeia a mais: o programa só confere servidores, e exige o `serverAuth`
  de todo certificado do caminho que declara os usos (`rustls` 0.23.45,
  `src/webpki/verify.rs:258`; `rustls-webpki`, `src/verify_cert.rs:517-518`)
  — o cruzado que o tem não restringe nada que o programa aceite, e o que
  não o tem não fecha a cadeia hoje. O prazo do cruzado, que a âncora
  também perde, fica como o das âncoras de hoje: a raiz admitida vale
  depois de o cruzado vencer. RAIZ (b): quando o servidor deixar de
  mandar o cruzado, a rede principal fica fechada (`TLS_UNTRUSTED`) até a
  decisão e uma imagem com a Root YE. RAIZ (c) e (d): ver as
  alternativas. REVOGA (a): um certificado revogado — a chave do servidor
  vazada — vale até vencer — a folha de `ic0.app` que a fumaça real viu
  valia 90 dias ([ICP, A fumaça real](ICP.md#a-fumaça-real)) —, para quem
  já está no caminho de um destino da política; no IC, perdem-se o
  sigilo e a disponibilidade, e
  não a integridade da resposta. REVOGA (b): o estado desconhecido é uma
  troca entre negar serviço (a lista que não chega fecha a conexão) e não
  proteger (a lista que não chega deixa passar); a lista vencida, a
  profundidade (a folha ou a cadeia) e o tamanho das listas contra os
  tetos do programa **(a conferir)** também se decidem; e a conferência
  do `xtask`, que exige o `with_root_certificates` uma vez em
  `tls/src/sessao.rs`, muda junto. REVOGA (c): a lista fica velha em dias.
- **O impacto.** RAIZ (a) e REVOGA (a): nenhum código além da
  [CERT-B](#cert-b), que já entrou; o roteiro põe a gestão das âncoras
  entre os feitos. RAIZ (b): o mesmo, e uma proposta ao dono por raiz
  nova. RAIZ (c): o teto de 16 KiB do arquivo de âncoras do programa
  (`programas/src/tls.rs:37-38`) teria de crescer mais de dez vezes — o
  pacote de raízes do sistema no hospedeiro de desenvolvimento
  (`/etc/ssl/certs/ca-certificates.crt`) tinha, em 29/11/2026, 120
  certificados em 182 023 bytes —, e com ele a memória de cada programa
  que conecta. RAIZ (d): um comando novo no kernel, uma permissão no
  vocabulário fechado, a persistência das âncoras e a auditoria da troca.
  REVOGA (b): o verificador montado com a lista, a conferência do
  `xtask`, um destino por autoridade na política de quem conecta, a
  bancada com certificados revogados, e a memória das listas.
- **A recomendação provisória.** RAIZ (a): a regra das raízes de hoje,
  escrita — uma autoridade nova é [C], uma a uma, e a raiz que uma âncora
  da imagem já assina de forma cruzada, nos termos da (a), é [B]. REVOGA
  (a): nenhuma revogação, escrita, até haver um consumidor que a peça — um
  programa com certificados de vida longa, ou um servidor do mTLS que
  revogue —; nunca o OCSP nem a CT. A âncora vencida fica como está,
  escrita e testada ([B], na CERT-B: `a_raiz_vencida_ainda_e_ancora`);
  recusá-la mudaria a semântica da confiança, e entraria aqui — o caso
  vira, com a decisão. Nenhuma raiz entra antes da decisão: a Root YE
  espera por ela.
- **O plano de validação.** RAIZ (a), quando a Root YE entrar: o cruzado
  dela pela X2 conferido contra o critério **(a conferir)** — nenhuma
  restrição de `pathLen`, e nenhuma de nome que o certificado dela não
  tenha; o uso, se declarado, com o `serverAuth` —; a impressão dela
  fixada no `xtask`, com as recusas da fixação testadas — elas já têm
  caso, na CERT-B (`a_fixacao_recusa_o_que_nao_e_a_raiz_fixada`) —; o
  teste que conta os blocos do arquivo público
  (`as_ancoras_publicas_da_imagem`) e a leitura única dele que a suíte
  conta (`icp: a rede principal: o dns nao abre nada`) — o arquivo da
  imagem tem menos de 3 KB, e uma raiz RSA de 4096 bits a mais, como a X1,
  o passaria de um `fs.read` de 4 KiB —; o pré-voo sem `TLS_ANCHOR_GAP`
  com a cadeia sem a assinatura cruzada; e a fumaça real. REVOGA (a): o
  texto. REVOGA (b), se vier: no hospedeiro, a lista do `rcgen` — a folha
  revogada, o intermediário revogado, a lista de outra autoridade, a
  vencida e a que falta, nas duas políticas do estado desconhecido —; a
  bancada com um certificado revogado; e as mutações (a lista ignorada, a
  vencida aceita, o desconhecido aberto).
- **O que não se propõe.** A fixação da chave de cada servidor: as âncoras
  por consumidor já fixam a autoridade, e a chave da folha muda a cada
  renovação. O certificado do próprio Duke como servidor: nenhum programa
  aceita conexão — não há `net.listen` —, o canal do agente e o enlace são
  Noise com as chaves do registro, e um TLS servidor pediria uma
  capacidade nova no gate, uma chave de servidor sob a custódia do kernel e
  um nome público. Os certificados X.509 da cadeia de boot — o Secure Boot
  e a EK conferida pelo fabricante, a (a) e a (c) da
  [R13-BOOT](#r13-boot) — são dela, com as raízes dela.
- **O que não espera.** A [CERT-B](#cert-b): as recusas da fixação, a
  raiz vencida, os usos e as restrições presos por testes, as âncoras que
  se leem pela metade ou com um bloco de outro tipo recusadas, as âncoras
  do `gestor` só da imagem, e o texto — nada dela depende desta decisão.
- **As fechadas.** As decisões consolidadas do
  [SEGURANCA](SEGURANCA.md#as-decisões-consolidadas): o TLS é programa, e o
  certificado prova o nome ao programa sem autorizar nada no gate; o nome
  não é recurso da política. O B1: a troca das âncoras da produção é a da
  imagem, pela atualização A/B e o quórum. A D2 do
  [ENLACE](ENLACE.md#as-decisões): nenhuma PKI entre dispositivos. O
  grupo C: nada de mTLS para o IC. E as invariantes: nenhuma alternativa
  daqui dá autoridade a um certificado, nem abre um caminho de
  autorização. A revogação de um certificado não é a do R1: é a do
  servidor, de fora, e não tira nem dá autoridade a ninguém no Duke.
- **Destrava.** A gestão de certificados do roteiro, e com ela a
  [R12-mTLS](#r12-mtls): o que o programa confia no servidor se decide
  aqui; o certificado do cliente — onde mora, quem o emite, como se renova,
  e como se prova a chave dele (um pedido de certificado assinado pela
  chave do kernel seria outro domínio de assinatura **(minha, a
  conferir)**) — é dela. Um servidor do mTLS costuma ter a autoridade do
  operador: pela RAIZ (a), uma autoridade nova, decidida com a R12-mTLS.

- **O que foi decidido e o que segue aberto (30/11/2026).** A RAIZ (a) está
  nas [fechadas](#r12-cert-raiz-fechada). A REVOGA (a) foi aprovada
  provisoriamente: o risco da ausência de revogação fica documentado, e a
  decisão se reavalia antes do mTLS, de certificados de longa duração ou de
  consumidores comerciais sensíveis. A ausência de revogação não é uma
  característica definitiva.

### R12-mTLS

**O certificado do cliente no TLS** — "um domínio de assinatura novo"
([Roteiro](../README.md#roteiro), fase 12).

- **O problema.** O TLS de um programa não manda certificado ("sem
  certificado de cliente"). O mTLS faz o programa provar uma identidade ao
  servidor, e a assinatura do aperto (o `CertificateVerify`) precisa de
  uma chave guardada pelo kernel. O registro de domínios tem um só,
  `ic-request` ([ICP, O domínio](ICP.md#o-domínio)).
- **As alternativas.** (a) Um domínio novo no registro — o do
  `CertificateVerify` do cliente no TLS 1.3 —, com as chaves de assinatura
  das identidades de hoje (`key.sign`, o mesmo gate, a mesma auditoria), o
  certificado como arquivo do programa, e a linha `dominios` da política
  dizendo que papéis o usam. (b) **(minha)** Uma chave à parte, só do TLS,
  com outra custódia. (c) Nada.
- **Os riscos de (a).** A separação de domínio é o que impede uma
  assinatura do TLS de valer como um pedido do IC, e o contrário. O
  `key.sign` assina um resumo de 32 bytes, e **(minha, a conferir)** as
  suítes com SHA-384 têm um resumo do aperto de 48. E quem emite o
  certificado — o operador, uma autoridade de fora — é uma confiança nova.
- **A recomendação provisória.** (a), quando houver um servidor que peça o
  certificado.
- **As fechadas.** O grupo C: nada de mTLS para o IC. O certificado do
  servidor prova um nome ao programa e não autoriza nada. Nenhuma chave
  exportada.
- **Destrava.** A infraestrutura da fase 12. A gestão de certificados, que
  o roteiro põe antes do mTLS ([Roteiro](../README.md#roteiro), fase 12,
  os incrementos de infraestrutura), está conferida na
  [R12-CERT](#r12-cert): o que o programa confia no servidor é de lá; o
  certificado do cliente é desta entrada.

### R12-PROXY

**O *proxy*** — "um destino que o gate não vê" ([Roteiro](../README.md#roteiro),
fase 12).

- **O problema.** O gate decide o destino de cada conexão, e o protocolo é
  do programa. Por um *proxy*, o programa conecta ao *proxy*, e o destino
  de verdade vai dentro da conversa — o `CONNECT` —, que o gate não vê. O
  HTTP/2 já recusa juntar dois nomes numa conexão pela mesma razão
  ([O HTTP/2](../README.md#o-http2), "Uma conexão por origem").
- **As alternativas.** (a) **(minha)** O *proxy* como um destino qualquer,
  e o destino de verdade fora da decisão: o gate deixa de decidir o
  destino. (b) **(minha)** Os dois decididos — o *proxy* e o destino de
  verdade como recurso —, com o `CONNECT` feito por um componente em que o
  gate confia, e não pelo programa que pede. (c) Nada: o de hoje.
- **A recomendação provisória.** (c) até uma necessidade concreta; nunca a
  (a).
- **As fechadas.** As decisões consolidadas do
  [SEGURANCA](SEGURANCA.md#as-decisões-consolidadas): o HTTP é do
  programa, sem HTTP no kernel, e o gate decide o destino.
- **Destrava.** A infraestrutura da fase 12.

### R12-QUIC

**O HTTP/3 e o QUIC** — "o HTTP/3, que depende do QUIC e começa por uma
avaliação" ([Roteiro](../README.md#roteiro), fase 12).

- **A avaliação**, [B], está feita: o [QUIC](QUIC.md). Ela responde às
  três perguntas desta entrada. A associação UDP de hoje filtra o par como
  a RFC 9000 §9 pede do cliente, e a conexão — só o cliente, um caminho,
  sem migração, sem endereço preferido, sem 0-RTT — cabe no gate de hoje,
  numa associação `udp:` decidida pelo destino. Seguir uma mudança de
  caminho pelo próprio programa, por um `net.connect` novo, é [B]. O que o
  caminho pede além disso: o relógio ([C]); o buffer da associação, o lote
  de datagramas por decisão e o modo QUIC do `rustls` sem `std` ([B]).
- **O problema.** Nenhum consumidor do Duke ganha com o HTTP/3: o IC está
  fora pelo grupo C, o HTTP/2 já multiplexa, e o que o HTTP/3 traz — a
  perda sem segurar as outras correntes, uma volta a menos — não aparece
  numa bancada sem perda e com a volta abaixo de um milissegundo. O custo,
  de três a cinco incrementos do tamanho do HTTP/2 **(minha)**, é certo.
- **As decisões do caminho**, no formato curto, no
  [QUIC](QUIC.md#as-decisões-c):
  - **R12-QUIC-RELOGIO** — o relógio do programa no ritmo dos pacotes. A
    única no caminho. Recomendação provisória: nenhuma enquanto o HTTP/3
    estiver adiado; com a necessidade, o instante no resultado do
    `net.recv` e do `net.send` da associação.
  - **R12-QUIC-0RTT** — os dados antecipados e a retomada. Recomendação:
    não.
  - **R12-QUIC-CAMINHO** — a mudança de caminho seguida pelo kernel.
    Recomendação: nunca.
- **A recomendação provisória.** Adiar o HTTP/3 e o QUIC até haver um
  consumidor; esta entrada fica no índice como o lembrete da R12-QUIC-RELOGIO,
  que se decide só quando ele vier.
- **As fechadas.** O grupo C: nada de HTTP/3 nem de QUIC para o IC.
- **Destrava.** A infraestrutura da fase 12.

### R12-IC-TPM

**A chave de assinatura dentro do TPM** ([ICP, O que não existe
ainda](ICP.md#o-que-não-existe-ainda)).

- **O problema.** A semente das chaves de assinatura está selada no TPM em
  repouso (ICP-5), mas a privada mora na memória do kernel, e quem assina
  é ele. Assinar dentro do TPM tiraria a privada da memória.
- **As alternativas.** (a) Como está: a custódia do kernel, a semente
  selada. (b) A chave gerada e usada dentro do TPM, depois do gate — um
  modelo de custódia novo.
- **O risco de (b) — (minha, a conferir).** O Ed25519 não está entre o
  que os TPM 2.0 em uso costumam implementar; com outro algoritmo, a chave
  dá outro Principal — e "outra identidade ou Principal" é do grupo C. E o
  TPM é lento para assinar cada pedido.
- **A recomendação provisória.** (a); voltar a ela depois da
  [R13-BOOT](#r13-boot), conferido o que o TPM da máquina de referência e
  o `swtpm` assinam.
- **Destrava.** A fase 12 (Web3); a custódia que a R12-IC-VALOR pede.

### R12-IC-VALOR

**A rede principal com valor e com canister** ([ICP, Na rede
principal](ICP.md#na-rede-principal)).

- **O problema.** Na rede principal, o Duke só lê: a consulta anônima e as
  assinadas do saldo do `gestor`. "Criar, instalar e carregar lá move
  valor e não volta atrás: fica para quando houver uma chave com cycles e
  a decisão de gastá-los — e nunca na CI." A política padrão não alcança
  destino nenhum dela, e a `carteira` e a `implantacao` só andam nas redes
  da bancada.
- **As alternativas.** (a) Como está. (b) Uma identidade dedicada, com um
  orçamento escrito, os destinos da rede principal enumerados na política
  de uma máquina, as proteções do `gestor`, e a autorização do dono para
  gastar — uma operação irreversível
  ([5.6](../CLAUDE.md#56-o-que-a-autonomia-não-autoriza)). (c) A (b) só
  depois da [R13-BOOT](#r13-boot) e da [R12-IC-TPM](#r12-ic-tpm).
- **A recomendação provisória.** (c).
- **Destrava.** A fase 12 (Web3); a consulta replicada na rede principal,
  que espera um canister do projeto lá.

### R12-IC-OUTROS

**O resto do IC.** O [ICP](ICP.md#o-que-não-existe-ainda) lista o que não
existe, "e cada um é uma decisão nova quando vier": o ICRC-2 e o ICRC-3; o
selo de código do Duke valendo para o módulo implantado no IC; o `icp-cli`
dentro do Duke; o CDK; o compartilhamento de chaves; exportar ou importar
uma privada. Nenhum tem necessidade demonstrada. Exportar uma privada
esbarra na custódia (1.7: nenhuma chave exportada); compartilhar uma chave
entre identidades, na delegação de identidade (5.3); as delegações, as
chaves de sessão, a EVM e o HTTP/3 do IC são do grupo C (ver [as
fechadas](#as-fechadas-que-não-se-reabrem)). Recomendação provisória:
nenhum, até uma necessidade.

### R15-REMOTOS

**Os recursos remotos.** Como os outros marcos da fase 15, "cada um pede
uma decisão própria antes" ([Roteiro](../README.md#roteiro), fase 15); as
fontes não os definem além do nome, e o sentido abaixo é o comum.

- **O problema.** Usar, deste Duke, um recurso de outro da mesma Pessoa.
- **As fechadas que ele esbarra.** O conjunto fechado de mensagens do
  enlace (D3); a autoridade composta no destino (D4, DF-5); a Fabric não é
  autoridade.
- **As alternativas.** (a) **(minha)** O recurso servido por um programa do
  outro Duke, por uma intenção da malha e um fluxo — nada novo no kernel.
  (b) **(minha)** Um domínio próprio no enlace para uma classe de recurso,
  como a DF-4 fez para o fluxo. (c) Nada.
- **A recomendação provisória.** (a) primeiro, medindo o que falta.

### R15-PRESENCA

**A presença.**

- **O problema.** Saber se um Duke da Pessoa está ao alcance, agora.
- **As fechadas que ele esbarra.** A D7: o endereço é configuração, e não
  há descoberta; a descoberta local e o broadcast estão fora
  ([ENLACE](ENLACE.md#o-que-fica-de-fora),
  [PAREAMENTO](PAREAMENTO.md#o-que-fica-de-fora)). E a D3: o enlace tem
  "um conjunto fechado de mensagens" (ENLACE.md:35-38) — a (a) o cresce.
- **As alternativas.** (a) **(minha)** A presença só entre os já
  relacionados, pelo endereço da relação — uma mensagem a mais no conjunto
  fechado do enlace. (b) A descoberta local — esbarra na D7, e não se
  propõe aqui. (c) Nada.
- **A recomendação provisória.** (a). O handoff não espera por ela: a
  DH-3 escolhe pelo nome do pareamento, sem lista.

### R15-CONTINUIDADE

**A continuidade.**

- **O problema.** Retomar o trabalho — um fluxo, uma conversa — depois de
  uma queda, ou noutro Duke.
- **As fechadas que ele esbarra.** O fluxo é volátil, e a retomada, a
  migração e a recuperação estão fora
  ([FLUXOS](FLUXOS.md#o-que-fica-de-fora)); um fluxo que acaba não volta
  ([SDK](SDK.md#o-que-não-existe)).
- **As alternativas.** (a) **(minha)** A continuidade no protocolo do
  programa: um fluxo novo, e o programa retoma de onde parou. (b)
  **(minha)** Fluxos que se retomam no kernel — mudam o que o DN-2 entregou
  como volátil. (c) Nada.
- **A recomendação provisória.** (a), depois do
  [handoff](#r15-handoff): o roteiro o põe antes — o [DN-4](#dn-4) —,
  porque ele bloqueia a continuidade.

### R15-PACOTES

**Os pacotes.**

- **O problema.** "Não há gerenciador de pacotes, repositório,
  dependências entre programas nem atualização de programas: o programa é
  um arquivo selado" ([SDK, O que não existe](SDK.md#o-que-não-existe)).
- **As limitações de hoje.** O selo de código da fase 13 não tem
  revogação de um selo nem de uma versão, nem cadeia de editores; a
  confiança é do papel no editor ([O código de fora da
  imagem](../README.md#o-código-de-fora-da-imagem)).
- **As fechadas.** O DS-2: o contrato v2.
- **As alternativas.** (a) **(minha)** O `instalador` de hoje, com a versão
  no manifesto e uma lista de revogados assinada pelo editor — uma
  confiança nova. (b) Os programas só pela atualização da imagem (B1). (c)
  Nada.
- **A recomendação provisória.** (b) até uma necessidade; a (a) depois,
  decidida com o anti-rollback dos programas.

### B5-1

**Restaurar num volume recusado** ([OPERACAO, grupo
B](OPERACAO.md#o-que-o-duke-ainda-não-faz-grupo-b)).

- **O problema.** Um volume cujo journal dos metadados não chega ao
  registro confirmado — estragado, trocado, de outro tamanho — fica
  indisponível. Restaurar exigiria recriá-lo — sobrepor uma recusa da
  âncora — e continuar o contador de versões do armazém, que o volume
  perdido levou: o journal de estado não guarda a próxima versão.
- **As alternativas** (do OPERACAO). (a) A próxima versão em
  `ARMAZEM_CONFIRMADO` — um formato novo da entrada — e a recriação por
  uma operação autorizada. (b) Aceitar versões que repetem números já
  lidos.
- **A recomendação provisória.** (a). A (b) quebra "uma versão nunca se
  repete".
- **Destrava.** O grupo B da fase 14.

### B5-2

**Recuperar depois de perder o disco.**

- **O problema.** O selo da identidade mora no disco; sem ele, a máquina
  reinstalada nasce com outra identidade, e a cópia — cifrada por uma
  derivação da antiga — não abre.
- **As alternativas** (do OPERACAO). (a) Uma chave de custódia do operador
  para as cópias — uma confiança nova. (b) Uma cópia do selo — reabre o
  B2, e não se propõe aqui.
- **A recomendação provisória.** Nenhuma por ora; se vier, a (a).

### B5-3

**Restaurar noutra máquina, ou migrar.**

- **O problema.** Exigiria confiança entre máquinas — uma recifrar a cópia
  para a outra — e uma semântica de migração que não existe.
- **As fechadas que ele esbarra.** Migrar esbarra numa invariante — 1.7,
  nenhuma identidade clonada ou migrada —, e não se propõe. Restaurar uma
  imagem não pode dar a duas máquinas a mesma identidade.
- **As alternativas.** (a) **(minha)** Só os dados: a cópia recifrada pela
  relação entre dois Dukes da mesma Pessoa (o enlace e o D8) — uma
  semântica nova sobre a relação. (b) Nada.
- **A recomendação provisória.** (a), só se houver necessidade.

### B5-4

**Restaurar o estado de autoridade.**

- **O problema.** Pessoas, credenciais, política, lápides, chaves e
  mensagens de uma fotografia anterior desfariam revogações — a R1: não
  existe desrevogar — e voltariam o journal atrás — a R6: a âncora recusa.
  Exigiria uma política de replay nova.
- **A recomendação provisória.** Não. O estado de autoridade se refaz por
  operações administrativas, para a frente.

## As que o coordenador executa

Estas o coordenador classificou como [B] pela 5.3 — a classificação é dele
([5.8](../CLAUDE.md#58-a-responsabilidade-do-coordenador)) —, e elas não
esperam a palavra do dono: não são decisões dele, e não entram no índice
nem na ordem. Ficam aqui porque o dono viu algumas no relatório da
continuidade ou na pendência #298, e porque as decisões abertas as citam.
A alternativa de uma delas que tocaria uma área de 5.3 — a (c) da I7, a
(c) da R12-IC-NOS — não se propõe: se um dia se propuser, entra no índice
como [C].

| Id | O que se faz | O estado |
|---|---|---|
| [A1-4](#a1-4) | a recusa da cota diz quantos dos contados são mortos que esperam o coletor | feito, no `ee4ea45` |
| [F4](#f4) | o `exec` decide de novo no ponto sem volta | feito, no `869dc08`, e o resto que o adversário do lote achou, no `97ea728`; o que o adversário da integração achou, no lote A3 do #448; o desfecho da imagem que não se carrega e o das recusas sobre quem pede, e o erro do `exec` da imagem que não se confere, no lote A4; o que o adversário do lote A4 achou, no lote A5; o que o adversário e o revisor do lote A5 acharam, no lote A6; o que o adversário e o revisor do lote A6 acharam, no lote A7; e o que o adversário do lote A7 achou, com o fecho das guardas de texto por inventário, no lote A8; e o que o adversário e o revisor do lote A8 acharam — as fontes que o inventário não fechava —, no lote A9; e o que o adversário e o revisor do lote A9 acharam — a guarda de fora do cargo, que confiava no `cargo` que resolvia —, no lote A10 |
| [I7](#i7) | o comando que existe, num console sem ninguém, gravado sem o resumo dos parâmetros | feito, no lote B do #448; a troca da própria senha com algo na linha, no lote B2 |
| [A9-RESUMO](#a9-resumo) | o resumo de 16 dígitos na descrição de um programa | feito, no lote B do #448; o que o adversário do lote achou — o número da regra do firewall que se perde no corte, e o par misturado de duas descrições inteiras — no lote B2 |
| [DN-4](#dn-4) | o handoff como o próximo marco da fase 15 | decidido pelo roteiro |
| [SDK-CANAL](#sdk-canal) (DC-1′) | o canal sem nome | documentado, até um consumidor pedir |
| [R12-IC-NOS](#r12-ic-nos) | os nós da rede principal achados pela árvore de estado, e escritos na política pelo administrador | no roteiro da fase 12, quando houver um consumidor |
| [CERT-B](#cert-b) | a gestão das âncoras conferida: as recusas da fixação, a raiz vencida, os usos e as restrições presos por testes; as âncoras que se leem pela metade ou com um bloco de outro tipo recusadas; as âncoras do `gestor` só da imagem; e o texto | feito, no lote CERT-B; a CERT-B7, o caso da suíte do `failed_anchors` e a conferência das âncoras dos programas, no lote HIGIENE-1; a regra das âncoras também em execução, no `tls::ancoras`, e as fugas da conferência que o adversário da rodada 14 achou, no lote HIGIENE-2; as que o adversário e o revisor da rodada 15 acharam, e o que a conferência promete, no lote HIGIENE-3; as da rodada 16 — os falsos positivos, o campo privado do `Ancoras` e o resto —, no lote HIGIENE-4; fica o teto de 16 KiB das âncoras, sem caso, e, da conferência, o que ela não promete — o código escrito para se esconder dela: o `Ancoras::de_pem` chamado por fora do `tls::ancoras` numa forma que a leitura não vê, uma macro de um pacote de fora do repositório, o `unsafe` —; a regra em execução cobre o que chega ao `tls::ancoras`, e o limite de verdade é o do processo |

### A1-4

**O que a recusa da cota mostra** — o achado A1-4 do adversário da
alternativa 1.

- **O problema.** A recusa — "cota de processos do papel: N de M" — conta
  os mortos que esperam o coletor, e o `process.list` não os mostra: quem
  a ouve vê menos processos do titular na lista ([README, Decisões
  pendentes](../README.md#decisões-pendentes)).
- **O que se faz.** A recusa diz quantos dos contados são mortos que
  esperam o coletor. Muda o texto do detalhe da auditoria, que não é
  contrato (SDK.md:88-93), como a correção (5) da
  [COTA-SOMA](#cota-soma); o `process.list` fica como está.
- **O estado.** Feito, no `ee4ea45`: `cota de processos do papel: N de M,
  K mortos por recolher` (ou `1 morto por recolher`), da mesma conta, na
  mesma seção crítica que recusou.

### F4

**O ponto sem volta do `exec`** — o F4 do adversário do AE-1, na
pendência #298.

- **O problema.** O `executar` decide `process.run` sobre o caminho —
  gravado com o método `process.exec`, em nome do processo
  (`kernel/src/usuario/mod.rs:1397-1401`; README.md:6874-6876) — antes de
  ler o arquivo; depois lê e confere o código — o selo, pela confiança de
  agora —, prepara a imagem e troca no ponto sem volta com o ALLOW de
  antes, sem decidir de novo. Uma revogação, uma política nova ou uma
  contenção que chegue durante a leitura — a troca para o `livro` levou de
  370 a 970 ms na suíte ([FLUXOS, Os estados](FLUXOS.md#os-estados)) — não
  para a troca. Depois dela, cada pedido da imagem nova passa pelo gate
  com a política de então.
- **O que se faz.** Decidir de novo no ponto sem volta, pelo padrão do
  `reconfirmar` — a mesma conta do gate, com o registro, a política e a
  contenção de agora (`kernel/src/autorizacao.rs:2098-2118`) —, como a
  correção (3) da [COTA-SOMA](#cota-soma) confere de novo a contenção no
  nascimento. **[B] pela 5.3 — o coordenador executa; fazê-lo sem trazer
  de volta o defeito do AE-1 é escolha de implementação.** O defeito é a
  espera da ordem das gravações dentro da chamada de sistema. A ponta de
  um fluxo já troca com a ordem na mão; para as outras, decidir de novo
  sem ela estreita a janela à troca e não a fecha — a revogação se ordena
  pela ordem das gravações.
- **O estado.** Feito, no `869dc08`, com o resto das últimas palavras do
  gate:
  - o `executar` decide de novo imediatamente antes de `trocar_a_imagem`,
    com a mesma conta do gate (`conta_da_chamada`), sobre a mesma
    permissão e o mesmo caminho. A ponta de fluxo decide de novo dentro
    da tomada sem esperar da troca, com a ordem na mão; quem não é ponta,
    sem a ordem e sem esperá-la, e a janela fica estreitada à troca, como
    acima. Recusada, a preparada sai, a execução da decisão vai à
    auditoria com o código e o motivo, e o processo ouve `NEGADO`;
  - o `reconfirmar` pergunta também se quem pede acabou ou tem o fim
    pedido, e refaz a confiança no editor; as perguntas sobre quem pede um
    processo recusam o programa que não se sabe, em vez de supor, e
    perguntam pelas revogações que um journal recusado perdeu;
  - a recusa do `user.run` no passo do gate responde o código e o motivo
    de verdade;
  - 13 casos (`kernel/src/testes/nascimento.rs` e
    `kernel/src/testes/fluxo/troca.rs`, cada um da troca com a ponta de
    fluxo e sem) e 12 mutações, todas reprovadas.

  O adversário do lote achou um resto, médio: a decisão de novo pergunta
  pela confiança no editor do programa de quem chama — a imagem antiga —,
  e não pelo da imagem nova, conferido antes da preparação; o nascimento
  do `user.run`, o mesmo. E, baixos, o `exec` de quem tem o fim pedido sem
  o isolamento, o detalhe "processo isolado" de quem está só encerrado, e
  o `explain` errado das recusas da cota. Foram a correção seguinte, [B],
  no `97ea728` (o lote A2 do #448): as mesmas perguntas, onde a janela
  acaba — a decisão de novo do `exec` pergunta a confiança no editor da
  imagem nova e se quem chama ainda pede, só no fio que o gate decidiu e
  sobre um `ALLOW`; a última palavra do nascimento pergunta a do código
  que vai rodar, e só lança o comando decidido para `process.run` — e,
  desde o lote A3 do #448, só com a autoridade e um dos caminhos do
  comando —; o encerrado ouve "processo encerrado"; e as recusas sobre
  quem pede no `user.run` respondem sem a explicação do comando. Seis
  casos e as mutações de cada pergunta, todas reprovadas ([README](../README.md#decisões-pendentes),
  "A soma das cotas de processos e a cota por sessão", (f) a (l)).

  O adversário da integração `f018bee..2c39e80` — o lote A2, o #454 e o
  executor da suíte — não achou falha alta. Os pontos dele foram o lote A3
  do #448, [B]:
  - a última palavra do nascimento lança só com a autoridade do comando e
    um dos caminhos que o gate decidiu — e a mesma pergunta, sem decidir o
    comando de novo, vem também no começo do lançamento, antes de o código
    ser lido (`autorizacao::conferir_o_lancamento`);
  - o lançamento do sistema com nome único
    (`usuario::lancar_como_sistema`), protegido pela palavra; nenhum nome
    protegido com outro nome; e os carregadores só de dentro do módulo
    `usuario`;
  - o trinco do boot (`autorizacao::fechar_os_lancamentos_do_kernel`): fora
    da suíte, o kernel só lança por conta própria até lançar o servidor de
    janelas e o Terminal;
  - o NSF que passa pelos registros que não se leem;
  - o nome do editor de agora no nascimento;
  - o desfecho do `user.run` permitido que não lança.

  E o adversário do próprio lote, só de leitura, achou três baixas e seis
  informativas: oito feitas no lote — a mesma pergunta no começo do
  lançamento; as guardas do `xtask` mais fechadas, nos irmãos do
  `usuario/mod.rs`, no `include` pela palavra, no `use` montado numa
  macro, no atributo da suíte no código e no trinco logo depois dos dois
  lançamentos; a conta da suíte com o controle positivo e as duas marcas
  num atômico só; e o caso da (n) com a autoridade de outra pessoa —, e a
  nona, de antes dele, à parte. E o adversário do delta achou quatro
  contornos informativos, todos num dono, feitos também: o `use` montado
  pelos argumentos de uma macro, o apelido de um carregador no próprio
  `usuario/mod.rs`, o trinco sombreado no `main.rs` — que agora se chama
  pelo `crate::` — e a macro que tiraria o atributo da suíte do
  `executar`.

  A amarração é pela autoridade e pelo caminho, e não pela contagem: dois
  lançamentos com a autoridade do comando e o caminho decidido, dentro do
  mesmo `user.run`, passam os dois, cada um gravado como a execução da
  mesma decisão; o único chamador lança uma vez; contar seria regra nova,
  [C], não tomada. E a descrição do `user.run` diz o que o gate faz sem
  `path` (o exemplo embutido é `/bin/exemplo`). Seis casos novos, três
  reforçados, e sessenta e quatro mutações
  ([README](../README.md#decisões-pendentes), "A soma das cotas de
  processos e a cota por sessão", (m) a (z)).

  O lote A4 (#467, #466, #469 e #471), [B], fez a nona do adversário do
  lote A3 — um defeito de antes daquele lote — e três pontos ao lado dela:
  - a imagem que se lê e não se carrega é conferida antes de o fio
    nascer (`usuario::programa::conferir_a_imagem`, a conta pura do
    primeiro passo da carga, sobre os mesmos bytes que o fio carrega),
    também a do exemplo embutido: recusada, o desfecho `ERROR` com o
    motivo e `launched: false`. Antes, o fio nascia, o nascimento ia à
    auditoria como `processo N lancado`, quem pediu ouvia
    `launched: true`, e o erro ficava só no log;
  - a que não se mapeia no fio novo grava o desfecho depois do
    nascimento, em nome de quem o gate decidiu e citando a decisão, pelo
    `autorizacao::DesfechoDoLancamento`, guardado no fio do comando e
    entregue ao fio novo na carga, que o larga antes de entrar no
    programa e antes de terminar. Ele não autoriza nada, e só o
    lançamento o nomeia;
  - as recusas das perguntas sobre quem pede continuam gravadas como o
    gate as grava, e, dentro de um comando, o `ALLOW` do `user.run`
    ganha o desfecho delas, com o mesmo código e o detalhe que o gate
    gravou — abreviado, como todo detalhe acima do teto, quando a citação
    da decisão o alonga (o I1 do adversário do lote A4) —, também na cota
    contada de novo no nascimento; fora de um comando, só a do gate. É a
    alternativa (a) do plano; a (b), um registro só que
    citasse a decisão, mudaria o desenho da recusa do gate, e é [C], não
    tomada. A recusa conta uma vez no NSF — no risco, nos contadores e
    no perfil, que só contam decisões. O encerrado na última palavra já
    tinha o desfecho antes do lote A3 (o `nasce` grava a recusa como a
    execução da decisão desde o `6cea470`, e pergunta pelo encerrado
    desde o `869dc08`): o que faltava era o das perguntas do começo e o
    da cota;
  - os registros que o NSF não lê vão ao log numa linha por lote: a
    janela de 512 dava 512 linhas por volta, e o caso dela levava 72 s no
    x86 e 77 s no ARM em depuração, 138 e 149 ms por linha; agora são 8
    linhas e uns poucos segundos;
  - o `exec` da imagem que não se confere devolve
    `PROGRAMA_DESCONHECIDO` (−7), e só a memória que falta,
    `SEM_MEMORIA` (−5); antes, as duas eram −5. Nenhum documento nem
    programa dependia do −5, e a auditoria do `exec` não mudou.

  Quatro casos novos, dois reforçados, quatro testes no hospedeiro e
  vinte e quatro mutações, todas reprovadas
  ([README](../README.md#decisões-pendentes), "A soma das cotas de
  processos e a cota por sessão").

  O lote A5, [B], fez os achados do adversário do lote A4 — os quatro
  baixos, dois informativos e dois dos três de antes do lote —, sem
  autoridade, regra, registro ou semântica de auditoria novos:
  - a conferência da imagem tem teto — a tabela de segmentos de até 64
    entradas e as notas de até 4 KiB, somadas —: antes, uma imagem de
    milhares de `PT_NOTE` custava, no fio de quem lança, o quadrado do
    tamanho dela. Os tetos não são contrato: ficam muito acima dos
    programas de verdade, de três ou quatro entradas e no máximo 1044
    bytes de notas, e o `sdk-conferir` sem eles fica para um lote
    seguinte;
  - a `Carga`, o `hospedar` e o `carregar_a_carga` passaram para dentro
    de `lancar_por` — o `hospedar` voltou —, onde o compilador confere o
    alcance, e o `xtask` confere que continuam lá;
  - no NSF, a execução que cita uma decisão mais velha que o registro
    que pôs o programa de agora não o troca, nem liga aresta: o desfecho
    tardio de um `user.run` nativo voltava quem pediu ao programa de
    antes. A alternativa de gravar o desfecho sem quem pediu mudaria o
    registro, e é [C], não tomada;
  - a guarda dos nomes protegidos acusa também o `type` que nomeia um
    deles e o nome de função guardado como valor, nos donos inclusive;
  - o desfecho das recusas sobre quem pede é o detalhe do gate,
    abreviado acima do teto pela citação (o I1); e o
    `DesfechoDoLancamento` só grava o que não acontece, conferido na
    depuração (o I5);
  - a página `[TETO, TETO + 4 KiB)` de um `PT_LOAD` vazio no teto não se
    mapeia mais: toda faixa de página fica dentro de `[BASE, TETO)`;
  - as regras `TetoExercido` e `AbusoDeCredencial` procuram a palavra no
    texto do detalhe, sem o nome do programa de quem pediu.

  Dois casos novos, seis testes no hospedeiro e vinte e sete mutações
  ([README](../README.md#decisões-pendentes), "A soma das cotas de
  processos e a cota por sessão").

  O lote A6, [B], fez os achados do adversário e do revisor do lote A5 —
  os quatro baixos, os dois informativos e as observações de teste — e uma
  observação do especialista dele, sem autoridade, regra, registro ou
  semântica de auditoria novos:
  - no `usuario/mod.rs`, cada carregador e cada passo da carga só aparece
    no item das funções que o usam — o lançamento e a troca de imagem —, e
    a entrada de um fio novo, a palavra `extern`, só em `lancar_por`: o
    `xtask` confere pela estrutura, e não pelo nome. Um `const` com um
    carregador, ou um fio novo com outros nomes no nível do módulo, eram um
    segundo caminho de lançamento, sem o gate;
  - a guarda dos nomes protegidos acusa também o nome nos argumentos de
    uma macro e no corpo de uma definição, no dono inclusive, o `type`
    montado numa macro, nos donos, e o `self` renomeado de uma lista do
    `use`; e, num dono, o `use` que passa por um nome protegido e alcança
    outro arquivo — `pub(crate) use crate::autorizacao::Lancador::Kernel;`
    dava a variante aos outros sem a palavra —, com `pub`, ou sem ele num
    módulo com filhos de fora;
  - a conferência da imagem limita a soma das páginas dos segmentos a 64
    MiB, o espaço do programa no mapa do usuário: a carga do `exec`, que
    roda dentro da chamada e mascarada, zerava até quase 256 MiB. Tirar a
    carga do `exec` de dentro da chamada fica para um lote seguinte; o
    teto não é contrato, e fica muito acima dos programas de verdade;
  - no NSF, o nascimento inteiro só se lê num `ALLOW`, como o cortado: um
    `ERROR` que dissesse `processo N lancado` forjava a proveniência de N.
    O registro não muda: muda a leitura. A aresta `Executa` que o grafo liga
    ao processo que ele já esqueceu pelo teto, sem a guarda da execução de
    uma decisão de antes, fica: não é uma guarda de uma linha, e não muda a
    proveniência de ninguém;
  - a suíte confere o motivo de duas recusas da conferência que as
    mutações EL6 e PG3 mudavam sem nada reprovar, e o de cada avaria de
    `elf: recusa imagens invalidas`, com a da tabela fora da imagem.

  Dois casos novos, um reforçado, seis testes no hospedeiro e vinte e oito
  mutações, todas reprovadas ([README](../README.md#decisões-pendentes), "A
  soma das cotas de processos e a cota por sessão").

  O lote A7, [B], fez os achados do adversário do lote A6 — os cinco
  baixos e os três informativos — e o item 10 do revisor dele, sem
  autoridade, regra, registro ou semântica de auditoria novos:
  - as guardas do `xtask` fecham os desvios que compilavam e passavam:
    nenhum `impl` no item das funções da carga — o compilador não escopa
    o método de um `impl` de dentro de uma função, e um dentro de
    `lancar_por` dava o fio novo a todo o crate —, e nenhum atributo que
    exporte nos arquivos dela; no `programa.rs`, cada carregador só nas
    funções que o usam, pela mesma regra do `usuario/mod.rs`, e nenhum
    `extern` nele nem no `codigo.rs`; num dono, todo `use` no nível de um
    módulo que passa por um nome protegido, com `pub` ou sem; e o kernel
    só com os recursos instáveis da lista, sem macro 2.0, sem `${…}` e
    sem `crate-attr` no config do cargo, no `xtask` e na CI — só pelo
    texto até o lote A8, e, desde ele, também pela lista dos rustflags que o
    cargo lê;
    a macro 2.0 e o `${concat}` levavam ou montavam o nome protegido sem a
    palavra;
  - no NSF, o nascimento pelo `fork` também só se lê num `ALLOW`. O
    registro não muda: muda a leitura;
  - a guarda do `DesfechoDoLancamento` contra o código que permite vale
    nas duas compilações — era um `debug_assert!` —: com um que permite,
    o desfecho não grava, diz no log e devolve zero;
  - o caso das vagas conta as passadas do outro coletor da partida à
    parada, e as duas diferenças de `nao_carrega` têm cada uma a mensagem
    dela.

  A desmontagem do espaço anterior dentro da chamada do `exec`, que o
  teto das páginas não limita, foi medida — no emulador, com 240 MiB
  mapeados, de 22 a 36 ms em release e de 273 a 417 ms em depuração, com
  as interrupções mascaradas; com mais de um núcleo, um que não espere a
  trava da paginação anda o relógio, e ele não perde nada — na medida, os
  outros estavam livres; se todos a esperam, mascarados, perdem como um só
  (o I-1 do adversário do lote A7) —, e com um só perde um tique em release
  — e fica com a carga do `exec`, para um lote seguinte. Um caso novo,
  cinco reforçados, dez testes no hospedeiro e dezenove mutações, todas
  reprovadas, com cinco de antes rodadas de novo
  ([README](../README.md#decisões-pendentes), "A soma das cotas de
  processos e a cota por sessão").

  A carga da imagem no teto, medida junto, custava no aarch64 com quatro
  núcleos, em release, 1,85 s contra 0,21 com um, no emulador: eram os
  `tlbi` difundidos de cada troca de entrada, e dois em cada três eram os
  que o `mapear_frame` fazia a cada página nova, e que a arquitetura não
  pede — uma entrada inválida não está em TLB nenhuma. Sem eles (o
  trabalho arm-tlbi, [B]), a mesma carga leva de 0,51 a 0,78 s, com os da
  remoção, que ficam, e o `mapear` cheio, de 1,9 a 2,0 s, passa a
  0,17–0,21 s ([README](../README.md#vários-núcleos), "A entrada nova não
  pede `tlbi`").

  O lote A8, [B], fez os achados do adversário do lote A7 — os sete baixos
  e os três informativos — e fechou as guardas de texto do `xtask` por
  inventário, sem autoridade, regra, registro ou semântica de auditoria
  novos. Três adversários seguidos acharam formas novas de levar um nome
  protegido, ou a carga de um programa, para fora do lugar, sem que o texto
  as visse — uma macro de fora, um `impl` de dentro, um recurso instável,
  um `path` montado, um pacote de macros procedurais, um escape no config
  do cargo —, e todas de quem escreve código no kernel, e não de um
  processo. Uma guarda de texto nunca fecha tudo o que o compilador aceita:
  ela acusa o desvio acidental e o ingênuo, e as formas que o inventário
  cobre; o resto fica com a revisão e com a política de desenvolvimento
  ([README](../README.md#as-guardas-de-texto-o-que-elas-cobrem), com o
  modelo de ameaça e o inventário). As guardas novas:
  - no item das funções da carga, só as macros de uma lista fechada, pelo
    caminho, cujo nome nenhum arquivo do kernel redefine nem traz de fora;
    e nos arquivos da carga, nem montador nem ligador — uma macro de fora
    escrevia ali o `impl` ou o `#[no_mangle]`, e o `.globl` de um `asm!`
    daria um símbolo a uma entrada de dentro (o `asm!` de linha passou no
    `cargo check`, que não monta nem liga);
  - fora do módulo `usuario`, nenhum carregador nos tokens de uma macro;
    e o atributo com `$` fora do `doc` se acusa, porque o `cfg_attr` monta
    o `path` também;
  - as dependências do kernel pelo grafo do cargo: as diretas e os pacotes
    de macros procedurais do grafo em listas fechadas, só o crates.io e o
    repositório, o kernel sem `build.rs`, e os pacotes do repositório sem
    `build.rs`, macro exportada, recurso instável nem `include`;
  - o config do cargo como o cargo o lê: os rustflags de cada alvo, os da
    lista, sem ligador, `build.rustflags`, `[unstable]`, `[env]` nem
    rustflags de perfil — o resto das tabelas, só desde o lote A9 —; o
    `Cargo.toml` do kernel sem `cargo-features`, `rustflags` nem escape; e
    nenhum `RUSTFLAGS` na CI;
  - o embrulho da suíte do desfecho é nome protegido, e a guarda do
    desfecho tem um caso também dentro de um comando.

  A carga da imagem no teto dentro do `exec`, mascarada — de 0,12 a 3,0 s
  no emulador, conforme a arquitetura, o perfil e os núcleos (os números no
  [README](../README.md#decisões-pendentes), "A soma das cotas de processos
  e a cota por sessão") —, continua com a desmontagem, para um lote
  seguinte. Um caso novo na suíte, dezesseis testes novos no hospedeiro e um
  ajustado, e as mutações do lote, todas reprovadas.

  O lote A9, [B], fez os achados do adversário do lote A8 — o alto, os sete
  médios, os quatro baixos e o I2 dos informativos — e os do revisor dele,
  sem autoridade, regra, registro ou semântica de auditoria novos. O
  inventário das guardas de texto não fechava: faltavam fontes — o executor
  do `cargo xtask`, a raiz do crate, o módulo da suíte, o `[source]`, o
  ligador do hospedeiro, a feature padrão, o ambiente da CI, a linha de
  comando do `xtask` —, e formas passavam pela guarda de uma fonte listada —
  a macro de nome cru, o que as macros da lista expandem, o `#$a`, a marca
  de direção. Cada guarda nova fecha a fonte, e não a forma do ataque:
  - o executor e o apelido do cargo, fora do cargo: o `cargo xtask` é o
    `cargo run` do `xtask`, e um executor no config da raiz que
    respondesse `invariantes` com sucesso fazia o passo das invariantes da
    CI passar sem guarda nenhuma. A ação que confere o compilador ganhou o
    passo do executor, antes de todo `cargo` da CI que compila ou roda —
    pela consulta do
    próprio cargo, o `[alias]` só o oficial e nenhuma tabela `target` com
    executor nem ligador em todo diretório de build, a raiz só com o
    apelido, e nenhum
    `CARGO_ALIAS_*`, `CARGO_TARGET_*_RUNNER` nem `_LINKER` no ambiente —; o
    `xtask` vê, no começo de todo comando, o executor e o apelido que ainda
    o chamam; e as `CARGO_BUILD_RUSTC*` do ambiente, que a consulta da
    tabela `[build]` não soma, entraram entre as variáveis que trocam o
    compilador;
  - a macro de nome cru de uma palavra-chave é uma invocação; os três
    registros do log chamam o `::core::format_args!`, que nenhum item do
    módulo sombreia, e têm o corpo da lista do `xtask`, token a token; o
    `core` e o `alloc` que as macros da lista chamam são os de verdade —
    nenhum `as core` nem `as alloc`, que na raiz do crate trocariam o
    pacote, e nenhuma dependência do kernel renomeada —; e o `#` que não
    abre um atributo é um atributo montado por uma macro;
  - a raiz do crate pelo grafo do cargo — o binário do kernel em
    `kernel/src/main.rs`, a biblioteca de cada pacote do repositório no
    `src/` dele —, as features do kernel numa lista fechada, sem uma
    padrão, e a suíte só na compilação de teste, pelo módulo da raiz do
    crate;
  - o config do cargo do kernel com a tabela `target` só nas dos dois
    alvos dele — o ligador do hospedeiro e o de um `cfg(…)`, que o cargo do
    canal lê, rodavam na compilação do kernel —, sem `[source]`, `[patch]`,
    `[host]` nem `[profile]`; a CI só com as variáveis do cargo de uma
    lista; o `xtask` só com o ambiente de uma lista nos processos que roda,
    sem `--config`, `-Z`, `cargo rustc` nem `cargo rustdoc`; e a marca de
    direção como espaço, como o `rustc` a lê;
  - o caso do desfecho dentro de um comando confere que o gancho rodou
    dentro dele: um `ERROR` pelo caminho que só grava num comando, que sai
    como a execução do `user.run` do caso.

  Fica o que o inventário diz em cada linha, e o código do repositório que
  roda no job dos lints antes do passo das invariantes — os testes do
  hospedeiro, os `build.rs` —, que pode mudar a árvore que ele lê, como pode
  mudar o próprio `xtask`: fica com a revisão
  ([README](../README.md#as-guardas-de-texto-o-que-elas-cobrem)). Um caso
  reforçado na suíte, vinte e dois testes novos no hospedeiro — treze do
  adversário, quatro deles adaptados à guarda que fecha a fonte — e três
  reforçados, e as mutações do lote, todas reprovadas.

  Depois do lote A9, o lote ICACHE, [B], fez os achados do adversário do
  trabalho arm-tlbi — menos um ponto fraco do caso da marca, que ficou para
  o lote ICACHE-2: um `tlbi` difundido de um terceiro núcleo, entre as duas
  escritas do outro, mascararia a M5 —, sem autoridade, regra, registro,
  identidade ou persistência novos:
  - a carga de código no aarch64 sincroniza o cache de instruções antes de
    uma página escrita pelo kernel ficar executável — `dc cvau` e `ic ivau`
    em cada linha, com as linhas do `CTR_EL0` (as menores de todos os
    núcleos) e as barreiras, e sem a parte que o `IDC` ou o `DIC` dispensam
    (`arch::sincronizar_instrucoes`; no x86, nada). Num processador que não
    anuncia os dois — o Cortex-A72 que a CI emula —, um processo podia
    executar, de um frame recém-devolvido, o código do dono anterior, com a
    autoridade do novo. A carga é o único caminho por onde o kernel escreve
    código: o `fork` divide os frames, e a cópia na escrita nunca copia uma
    página executável — só marca as graváveis, e o `elf::validar` recusa o
    segmento gravável e executável. O emulador não mostra a falta —
    tirada a manutenção, só o caso da conta reprova, na parte da paginação;
    o QEMU sem aceleração mantém o código traduzido coerente com a memória
    (o mecanismo, citado sem conferir na fonte do QEMU) —, e o caso confere
    a manutenção pela conta das operações;
  - o `mapear_frame` volta ao `tlbi` difundido na entrada compartilhada —
    as regiões do kernel e a raiz do kernel —, contra a falta de tradução
    espúria de um núcleo sem o FEAT_ETS (citado sem conferir no manual) que
    lê uma página do kernel logo depois de um aviso (fatal no EL1), e mantém
    o `publicar` na entrada privada de um processo, onde está o ganho medido
    do trabalho arm-tlbi. Medido de novo, antes e depois, pelo mesmo
    instrumento — no emulador, em release; outro que o de cima, e não
    comparável a ele um a um —: a carga da imagem no teto com quatro
    núcleos, de 335 a 876 ms antes e de 616 a 818 depois, e o `mapear`
    cheio, de 141 a 210 ms e de 138 a 194 — o ganho fica;
  - as tabelas esvaziadas voltam ao alocador depois da invalidação: no ARM,
    depois do `vmalle1is`, na remoção e na desmontagem do espaço; no x86,
    depois de um `invlpg` que vem depois da limpeza;
  - o caso da marca da cópia na escrita conta as resoluções e as cópias do
    próprio espaço, e não as da máquina; e a remoção numa página privada,
    no mesmo núcleo, ganhou caso (o A1 do adversário).

  O que nenhum caso mostra no emulador — o cache de instruções, a falta
  espúria e a cache dos níveis intermediários — fica no "O que fica de
  fora" de [Vários núcleos](../README.md#vários-núcleos), com as entradas de
  topo das regiões do kernel, conferidas sem defeito (o item G).

  O lote ICACHE-2, [B], fez os achados do adversário e do revisor do lote
  ICACHE, sem autoridade, regra, registro, identidade ou persistência
  novos:
  - o caso da carga tira o que espera do `CTR_EL0` que ele mesmo lê em
    cada núcleo ligado, e não da função que a carga usa — com o `IDC` e o
    `DIC` lidos ao contrário nela, o A72 não fazia manutenção nenhuma, e o
    caso esperava zero —, e confere a faixa que a sincronia percorreu, que
    o emulador não mostra nem como falha;
  - as metades do caso da marca, e o caso da remoção no aarch64, repetem a
    rodada em que um núcleo de fora do par difundiu um `tlbi` na janela, até
    uma limpa, em no máximo oito, e reprovam sem nenhuma; e o caso da
    remoção, no x86,
    remapeia sem o `invlpg` que cobria a remoção sem o dela;
  - no x86, a tabela de página nova chega zerada ao pacote `x86_64`, que a
    liga antes de zerá-la — de antes do lote ICACHE: entre a ligação e o
    zerar, um percurso de tabela leria o que o frame tinha, uma tabela
    velha com as entradas presentes —; um caso novo confere, com um frame
    sujo encomendado ao alocador, que as tabelas novas de um mapeamento
    chegam zeradas a quem as liga, nas duas arquiteturas;
  - o texto: a mutação do x86 que passava não era equivalente, e as
    citações que vieram de memória — o manual da Arm, o FEAT_ETS, os
    manuais da Intel e da AMD, o QEMU — estão marcadas como tais
    ([README](../README.md#vários-núcleos), "Os casos do lote ICACHE veem o
    que dizem conferir" e "A tabela nova chega zerada a quem a liga"). A
    marca não chegou a todo lugar nele: o mecanismo do QEMU ficou sem ela
    no Userspace do README, neste dossiê e no caso da carga, e o percurso
    não especulativo do QEMU, no caso da tabela nova; o x86 pelo manual da
    Intel, no Userspace do README; e, de antes, do trabalho arm-tlbi, o
    manual da Arm e o percorredor do QEMU. O lote
    ICACHE-3 as marcou (o E1 do revisor do lote ICACHE-2).

  O lote A10, [B], fez os achados do adversário do lote A9 — os dois altos,
  os dois médios, as cinco baixas e as seis informativas —, os do revisor
  dele e um achado dele mesmo, sem autoridade, regra, registro ou
  semântica de auditoria novos. A guarda "fora do cargo" do lote A9, o
  passo do executor da ação do compilador, confiava no `cargo` que
  resolvia e lia o ambiente do job por três nomes: um
  `rust-toolchain.toml` com `path` num diretório de build fazia a própria
  ação rodar um "cargo" do repositório, que plantava um
  executor no config do `CARGO_HOME` (o F2); e o `RUSTFLAGS` do job trocava
  o ligador do binário do `xtask` das invariantes, e o `RUSTDOC` e o
  `RUSTFMT` rodavam um programa do repositório antes delas (o F1). A raiz
  da confiança é a definição da CI — os workflows e as ações —, e quem a
  protege é a revisão; abaixo dela, a ação garante que o primeiro `cargo`
  que roda o código do repositório nas invariantes é o do toolchain
  oficial, no ambiente conferido, sem nada do repositório antes:
  - o passo do ambiente, em Python — o do sistema, e não o do PATH —, antes
    de qualquer programa do toolchain: o ambiente do job por uma lista
    fechada dos nomes que o cargo, o rustc, o rustdoc, o rustfmt e o rustup
    leem; as casas do cargo e do rustup e o PATH fora do repositório, e o
    `cargo`, o `rustc`, o `rustdoc` e o `rustfmt` do PATH os proxies do
    rustup, ou os do toolchain oficial; nenhum `rust-toolchain` fora dos
    dois oficiais, e os dois só com as chaves do oficial; nenhum arquivo do
    commit num diretório de saída do cargo. E todo `cargo` da ação no
    toolchain fixado pelo canal, e não no que o diretório escolhe — a letra
    do 4.1 do `CLAUDE.md` proíbe o `RUSTUP_TOOLCHAIN` no projeto, e a
    exceção para a ação foi proposta ao dono do projeto: se ele preferir a
    letra, a fixação sai, e a guarda fica nos `rust-toolchain` que o passo
    do ambiente confere, só os dois oficiais e só com as chaves do oficial;
  - as invariantes como o último passo da ação, que só o job de lints
    liga: antes do cache e de todo outro `cargo` do job — os testes do
    hospedeiro e o clippy rodam código do repositório —, no ambiente que a
    ação conferiu (o IN3);
  - o config de cada diretório de build fechado ao que os configs do
    repositório usam — o apelido, o alvo e os rustflags nas formas de hoje
    —, na ação e no `xtask`: o `[env] PATH`, o `[host] linker` e os
    rustflags que escolhem o ligador, por qualquer opção, se recusam (o
    F3); e o `paths` no config do kernel (o J);
  - no `xtask`, o `RUSTDOC`, o `CARGO_BUILD_RUSTDOC` e o `build.rustdoc`
    como desvios do compilador (o IN6); nos workflows, nenhum `RUSTDOC`,
    `RUSTFMT`, `PATH` nem `__CARGO*`, e o `RUSTDOCFLAGS` só no passo da
    documentação (o F1 e o IN4); nenhum `mod` nos tokens de uma macro, por
    onde o `#[path]` montado alcança um arquivo (o I); a biblioteca de cada
    dependência direta do kernel com o nome do pacote, nenhuma com o de um
    pacote do sysroot (o G); e a linha de comando do `xtask` sem `set_var`,
    com os escapes resolvidos e sem `sh -c` com o cargo (o H);
  - a conferência da ação lê cada diretório de build como um item da tupla
    — a raiz também (o E5 do revisor) —, e o teste que roda a ação, com o
    proxy do rustup no PATH, como no runner, monta um executor em cada um
    fora da raiz — o da raiz já estava em `a_acao_roda_como_no_runner` —
    (a M1);
  - o caso do desfecho dentro de um comando confere que o controle do
    gancho é o do `user.run` do caso, pela decisão que ele cita (o IN1);
  - o achado do lote: o `profile-rustflags` de um manifesto — o
    `cargo-features` e os `rustflags` de um perfil — faria o cargo do canal
    ligar o `xtask` das invariantes com um programa do repositório — num
    experimento fora da árvore, o ligador do perfil montou o binário de um
    workspace como o da raiz —; o passo do ambiente recusa o
    `cargo-features` em todo manifesto, e os `rustflags` e o
    `codegen-backend` em todo perfil.

  Fica a definição da CI, com a revisão — um passo novo, o `env:` de um
  passo, o script da ação —; as variáveis genéricas do processo, como o
  `LD_PRELOAD`, que só ela põe; o código do próprio `xtask`, que é o
  conferente; e o config pessoal do `CARGO_HOME` de quem compila, que vira
  desvio ([README](../README.md#as-guardas-de-texto-o-que-elas-cobrem)). Um
  caso reforçado na suíte, dezesseis testes novos no hospedeiro — seis do
  adversário, dois deles adaptados ao arnês que roda a ação como no runner
  —, dois reescritos e cinco reforçados, e as mutações do lote (*As do lote
  A10*, no [README](../README.md#as-mutações-do-ponto-sem-volta-e-de-quem-pede)).

  O lote A11, [B], fez os achados do adversário e do revisor do lote A10,
  nas regras dos workflows e da raiz do `xtask` e no texto, sem
  autoridade, regra de acesso, registro, identidade, persistência ou
  semântica de auditoria novos:
  - a regra das variáveis do cargo na CI pula as linhas de comentário, como
    as irmãs dela — um comentário que citava o `RUSTDOCFLAGS` reprovava a
    CI sem defeito (o achado 1 do adversário) —; fora delas, a menção — o
    nome de um passo, um `echo` num `run:` — reprova como a definição, porque
    a regra não lê o shell, e um `echo` para o `$GITHUB_ENV` põe a variável;
  - a entrada das invariantes é uma chave do `with:` do passo da ação no
    job de lints: num `env:`, a entrada ficava no padrão, e as invariantes
    não rodavam sem nada acusar (o E6 do revisor);
  - o passo da ação, em todo workflow oficial, não tem `if:` nem
    `continue-on-error:`, que a deixariam sem rodar ou o job seguir com ela
    reprovada (uma nota do revisor);
  - na raiz, onde o `xtask` se compila e roda, o config só com o apelido,
    no `xtask` como na ação — a lista aceitava ali o `-C link-arg=-T…`, cujo
    script pode trazer objetos à ligação (a outra nota) —; nenhum uso de
    hoje quebra;
  - o texto, pelos erros de fato e pelas precisões do revisor, e a fixação
    do `RUSTUP_TOOLCHAIN` na ação descrita como a exceção à letra do 4.1 do
    `CLAUDE.md` que espera o dono do projeto.

  Fica o que fica do lote A10, e o que uma regra por texto não vê nos
  workflows — o nome montado em pedaços, o `if:` de um job inteiro —, com a
  revisão. Três testes novos no hospedeiro e dois reforçados, e as
  mutações do lote (*As do lote A11*, no
  [README](../README.md#as-mutações-do-ponto-sem-volta-e-de-quem-pede)).

  Depois do lote A11, o lote ICACHE-3, [B], fez os achados do adversário e
  do revisor do lote ICACHE-2 e da correção do shift, sem autoridade,
  regra, registro, identidade, persistência ou semântica de auditoria
  novos:
  - `smp: desmapear do kernel vale em todo nucleo` vê a remoção que não
    difunde — a que invalida só neste núcleo —, nas duas arquiteturas (a que
    não invalida em núcleo nenhum, no x86, só desde o lote ICACHE-4, abaixo):
    o remapeamento não invalida nada — no aarch64, por
    `mmu::mapear_frame_sem_invalidar_de_teste`, só da suíte —, o leitor e o
    fio do caso ficam mascarados na janela, com o aperto por fases, e a
    rodada que viu um `tlbi` de fora se repete. No aarch64, o
    `tlbi` do mapeamento novo cobria a remoção com o `tlbi` só deste núcleo,
    que passava; no x86, uma troca de `CR3` no núcleo do leitor podia
    esconder a falta do aviso;
  - o executor da suíte confere também o registro de identidade — os
    agentes, os administradores, os editores, as fontes de hora e as
    lápides —, pela impressão que tira no começo, e devolve o da imagem: o
    caso que o deixa mudado reprova. A varredura achou 32 casos que o
    deixavam — os invólucros `com_grupo` e `com_chaves` não esqueciam as
    lápides, os casos que terminam num boot de teste deixavam o registro
    como o journal o diz (e a política e as pessoas também, que só o lote
    ICACHE-4 devolve), e os da bancada que anulam uma chave no meio de uma
    chamada, e o de cada chave ser um principal, registravam um agente sem
    devolvê-lo —, e cada um o devolve agora: a suíte inteira passa nas duas
    arquiteturas, pelas partes da CI;
  - na suíte, a conta dos `tlbi` de fora e o `tlbi` saem do mesmo núcleo,
    com as interrupções mascaradas entre os dois; e, no x86, uma barreira
    do compilador entre os zeros da tabela nova e a entrada que a liga;
  - o texto: o que o caso da carga não vê — a ordem das passadas, as
    barreiras, o operando do `asm!`, núcleos de linhas diferentes —, com
    as mutações que passam, rodadas; as citações de memória que faltava
    marcar; a falha fatal da M5; e a CI 532 — por que a parte 3/3 do x86
    passou, e que a correção fechou a classe do shift, e não a do estado
    global ([README](../README.md#vários-núcleos), "A remoção vale nos
    outros núcleos", e [Testes](../README.md#testes)).

  Depois do lote ICACHE-3, o lote A12, [B], fez os achados do adversário
  do lote A11 e as precisões do revisor dele, na guarda do compilador e no
  texto, sem autoridade, regra de acesso, registro, identidade,
  persistência ou semântica de auditoria novos:
  - a leitura do passo da ação do compilador, nos workflows, falha
    fechada: ele só tem o `name:`, o `id:`, o `uses:` da ação e o `with:`
    com as entradas, na forma simples, e toda outra linha dele reprova,
    com a linha na mensagem — o `"i\x66": false`, que um parser de YAML
    conforme lê como `if: false`, passava pelo `cargo xtask invariantes`,
    porque a leitura ignorava a linha que não reconhecia (o achado 1); e o
    `uses:` da ação numa entrada do `with:` de outra ação, ou numa linha
    de um bloco `run:` sem o `-` de um item, que contava como a
    conferência sem ela rodar, também reprova — com o `-`, a leitura
    tomava o texto do bloco por um passo (o M2 do adversário do lote A12,
    que o lote A13 fecha);
  - o comentário do fim de uma linha sai do valor que as regras dos
    workflows comparam — o nome da ação, a contagem do `id`, a entrada do
    `with:`, a chave de cache —: o `invariantes: true  # x` reprovava sem
    defeito (o achado 2). A regra das variáveis do cargo na CI continua
    lendo o texto cru;
  - o passo do ambiente da ação recusa todo link do commit, pelo modo do
    índice, e todo link no caminho de um diretório de saída do cargo, no
    disco: um `target` que é link para uma pasta do commit escapava da
    regra dos arquivos do commit num diretório de saída, que casa o
    caminho, e, num experimento fora da árvore, com as horas dos arquivos
    a favor do ataque, o cargo rodou o `xtask` plantado nela (o achado 3,
    da guarda do lote A10). O repositório não tem link nenhum;
  - o texto, pelas precisões do revisor.

  Fica o que fica dos lotes A10 e A11 — o `if:` e o `continue-on-error:`
  de um job inteiro, e o resto da definição da CI, com a revisão —, e o
  checkout que a leitura por linhas não reconhecia — em estilo de fluxo,
  ou com um escape na chave —, que não pedia a conferência depois dele, e
  que o lote A13 fecha. Três
  testes novos no hospedeiro e um reforçado, e as mutações do lote (*As do
  lote A12*, no
  [README](../README.md#as-mutações-do-ponto-sem-volta-e-de-quem-pede)).

  Depois do lote A12, o lote ICACHE-4, [B], fez os achados do adversário
  do lote ICACHE-3 e os itens do revisor da rodada 4 — menos os do lote
  A11 e a linha `executado:` do interpretador, que são dos lotes A12 e
  EXECUTADO —, sem
  autoridade, regra, registro, identidade, persistência ou semântica de
  auditoria novos, e só na suíte:
  - `smp: desmapear do kernel vale em todo nucleo` vê também a remoção que
    não invalida em núcleo nenhum — no x86 ela passava: o caso escrevia o
    conteúdo novo pela tradução velha deste núcleo, no frame antigo, e o
    leitor o lia de lá — e a que avisa só parte dos núcleos: o conteúdo
    novo entra pelo mapa da memória física antes do mapeamento, este
    núcleo lê a página antes e depois da troca, e há um leitor mascarado
    em cada núcleo secundário;
  - o executor confere também a política em vigor e o registro de pessoas,
    e devolve os da imagem: o caso que termina num boot de teste deixava
    em vigor a última política que um caso de antes da mesma parte
    escreveu no journal, e o do ponto de commit da hora deixava registrada
    a pessoa da rodada. A varredura achou mais um caso, o mesmo nas duas
    arquiteturas — `consoles: reabrir encerra a sessao`, que deixava
    registrada a pessoa que entrou —, e ele a tira agora;
  - os controles do executor provam que o laço chama a conferência depois
    de cada caso — ele conta as conferências, e um caso no fim da tabela
    exige uma por caso começado antes dele — e que a impressão do registro
    vê cinco campos, um de cada vez: o papel de um agente, uma lápide, a
    ordem dos administradores, as fontes de hora e os editores;
  - o texto: o que o caso da remoção discrimina; que o boot de teste repõe
    também a política, as pessoas e os dispositivos, e o que isso diz da
    ordem dos casos; o que a conferência não devolve; e os erros de fato e
    as precisões do revisor nas CIs 533 a 536, no lote ICACHE-3 e no lote
    FUMAÇA-3 ([README](../README.md#vários-núcleos), "A remoção que não
    invalida em núcleo nenhum", e [Testes](../README.md#testes)).

  Depois do lote ICACHE-4, o lote A13, [B], fez os achados do adversário
  da rodada 5 sobre o lote A12 e sobre as esperas da fumaça do lote
  EXECUTADO, e os itens do revisor da rodada 5 sobre o lote A12, na guarda
  do compilador, na fumaça e no texto, sem autoridade, regra de acesso,
  registro, identidade, persistência ou semântica de auditoria novos:
  - a leitura dos workflows falha fechada no arquivo inteiro, em todo
    workflow e ação — a do compilador inclusive; nos que a lista do git
    dava: o de um nome que o git cita, com acento, ficava fora dela até o
    lote A16 —: as quebras de linha que
    só o YAML vê — o CR sozinho, o NEL, o LS, o PS, e o BOM fora do começo
    —, que escondiam o `if: false` do passo da ação, reprovam; o conteúdo
    de um escalar em bloco fica marcado, e um passo da ação escrito como
    texto, com o `-`, não conta mais como a conferência; e, fora dele, as
    formas que a leitura não lê — o estilo de fluxo, a chave entre aspas
    ou com escape, a chave complexa, a âncora, o apelido, a etiqueta, a
    fusão, o texto entre aspas em várias linhas — reprovam: o checkout
    escrito assim, a lacuna que o lote A12 deixou, não escapa mais da
    ordem — e ficavam de fora, e o lote A14 os fecha, os espaços que o
    YAML não toma por espaço e os caracteres que ele não imprime, e o
    texto de um bloco na própria ação e no job de lints; e a linha que
    começa por `#`, que a leitura toma por comentário também no conteúdo
    de um bloco, fica com a revisão (o "Fica" do lote A15);
  - os passos da própria ação só com as chaves que a leitura lê neles: um
    `if: false` no do ambiente, um `continue-on-error: true` ou um
    embrulho do compilador no `env:` do das invariantes passavam — e cada
    passo era a primeira linha `id:` do arquivo, que uma cópia dele como o
    texto de um bloco podia ser, e o lote A14 o fecha;
  - três falsos positivos do passo da ação — o `id` entre aspas, o `-` só
    com um comentário, o nome que começa por `-` —, que o YAML lê como o
    passo de sempre, passam;
  - o passo do ambiente da ação recusa todo submódulo do commit — um
    gitlink, o modo 160000 —, como os links, e, no caminho de um diretório
    de saída, o que não é pasta, como o `target` que é um arquivo;
  - na fumaça, na espera do agente da porta 2, que lê o log por um
    predicado, a recusa de uma leitura fica — a `executado:` do mesmo
    pedido numa leitura seguinte não a faz passar —, e a espera pela
    `executado:` só aceita a linha do console da sonda;
  - o texto: o E1, o P1, o P2 e o P3 do revisor; o que o achado M2
    desmente no texto do lote A12 — o `uses:` num bloco `run:` reprovava
    só sem o `-` de um item —; a frase da linha `executado:` e o que a
    sonda do agente no Terminal confere, no texto das esperas da fumaça
    ([README](../README.md#armazenamento-nativo)); e o inventário das
    guardas de texto
    ([README](../README.md#as-guardas-de-texto-o-que-elas-cobrem)).

  Fica o que fica dos lotes A10 a A12 — o `if:` e o `continue-on-error:`
  de um job inteiro, e o resto da definição da CI, com a revisão: um passo
  novo na ação — e a forma dela, que o lote A14 fecha —, ou o script de
  um passo dela, e a pasta da ação como link, que o runner carregaria
  antes do passo do ambiente —. Oito testes novos
  no hospedeiro, um reforçado e um ajustado, e as mutações do lote (*As do
  lote A13*, no
  [README](../README.md#as-mutações-do-ponto-sem-volta-e-de-quem-pede)).

  Depois do lote A13, o lote ICACHE-5, [B], fez os achados do
  adversário da rodada 5 no kernel e os itens do revisor da rodada 5 sobre
  os lotes EXECUTADO e ICACHE-4, sem autoridade, regra, registro,
  identidade, persistência ou semântica de auditoria novos, e só na suíte —
  a anotação da remoção mora nos backends da paginação, atrás de
  `#[cfg(feature = "modo-teste")]`, e fora da suíte o kernel compila igual,
  menos o número da linha dos pânicos que vêm depois dela:
  - `smp: desmapear do kernel vale em todo nucleo` vê a ordem da remoção: a
    que avisa os outros núcleos antes de tirar a entrada da tabela passava
    nas duas arquiteturas — o emulador não percorre por especulação, e os
    leitores não tocam a página na janela —; cada backend anota agora o
    último aviso, com o endereço e se a entrada ainda estava na tabela, e o
    caso reprova o que saiu com ela;
  - a conferência dos segredos procura também cada palavra inteira de seis
    bytes ou mais de cada senha, e lê o log do caso inteiro, desde a marca
    que o executor tira no começo dele — de cada registro, o que o anel
    guardou; o registro cortado reprova desde o lote ICACHE-6 —: a primeira
    palavra de uma senha ia ao log e à auditoria sem ela ver;
  - o laço do executor roda cada caso por uma função que junta ao
    resultado o que a conferência diz, e um controle prova a função — que
    o laço a usa, ele confere desde o lote ICACHE-6 —; o da política muda
    nove coisas, e o estendido do registro, doze — os campos que a
    comparação e a impressão veem e que os controles do lote ICACHE-4 não
    mudavam;
  - os casos que conferem um `person.login` o procuram desde uma marca, e
    não no anel inteiro, onde a devolução do registro de pessoas grava o
    dela;
  - o texto: a ordem da remoção, a conferência dos segredos e os controles
    do executor, e os erros de fato e as precisões do revisor da rodada 5
    nos lotes EXECUTADO e ICACHE-4 ([README](../README.md#vários-núcleos),
    "A ordem da remoção"; [Consoles](../README.md#consoles), "A conferência
    dos segredos"; e [Testes](../README.md#testes)).

  Fica: o `parametros` do registro da chave que uma pessoa entrada digita
  no console, o resumo sem chave do que se digitou — a [AUD-CAMPO](#aud-campo-fechada) tirou
  a chave do `detalhe`, e a proposta [C] sobre o resumo está com o dono do
  projeto; as corridas da remoção que o emulador não mostra — a
  que não espera a confirmação dos outros núcleos, ou que grava o endereço
  do descarte depois de avisar — e o percurso especulativo, que só um
  processador de verdade faz; o laço que jogasse fora o resultado inteiro
  do caso, que um controle de dentro não alcança — o lote ICACHE-8 o fecha
  pela conta da função, que o laço confere antes do placar —; e a
  `executado:`, que diz que o gate permitiu e o comando começou, e não que
  ele teve efeito.

  Depois do lote ICACHE-5, o lote A14, [B], fez os achados do adversário
  da rodada 6 sobre o lote A13 — a leitura dos workflows, a ação do
  compilador e o `git` dela —, os informativos dele, o que o lote achou na
  revisão deles e os itens do revisor da rodada 6 sobre o texto do lote
  A13, na guarda do compilador e no texto, sem autoridade, regra de
  acesso, registro, identidade, persistência ou semântica de auditoria
  novos:
  - a porta da leitura reprova também os espaços que o YAML não toma por
    espaço — o NBSP, o VT, o U+3000 —, que a leitura tirava com as bordas
    e o YAML guarda no valor: `invariantes: true` com um NBSP no fim não
    ligava as invariantes no GitHub, e passava; e os caracteres que o YAML
    não imprime, como o NUL;
  - só um passo do job de lints liga as invariantes: o `:` de uma chave é
    o seguido de um espaço, de uma tabulação ou do fim, o item de uma
    linha é o que vai até ela, e o passo é um item do `steps:` do job — o
    texto no `env:` do job e o item de uma matriz ligavam as invariantes,
    e o passo de verdade ficava sem a entrada;
  - a ação do compilador tem a forma que o runner lê — as chaves de cima,
    a entrada, o `outputs.canal` do passo `conferir`, o `runs.using:
    composite` e só os quatro passos —, e cada passo é o item de
    `runs.steps` com o `id` dele: uma cópia de um passo como o texto de um
    bloco era o passo para as regras, os passos numa chave a mais da raiz
    e um quinto passo passavam, e o canal fixo tirava o compilador da
    chave de todo cache;
  - o `git` da ação — o do passo do ambiente e o do canal — roda só com o
    PATH conferido e sem a configuração global e a do sistema: um
    `GIT_INDEX_FILE` no `env:` do job escondia o arquivo do commit num
    `target/` e o submódulo, e o `HOME` escolhia uma configuração que roda
    um programa no `git`;
  - nos workflows oficiais, nenhum job tem `container:`, o `env:` do
    workflow e o de cada job só têm os nomes de uma lista fechada — o
    `LD_PRELOAD`, o `CC` do `build.rs` do `ring`, o `HOME` e o `BASH_ENV`
    escolhiam o programa que roda nos passos da ação —, nenhuma linha cita
    o `GITHUB_ENV`, e o checkout só tem o `uses:` e o `name:`. O lote
    dizia "nenhum passo escreve no `GITHUB_ENV`", e os comandos `set-env` e
    `add-path` do runner, ligados pelo `env:` de um passo, escreviam; e um
    passo que clona ou troca a pasta da ação antes dela, ou um job sem o
    checkout, escolhiam o commit dela como o `with:` do checkout — o lote
    A15 os recusa;
  - um documento só: um segundo documento, que o runner recusa, reprova;
  - o texto: o que os achados desmentem no do lote A13, e os itens do
    revisor da rodada 6 sobre ele
    ([README](../README.md#as-guardas-de-texto-o-que-elas-cobrem)).

  Fica o que fica dos lotes A10 a A13 — o `if:` e o `continue-on-error:`
  de um job inteiro, um passo entre o checkout e a ação, o script de um
  passo dela e a pasta da ação como link, com a revisão —; o ambiente que
  a imagem do runner traz fora dos nomes do cargo e do rustup, que a ação
  não confere; e o runner que o `runs-on:` escolhe. Num job com o
  carregador ou o `BASH_ENV` no ambiente, a ação pode não acusar nada, e
  quem acusa a linha do `env:` é o `cargo xtask invariantes` de fora dele.
  Ficavam também, sem que o texto os dissesse, e o lote A15 os recusa: um
  passo antes do checkout e um job sem ele — e o passo entre o checkout e
  a ação, que este "Fica" dava como da revisão —, os `services:` de um job
  e a versão das ações permitidas; e a marca do `echo` do canal provava a
  linha, e não o valor.
  Seis testes novos no hospedeiro, e as mutações do lote (*As do lote
  A14*, no
  [README](../README.md#as-mutações-do-ponto-sem-volta-e-de-quem-pede)).

  Depois do lote A14, o lote ICACHE-6, [B], fez os achados do
  adversário do kernel da rodada 6 e os itens do revisor da rodada 6 sobre o
  lote ICACHE-5 e a AUD-CAMPO, sem autoridade, regra, registro, identidade,
  persistência ou semântica de auditoria novos, e só na suíte — as
  anotações novas moram nos backends da paginação, atrás de
  `#[cfg(feature = "modo-teste")]`, e fora da suíte o kernel compila igual:
  - o controle do laço confere também que o laço roda o caso por
    `rodar_um_caso`: o laço que voltasse ao código de antes e jogasse fora o
    que a conferência diz passava nos oito controles;
  - a conferência dos segredos reprova o registro do caso cortado no anel —
    o resto dele foi só para a serial, e uma senha no fim de uma mensagem
    longa passava —, e o `nada_que_se_digitou` do lote EXECUTADO lê pelo
    mesmo leitor; e o diagnóstico de uma falha diz qual senha, pelo nome, e
    onde, sem ela;
  - a ordem que a anotação não via: no ARM, a troca de permissão — a marca
    da cópia na escrita — com o `tlbi` antes da escrita, que os casos da
    cópia na escrita veem agora pelo descritor que o `tlbi` deste núcleo
    viu; e, no x86, o `invlpg` deste núcleo antes do `unmap`, que o caso da
    remoção vê pela anotação dele;
  - os controles da política e do registro mudam também os campos de dentro
    de um papel — de cada linha de dois números, o último, e as listas só
    crescendo: o outro número e os itens trocados, desde o lote ICACHE-7 —
    os de quatro listas; os das permissões escritas, desde o lote ICACHE-8
    —, e a chave de um administrador, os editores campo a campo, o conteúdo
    das lápides e o das fontes de hora — pela incerteza; a chave de uma
    fonte, desde o lote ICACHE-7; o quórum, o salto, o destino e o nome de
    uma fonte, desde o lote ICACHE-8;
  - o texto: a ordem que a anotação não via, o registro cortado e o
    diagnóstico, os controles um nível abaixo, o E1 e os P7 a P13 do revisor
    da rodada 6 — os P10 a P13 e o informativo 1 do adversário, nos riscos e
    no impacto da (a), na [AUD-CAMPO](#aud-campo), sem mudar a recomendação
    — ([README](../README.md#vários-núcleos), "A ordem que a anotação não
    via"; [Consoles](../README.md#consoles), "A conferência dos segredos"; e
    [Testes](../README.md#testes)).

  Fica: no x86, a troca de permissão — a marca da cópia na escrita de uma
  página do processo — invalida só este núcleo, sem anotação, e a ordem dela
  nenhum caso vê; a anotação vê a ordem do programa, e não a da memória —
  sem o `dsb ishst` antes do `tlbi`, a escrita da entrada podia não ter
  chegado aos outros núcleos, e a anotação diria a entrada fora (não
  confirmado) —; a conferência dos segredos procura os bytes exatos, por
  desenho — a palavra em maiúsculas, partida, com escape ou em hexadecimal,
  e as de menos de seis bytes, não —; o nome de um papel que já existe, que
  o controle da política não troca; e um registro de mais de 160 bytes de
  outro fio, no meio de um caso que confere segredos, que o reprovaria — a
  regra falha fechada, e a varredura não achou nenhum. Ficavam também, sem
  que o texto os dissesse, e o lote ICACHE-7 os fecha: os diagnósticos dos
  próprios casos que digitam um segredo — o do lote EXECUTADO também —, que
  diziam na falha o registro, as linhas e a tela inteiros — os de dez
  casos; os de outros três, e os de `admin_espera`, o lote ICACHE-8 —; os
  controles dois níveis abaixo — menos as permissões escritas de um papel,
  o `remoto` e as fontes de hora além da chave, que o lote ICACHE-8 fecha
  —; a ordem do `tlbi` da entrada nova compartilhada no ARM; e o laço que
  diz `FALHOU` e não conta, que passava nos controles e no `cargo xtask
  test` — no kernel também, desde o lote ICACHE-8.

  Depois do lote ICACHE-6, o lote A15, [B], fez os achados do adversário da
  rodada 7 sobre o lote A14 — os workflows oficiais e o canal da ação do
  compilador —, na guarda do compilador e no texto, sem autoridade, regra
  de acesso, registro, identidade, persistência ou semântica de auditoria
  novos. A partir dele, o texto descreve a guarda pelas regras que ela
  confere, e diz o limite uma vez: a definição da CI — os workflows e as
  ações — é a raiz da confiança e fica com a revisão; a guarda pega as
  formas que as regras listam, e uma mudança de workflow que escapa delas
  é da revisão, e não da guarda. As regras novas, nos workflows oficiais:
  - nenhuma linha cita o `ACTIONS_ALLOW_UNSECURE_COMMANDS`, que liga os
    comandos `set-env` e `add-path` do runner — o `GITHUB_ENV` e o
    `GITHUB_PATH` por outro nome, de um passo para os seguintes —, nem os
    dois comandos, nas duas formas que o runner lê (`::set-env`,
    `##[set-env`) e em qualquer caixa; na ação do compilador, os comandos
    também;
  - os dois primeiros passos de cada job são o checkout e a ação: um passo
    antes do checkout — o cache do `~/.rustup`, o `sudo` que troca o
    `python3` —, um entre ele e a ação — o `git checkout` da pasta dela, o
    `core.fsmonitor` no `.git/config`, um script do repositório — e um job
    sem o checkout, que clona outro ramo, reprovam;
  - nenhum job tem `services:`, que sobem antes do primeiro passo, com as
    pastas do runner montadas;
  - as ações permitidas só nas versões de uma lista — o `uses:` inteiro —:
    um commit (`@<sha>`) pode ser de um fork da rede do repositório da
    ação;
  - na ação, no passo que confere o canal, as duas primeiras linhas de
    código são o `set -euo pipefail` e a que lê o canal do
    `rust-toolchain.toml`; o nome `canal`, fora da expansão, só aparece em
    linhas iguais a ela ou à que escreve a saída, e só esta cita o
    `GITHUB_OUTPUT`: o canal fixo antes dela, ou um segundo `echo`, punham
    na chave de todo cache um canal que não é o do compilador — e uma
    cópia da linha da leitura mais abaixo, e a linha que começa por `#`
    num texto em várias linhas, passavam: o lote A16 as recusa;
  - o texto: o que os achados desmentem no do lote A14, aqui, no
    `docs/SEGURANCA.md`, no cabeçalho da ação e no README
    ([README](../README.md#as-guardas-de-texto-o-que-elas-cobrem)).

  Fica, com a revisão: o nome montado em pedaços, ou escrito numa linha que
  a leitura toma por comentário — num `run:` que escreve no `GITHUB_ENV`,
  numa expressão do `env:` de um passo —, que depois da ação põe uma
  variável nos passos seguintes; o `defaults:` do workflow e do job, que
  vale nos `run:` do job, depois da ação, e não chega aos passos dela; o
  script da ação, que a regra do canal lê pelo texto — o `eval` e o
  `source` ela não segue, nem, até o lote A16, uma cópia da linha que lê o
  canal mais abaixo —; a etiqueta de uma versão da lista (`@v4`),
  que o dono da ação move; e o runner e a imagem que o `runs-on:` escolhe
  — também a que o `snapshot:` de um job grava. Cinco testes novos no
  hospedeiro, e as mutações do lote (*As do lote A15*, no
  [README](../README.md#as-mutações-do-ponto-sem-volta-e-de-quem-pede)).

  Depois do lote A15, o lote ICACHE-7, [B], fez os achados do adversário do
  kernel da rodada 8 sobre o lote ICACHE-6, sem autoridade, regra,
  registro, identidade, persistência ou semântica de auditoria novos, e só
  na suíte e no `cargo xtask test`:
  - os diagnósticos de dez casos que digitam um segredo — vinte e seis, com
    os do lote EXECUTADO; os de outros três, desde o lote ICACHE-8 — dizem
    onde e qual, sem o texto, como os da conferência desde o lote ICACHE-6:
    com o motivo da recusa da troca dizendo as senhas digitadas, ou o
    parâmetro inválido gravado duas vezes, as senhas e a chave digitada iam
    à serial pelo diagnóstico, e por nenhum outro caminho;
  - os controles da política e do registro mudam também o outro número de
    cada linha, os itens de quatro listas de um papel — um prefixo, um
    editor, um domínio e uma inclusão — trocados com a conta igual e a chave
    de uma fonte de hora: uma comparação que visse de cada par só o número
    que as mudanças de antes moviam — o último, e o M do quórum — e a conta
    das listas, ou uma impressão que visse as fontes só pelo quórum, pelos
    tetos e por quantas são, passava; a lista das permissões escritas, o
    `remoto` e o resto das fontes de hora, desde o lote ICACHE-8;
  - no ARM, o caso da regra da entrada nova confere, pela anotação do `tlbi`
    deste núcleo, a ordem e o endereço do da compartilhada: o `tlbi` antes
    de escrever a entrada passava pela conta;
  - o `cargo xtask test` reprova a linha `FALHOU` de um caso com o placar
    dizendo que todos passaram, inteira ou numa parte: o laço que dissesse a
    falha e não a contasse passava nos controles da suíte e nele;
  - o texto: o que os achados desmentem no do lote ICACHE-6 — aqui, os
    controles e o "Fica" dele; no README, o controle do laço —, e o
    informativo 2 do adversário na [AUD-CAMPO](#aud-campo), sem mudar a
    recomendação ([README](../README.md#vários-núcleos), "A ordem do
    mapeamento compartilhado"; [Consoles](../README.md#consoles), "A
    conferência dos segredos"; e [Testes](../README.md#testes)).

  Fica: o laço que jogasse fora o resultado inteiro de `rodar_um_caso`, que
  nem os controles da suíte nem o `xtask` distinguem de uma suíte que
  passou — o lote ICACHE-8 o fecha pela conta da função, que o laço confere
  antes do placar —; numa linha de lista, o segundo item trocado sozinho, e
  o nome de um papel que já existe; os diagnósticos dos casos do registro de
  pessoas, que dão a senha à função e dizem o registro inteiro — o primeiro
  teste de `pessoas: recusas e tentativas` usa uma senha que não é da
  suíte; o de `pessoas: uma sessao por console` entra com a da suíte; e
  `pessoas: os estados nao se confundem` registra a pessoa com a forma
  escrita da credencial dela, que o diagnóstico de `admin_espera` levava
  pelos parâmetros, até o lote ICACHE-8, e manda depois uma senha em claro
  no lugar do verificador, que eles levaram até o lote ICACHE-9 —; e a
  ordem dos `tlbi` num processador de verdade, que só ele mostra. Três
  testes novos no hospedeiro, e as mutações do lote
  ([README](../README.md#testes)).

  Depois do lote ICACHE-7, o lote A16, [B], fez os achados do adversário da
  rodada 8 sobre o lote A15 — a lista dos arquivos que a guarda lê, o
  canário, a CI pelo nome, a chave de cache e o canal da ação —, os itens
  do revisor da rodada 8 sobre o texto dos lotes A14 e A15 e o que o lote
  achou na revisão dos patches, na guarda do compilador e no texto, sem
  autoridade, regra de acesso, registro, identidade, persistência ou
  semântica de auditoria novos. O texto segue o princípio do lote A15 — as
  regras, e o limite dito uma vez —, e seis frases dele, que os achados
  desmentem, foram corrigidas no lugar. As regras novas:
  - a lista dos arquivos do repositório é a do `git ls-files -z`: sem o
    `-z`, o git punha entre aspas o caminho com um acento, e um workflow
    `publicação.yml`, uma ação em `preparação/` ou a CI renomeada para
    `integração.yml` não passavam por regra nenhuma dos workflows; um
    caminho que não é UTF-8 reprova, e a extensão do workflow vale em
    qualquer caixa;
  - as ações do canário só nas versões da lista dos workflows oficiais: o
    cache do GitHub é do ramo, e não do workflow — o canário grava no do
    ramo em que roda — o padrão, no agendamento, ou o disparado —, que os
    jobs da CI restauram —, e toda ação JavaScript recebe o token do job;
  - a CI e o canário, que a regra das invariantes no job de lints e a da
    paridade acham pelo nome, existem — a CI renomeada sem a entrada das
    invariantes passava —, e as regras que leem a definição da CI ficam
    numa função sem E/S, que um teste chama;
  - os gatilhos do canário numa lista fechada — o agendamento e o disparo
    manual —, nas formas do `on:` da raiz que a leitura lê — o valor na
    linha, a lista em bloco, também na coluna do `on:`, e as chaves do mapa
    —: a lista em bloco (`- push`) e o `workflow_run` passavam;
  - a expressão do canal na chave de cache — `${{
    'steps.compilador.outputs.canal' }}` passava; até o lote A17, a regra
    procurava o texto da expressão na linha, e um literal de outra
    expressão com ele passava —, lida do passo da ação, que tem o
    `id: compilador`: o `id` noutro passo, que escreve outro canal na saída
    dele, passava;
  - no passo `conferir` da ação, a linha da leitura aparece uma vez, a da
    saída é a última, nenhuma linha define uma função ou um apelido, nem
    tem o `enable`, e a regra lê toda linha, as de comentário inclusive: a
    cópia da linha da leitura depois de uma função `python3`, a linha que
    começa por `#` num texto em várias linhas — que o bash roda — e uma
    função `echo` passavam;
  - os falsos positivos de propósito — a sequência compacta do `steps:`,
    a referência `$/` ao próprio repositório e o checkout por um commit —
    reprovam, num teste, e a mensagem do começo dos jobs diz a primeira;
  - o texto: as frases do lote A15 que os achados desmentem, e os itens do
    revisor da rodada 8 sobre os lotes A14 e A15, aqui, no
    `docs/SEGURANCA.md`, no cabeçalho da ação e no README
    ([README](../README.md#as-guardas-de-texto-o-que-elas-cobrem)).

  Fica, com a revisão: o que ficava do lote A15 — o nome montado em
  pedaços, o texto numa linha que a leitura toma por comentário num
  workflow, o `defaults:`, a etiqueta da lista, o runner e a imagem —; no
  passo `conferir`, o que a regra do canal não segue pelo texto — o nome
  montado em pedaços, o texto executado (o `eval`, o `source`, outro
  `bash`) e o caminho do script: um `exit`, um `exec`, um heredoc ou um
  `trap` antes da linha da saída, ou uma linha que continua nela, que a
  deixariam vazia —; o conteúdo do cache, que os jobs restauram de outra
  execução; e as formas novas do
  GitHub — o `cache-mode`, o lockfile das dependências, o `$/` —, que
  pedem uma decisão de um lote com um run da CI. Sete testes novos no
  hospedeiro e um ajustado, e as mutações do lote (*As do lote A16*, no
  [README](../README.md#as-mutações-do-ponto-sem-volta-e-de-quem-pede)).

  Depois do lote A16, o lote ICACHE-8, [B], fez os achados do adversário do
  kernel da rodada 9 sobre o lote ICACHE-7 e os itens do revisor da rodada 9
  sobre o texto dele, sem autoridade, regra, registro, identidade,
  persistência ou semântica de auditoria novos, e só na suíte — no `xtask`,
  só o doc do `partes.rs`:
  - o laço que jogava fora o resultado inteiro de `rodar_um_caso` — o "Fica"
    dos lotes ICACHE-5 e ICACHE-7 — passava, com casos reprovados de
    verdade, nos controles da suíte e no `cargo xtask test`: a função conta
    agora os casos que roda chamada de fora de outro caso e os que reprova,
    e o laço confere as duas contas contra as dele antes do placar, no fim
    de toda suíte — inteira, numa parte, em release, com `--video virtio` e
    pelo iniciador do ARM —; a mesma conta reprova, do lado do kernel, o
    laço que diz `FALHOU` e não soma a falha, e o laço partido, com a cauda
    por fora;
  - os controles deixavam passar uma comparação reduzida: o da política
    muda também uma permissão escrita de um papel, trocada por outra com a
    conta igual, e o papel do `remoto`, trocado — vinte e sete mudanças —;
    e o estendido do registro, o quórum e o salto das fontes de hora, e o
    destino e o nome de uma delas — vinte e duas;
  - os diagnósticos de `admin_espera` — os parâmetros, a resposta e o
    registro — e os de três casos que digitam a senha da suíte num console
    passam por `sem_segredo`: com o registro de uma pessoa sem a conferência
    do papel, os parâmetros de um `person.register` levavam a forma escrita
    da credencial da senha da suíte à serial e à tela do console físico;
  - o texto: o que os achados desmentem no do lote ICACHE-7 — o laço que os
    controles não alcançam, os controles e os diagnósticos dos casos que
    digitam um segredo —, aqui e no README; os itens do revisor da rodada 9
    sobre ele — o número que as mudanças da política moviam, o endereço do
    `tlbi` na compartilhada do usuário, o caso do estouro da pilha, que
    também escreve o `FALHOU`, e o diagnóstico da conferência na CI 545 —; e
    o informativo 3 do adversário na [AUD-CAMPO](#aud-campo), sem mudar a
    recomendação ([Consoles](../README.md#consoles), "A conferência dos
    segredos"; e [Testes](../README.md#testes)).

  Fica: a permissão de uma linha `recurso` — trocada sozinha, a do papel
  fica sem o alcance, e a leitura recusa a política; trocada com a de outra
  linha do mesmo papel, se lê — e o serviço de uma linha `servico` —
  trocado por outro, repete um dos três; trocado entre duas linhas, se lê
  —, que o lote ICACHE-9 troca entre duas linhas; a operação de um
  `quorum`, que o controle da política não troca — a regressão sem fim de
  sempre —; o diagnóstico que leva um segredo, que sai inteiro — diz o
  tamanho, o segredo e o byte, e nada mais do texto —; os sete diagnósticos
  dos três casos que dizem a resposta de um `ui.act` de quando o kernel não
  tem a senha — passam por `sem_segredo` pela mesma regra, e mutação
  nenhuma de um ramo os alcança —; o andamento do `cargo xtask test`, que
  guarda só os primeiros 1024 bytes de cada linha — uma linha `FALHOU` com
  mais que isso antes do ` FALHOU -- ` escaparia da conferência dele; a
  maior da suíte tem 705 bytes, e a conta do kernel não depende da linha
  —; e a ordem dos `tlbi` num processador de verdade. Nenhum teste novo no
  hospedeiro; as mutações do lote ([README](../README.md#testes)).

  Depois do lote ICACHE-8, o lote A17, [B], fez os achados do adversário da
  rodada 9 sobre o lote A16 — o `target` de outro workspace, alto; a raiz
  recuada do canário, o escape num texto entre aspas duplas e o canal num
  literal de outra expressão, baixos —, o I3 do `main.rs`, a regra do
  `cache-mode: none` do canário, a falha do canário no run 5 e os itens do
  revisor da rodada 9 sobre o texto do lote A16, na guarda do compilador,
  nos testes da ação e no texto, sem autoridade, regra de acesso,
  registro, identidade, persistência ou semântica de auditoria novos. O
  texto segue o princípio do lote A15, e três frases do lote A16, que os
  achados desmentem, foram corrigidas no lugar. As regras novas:
  - o passo do ambiente da ação recusa o arquivo do commit em toda pasta
    `target`, em qualquer nível, e o `workspace` de um pacote em todo
    manifesto — também na tabela antiga, `[project]`: o `Cargo.toml` da
    raiz como um pacote com `workspace = "zz"` levava a raiz do workspace,
    e o `target/` dela, para `zz/`, fora dos diretórios de build, e, num
    brinquedo, um rlib do commit em `zz/target/` — de uma dependência do
    registro sem dependências, com as marcas do cargo dela — chegou ao
    `xtask` das invariantes, que respondeu por elas;
  - a leitura reprova a raiz do documento fora da coluna zero, em todo
    workflow e ação, e o canário sem o `on:` na coluna zero: o canário
    recuado, com um `push:`, passava;
  - a leitura reprova o texto entre aspas duplas com uma `\`: o `\n` é uma
    quebra de linha para o YAML, e a chave de restauração
    `"lints-${{ … }}-\nlints-"` dava ao `actions/cache` uma segunda chave
    sem o canal;
  - a chave de todo cache tem a expressão do canal entre as que o leitor de
    modelos do GitHub acha no valor que o YAML lê: `${{ '${{
    steps.compilador.outputs.canal }}' }}` tinha o texto, e é um literal;
  - o canário tem o `cache-mode: none` na raiz, e nenhum job dele o troca
    — o GitHub aceitou a chave no run 5; a documentação diz que o modo vale
    pelo token de cache do job, e isso não se rodou —, e publica só a pasta
    dos registros;
  - o `on:` da CI tem o `push`, sem filtro: a CI só no disparo manual
    passava;
  - a regra das variáveis do cargo na CI lê o `.yml` e o `.yaml` de
    `.github/` em qualquer caixa;
  - os testes que rodam a ação instalam o toolchain oficial uma vez só,
    antes da primeira ação: no canário, os oito o instalavam ao mesmo tempo
    no mesmo `RUSTUP_HOME`, e reprovavam com os erros do rustup — o mesmo
    pedido, em oito processos num `RUSTUP_HOME` novo, reprovou sete vezes em
    oito, em cada uma de duas rodadas — na segunda, três pelo 404 de um
    componente que só a corrida pediu e o espelho da reprodução não servia
    —; e o caso do toolchain oficial no PATH tomava o `bin` do cargo que
    compilou o teste, o do candidato no canário;
  - os falsos positivos das regras do lote A16 reprovam de propósito, nos
    testes, e a mensagem diz a linha ou o caminho;
  - o texto: as frases do lote A16 que os achados desmentem, e os itens do
    revisor da rodada 9 sobre o lote A16, aqui, no `docs/SEGURANCA.md`, no
    cabeçalho da ação e no README
    ([README](../README.md#as-guardas-de-texto-o-que-elas-cobrem)).

  Fica, com a revisão: o que ficava do lote A16; o `if:` de um job inteiro
  da CI, que tiraria as invariantes dela como o `on:` sem o `push`, e o
  `[skip ci]` na mensagem de um commit, que, pela documentação do GitHub,
  tira os workflows do `push` daquele push; a cópia de um registro para a
  pasta dos registros do canário, por um glob ou por um nome em pedaços; o
  `cache-mode` dos workflows oficiais; e os cinco falsos positivos, que
  falham fechados. O efeito no GitHub do achado alto — o checkout e o cargo
  do runner, com as marcas montadas no `CARGO_HOME` dele, que o fingerprint
  de uma dependência do registro leva — e dos três baixos vem da fonte do
  runner, da documentação e dos leitores de YAML, e não de um run. Dez
  testes novos no hospedeiro e oito ajustados, e as mutações do lote (*As do
  lote A17*, no
  [README](../README.md#as-mutações-do-ponto-sem-volta-e-de-quem-pede)).

  Depois do lote A17, o lote A18, [B], fez os itens do revisor da rodada 10
  sobre o texto do lote A17 e os informativos do adversário da rodada 10 —
  que não quebrou nada do lote A17: os achados dele falham fechados —, no
  texto, nos testes e na mensagem de sucesso do `cargo xtask invariantes`,
  sem regra nova nem mudada, e sem autoridade, regra de acesso, registro,
  identidade, persistência ou semântica de auditoria novos. Uma frase do
  lote A17, que prometia uma recusa que o código não faz — o texto entre
  aspas duplas com uma `\` reprovado "no arquivo inteiro", no cabeçalho da
  ação e no `docs/SEGURANCA.md`; a recusa é a de uma forma que a leitura não
  lê, fora do conteúdo dos blocos —, foi corrigida no lugar. E:
  - a mensagem de sucesso do `cargo xtask invariantes` diz a regra — o
    canário só com os gatilhos da lista no `on:` da raiz, e a expressão do
    canal na chave de todo cache —, e não o efeito;
  - a expressão do canal na chave e o `path:` da publicação do canário se
    comparam pelo texto, na forma canônica, e o texto o diz: outra grafia
    que o GitHub avalia igual reprova, e a regra fica assim de propósito —
    normalizar a forma alargaria um comparador da guarda pelo ganho de
    conveniência;
  - os erros de fato do revisor — a linha da XT273 nas mutações do lote
    A17, o doc de `o_oficial_instalado` e o E4, acima — e as melhorias de
    precisão dele — os quatro arquivos do `zeroize` da vítima, a chave do
    lote A16 pelo texto da expressão na linha, os nomes da rede do rustup
    da instalação de antes, a linha de código do canário na regra da
    proveniência e o 404 da reprodução da corrida —, aqui, no
    `docs/SEGURANCA.md`, no cabeçalho da ação, nos docs do `xtask` e no
    README ([README](../README.md#as-guardas-de-texto-o-que-elas-cobrem)).

  Fica: o que ficava do lote A17; e, de propósito, falhando fechados, os
  falsos positivos que a rodada 10 achou — a expressão do canal na
  chave e o caminho da publicação do canário fora da forma canônica (sem
  um espaço, com a indexação, sem a `/` do fim), e um filtro legítimo no
  `push` da CI, como o `paths-ignore:` que pularia a CI numa mudança só de
  documentação e tiraria as invariantes de uma parte dos pushes. Nenhum
  teste novo no hospedeiro: casos em quatro, que confirmam a forma
  canônica, o `paths-ignore:` e os certificados da instalação de antes (o
  lote, no item *A soma das cotas de processos e a cota por sessão*, em
  [Decisões pendentes](../README.md#decisões-pendentes)).

  Depois do lote A18, o lote ICACHE-9, [B], fez os achados do adversário do
  kernel da rodada 10 sobre o lote ICACHE-8 e os itens do revisor da rodada
  10 sobre o texto dele, sem autoridade, regra, registro, identidade,
  persistência ou semântica de auditoria novos, e só na suíte:
  - as duas contas do laço diziam quantos casos `rodar_um_caso` rodou e
    reprovou, e não quais: o laço que rodava outro caso no lugar de dois que
    reprovam, e os dizia `ok`, casava as duas e passava, com o `cargo xtask
    test` dizendo que todos passaram. A função tira agora, na ordem, uma
    impressão dos casos que roda, e o laço a confere com a da lista, tirada
    antes dele e do mesmo iterador, junto com as contas, antes do placar,
    no fim de toda suíte; e o controle do laço roda por ela um caso que
    reprova na primeira chamada e passa na segunda, e exige a falha da
    primeira, numa chamada só — uma retentativa dentro dela, do caso que
    reprova pelo próprio resultado, as contas e a impressão não veem; a do
    caso que a conferência reprova, o controle não pegava até o lote
    ICACHE-10 (abaixo);
  - os controles deixavam passar uma comparação que visse das linhas
    `recurso` e `servico` cada parte, e não qual vai com qual, e uma
    impressão que visse as fontes de hora em ordem de nome: o da política
    muda também a permissão de duas linhas `recurso` de um papel e o papel
    de dois serviços, trocados entre si — vinte e nove mudanças —, e o
    estendido do registro, a ordem das fontes de hora — vinte e três;
  - `pessoas: os estados nao se confundem` mandava no lugar do verificador
    uma senha que não é da suíte, curta, que `sem_segredo` não via: com o
    `credential.rotate` que a aceitasse, o diagnóstico de `admin_espera` a
    levou à serial e à tela do console físico; o caso usa uma das senhas da
    suíte;
  - o texto: o que os achados desmentem no do lote ICACHE-8 — as contas que
    cobririam "os mesmos casos", o motivo do "Fica" da linha `recurso` e o
    diagnóstico de `admin_espera`, que levava a senha em claro depois dele
    —, aqui e no README; os itens do revisor da rodada 10 sobre ele — os
    dois casos dos consoles que as mutações do informativo 4 do lote
    reprovam também, um com a palavra da senha que a linha `ui` mudada leva
    à serial, e o placar do x86, "30 de 30" —; e o informativo 2 do
    adversário na [AUD-CAMPO](#aud-campo), sem mudar a recomendação
    ([Consoles](../README.md#consoles), "A conferência dos segredos"; e
    [Testes](../README.md#testes)).

  Fica: o que ficava do lote ICACHE-8, menos a linha `recurso` e a
  `servico`, que este troca entre duas linhas; o laço que diz o resultado
  de um caso com o nome de outro, que casa as contas e a impressão — a
  suíte reprova pela falha somada, e aponta o caso errado —; a retentativa
  só dos casos de fora, que o controle do laço, rodado por dentro, não vê;
  a do caso que a conferência reprova, que ele também não via — o instável
  não deixa nada, e o do shift reprovava de novo —, e que o lote ICACHE-10
  fecha; as entradas cujas funções o compilador junta num endereço só, na
  release — as que ficam com o mesmo código: sete no ARM, nove no x86 —,
  que a impressão toma pelo mesmo caso, e que rodam o mesmo código; as
  fontes de hora depois da segunda, que mudança nenhuma toca sozinha — a
  regressão sem fim de sempre —; a ligação de uma linha com o papel, entre
  dois papéis, e a de dois do registro, que mudança nenhuma movia, e que o
  lote ICACHE-10 troca; o diagnóstico de `admin_espera`, que nunca diz o
  desfecho que esperava, e o de um caso do Terminal, que não diz qual
  condição da resposta falhou; o `pela_porta`, que diz cruas as respostas
  de um pedido que não teve uma só; e a própria conferência — as contas e
  a impressão —, que nenhum caso vê. Nenhum teste novo no hospedeiro; as
  mutações do lote ([README](../README.md#testes)).

  Depois do lote ICACHE-9, o lote ICACHE-10, [B], fez os achados do
  adversário do kernel da rodada 11 sobre o lote ICACHE-9 e os erros de fato
  do revisor da rodada 11 sobre o texto dele, sem autoridade, regra,
  registro, identidade, persistência ou semântica de auditoria novos, e só
  na suíte:
  - o controle do laço não pegava a retentativa do caso que a conferência
    reprovou: o instável não deixa nada, e o do shift, rodado de novo,
    reprovava de novo — com ela, um caso que deixava o shift apertado só na
    primeira chamada saiu `ok`, e a suíte passou. O caso do shift conta
    agora as chamadas, e o controle exige a falha dele numa chamada só; e
    roda, também pela função, um caso por motivo da conferência que não o
    do shift, cada um exigido numa chamada só, com o motivo dele: pega a
    retentativa pelo resultado e a pela conferência, por cada motivo dela,
    cada uma sozinha — a dos dois jeitos juntos, a do caso que reprova pelo
    próprio resultado e deixa o estado mudado, não, até o lote ICACHE-11
    (abaixo);
  - os controles não trocavam o papel de uma linha entre dois papéis, nem um
    campo entre dois agentes ou entre os dois editores: o da política muda
    também os alcances de dois papéis para `fs.read` e as taxas, os
    processos e as cotas do armazém de dois papéis — trinta e três mudanças
    —, e o estendido do registro, os papéis de dois agentes e as chaves dos
    dois editores — vinte e cinco;
  - o texto: o que o achado 1 desmente no do lote ICACHE-9 — a retentativa
    dentro da função, que o controle pegava só pelo resultado — e o "Fica"
    dele, com as ligações do achado 2, aqui e no README; e os erros de fato
    do revisor da rodada 11 — o Consoles que o README dizia abaixo, e está
    acima, e, na [AUD-CAMPO](#aud-campo), as duas frases do console sem
    ninguém, que tinham ido parar depois do canal administrativo, que grava
    com alguém entrado ou não ([Testes](../README.md#testes)).

  Fica: o que ficava do lote ICACHE-9, menos a retentativa do caso que a
  conferência reprova e as ligações entre dois, que este fecha; a
  retentativa restrita a uma classe de falha que os casos do controle do
  laço não têm — um `Err` de prazo, uma lista de funções —, que o
  adversário deduziu do código e não rodou — e o adversário do kernel da
  rodada 13, mais duas: o prazo pelo relógio, e o coletor solto com o
  journal solto, lido das marcas da auditoria —; a do caso que reprova
  pelos dois jeitos juntos, que nenhum caso do controle exercia, e que o
  lote ICACHE-11 fecha; um motivo que a conferência ganhe, até o caso dele;
  e a troca entre dois de outro campo do registro — a chave e o nome de
  dois agentes, o nome dos dois editores, e a chave, o nome e a assinatura
  de dois administradores, com a de um, que mudava só de presença —, a das
  credenciais de duas pessoas e a das linhas que, na política da imagem,
  têm o mesmo valor em todo papel que as tem — as mensagens, os editores e
  os domínios —, a regressão sem fim de sempre; o lote ICACHE-11 troca as
  chaves e as assinaturas de dois administradores e as credenciais de duas
  pessoas. Nenhum teste novo no hospedeiro; as mutações do lote
  ([README](../README.md#testes)).

  Depois do lote ICACHE-10, o lote ICACHE-11, [B], fez os achados do
  adversário do kernel da rodada 13 sobre o lote ICACHE-10 e o P2 do revisor
  da rodada 13 sobre o texto dele, sem autoridade, regra, registro,
  identidade, persistência ou semântica de auditoria novos, e só na suíte:
  - o controle do laço não pegava a retentativa do caso que reprova pelos
    dois jeitos juntos — pelo próprio resultado, e deixando o estado mudado
    —: nenhum caso dele reprovava assim, e, com ela, um caso que reprovava e
    deixava o shift apertado só na primeira chamada saiu `ok`, e a suíte
    passou. O controle roda agora também, pela função, os seis que deixam o
    estado mudado reprovando pelo próprio resultado, cada um exigido numa
    chamada só, com a falha do resultado e o estado devolvido, que uma
    conferência direta, depois, confere: pega a retentativa dos dois jeitos
    de falhar que ele exerce, sozinhos e juntos. As retentativas restritas
    do lote ICACHE-10, que os seis também pegam, exigem agora o resultado
    `Ok` nas provas de que cada parte do controle é necessária — a conta do
    caso do shift, com a restrita ao shift, e os casos dos outros motivos
    e, desde o lote ICACHE-12 (abaixo), a conta das chamadas deles, com a
    restrita a eles —; e o caso instável, cuja retentativa os seis também
    pegam, se prova, desde o lote ICACHE-12, pela retentativa da falha
    limpa;
  - os controles não trocavam um campo entre dois administradores, nem entre
    duas pessoas, e a assinatura de um administrador mudava só de presença:
    o estendido do registro troca também as chaves e as assinaturas dos dois
    primeiros administradores — vinte e sete mudanças —, e o das pessoas, as
    credenciais da pessoa da imagem e da padrão — oito;
  - o texto: o que o achado 1 desmente no do lote ICACHE-10 — o controle que
    pegaria a retentativa "pelo resultado e pela conferência", e pegava cada
    jeito sozinho — e o "Fica" dele, com as duas classes que o adversário
    acrescentou e as trocas do achado 2, aqui, no README e no doc do
    controle; e o P2 do revisor da rodada 13: o doc do estendido diz as
    trocas entre dois ([Testes](../README.md#testes)).

  Fica: o que ficava do lote ICACHE-10, menos a retentativa dos dois jeitos
  juntos, a troca das chaves e das assinaturas de dois administradores —
  com a assinatura de um, que mudava só de presença — e a das credenciais
  de duas pessoas, que este fecha; a retentativa restrita a uma classe de
  falha que os casos do controle do laço não têm — um prazo, pelo `Err` que
  o diz ou pelo relógio; uma lista de funções; só as chamadas de fora; o
  coletor solto com o journal solto, lido das marcas da auditoria —, que o
  adversário deduziu do código e não rodou, e um motivo que a conferência
  ganhe, até o caso dele; e, dos controles, o nome de dois administradores,
  e o papel e a revogação de dois, que têm o mesmo valor na imagem — a
  regressão sem fim de sempre. Nenhum teste novo no hospedeiro; as mutações
  do lote ([README](../README.md#testes)).

  Depois do lote ICACHE-11, o lote ICACHE-12, [B], fez os achados do
  adversário do kernel da rodada 15 sobre o lote ICACHE-11 e o I-E1 do
  revisor da rodada 15 sobre o texto dele, sem autoridade, regra, registro,
  identidade, persistência ou semântica de auditoria novos, e só na suíte e
  no texto:
  - duas partes do controle do laço estavam sem prova de que são
    necessárias: o caso instável — os seis do lote ICACHE-11 pegam também
    a retentativa de toda falha do resultado, e a prova do lote ICACHE-9
    deixou de valer — e a conta das chamadas dos casos dos outros motivos,
    que nunca teve a dela. As provas são a retentativa da falha limpa, que
    só o caso instável pega, e a restrita aos outros motivos com o
    resultado `Ok`, que só a conta dos cinco vê: sem a parte, cada uma
    passa, e a suíte também, com o caso mudado dito `ok`; com ela, reprova.
    O doc do controle o diz;
  - o controle das pessoas nunca mudava o nome de uma pessoa, nem trocava
    os nomes de duas: uma comparação sem o nome, ou com os nomes à parte,
    como um conjunto, passava nas oito mudanças. Ele muda também o nome da
    pessoa da imagem e troca os nomes das duas — dez mudanças;
  - o texto: o que o achado B1 desmente no do lote ICACHE-9 — o controle
    sem o caso instável que deixava passar a retentativa de toda falha do
    resultado — e as partes do controle no do lote ICACHE-11, aqui e no
    README; e o I-E1: as provas do lote ICACHE-11 foram sobre `fa82a55`,
    antes do caso do lote HIGIENE-1, e, nos commits integrados, cada
    controle cai na parte seguinte ([Testes](../README.md#testes)).

  Fica: o que ficava do lote ICACHE-11, menos o nome de uma pessoa e a
  troca dos nomes de duas, que o "Fica" dele não dizia e este fecha; e, das
  pessoas, o papel e o estado de duas, trocados, que têm o mesmo valor na
  suíte — a regressão sem fim de sempre. Nenhum teste novo no hospedeiro;
  as mutações do lote ([README](../README.md#testes)).

### I7

**O resumo sem chave dos parâmetros, no console sem ninguém** — o I7 da
pendência #298: o resto do N6.

- **O problema.** Num console sem ninguém entrado, todo comando é recusado
  (`DENY_NOT_AUTHENTICATED`) e gravado. O N6 (`75444ef`) tirou o texto da
  linha que não é comando — ela vai à auditoria com o marcador `(comando
  desconhecido)`, sem resumo —; o comando que existe continua com o nome e
  o resumo dos parâmetros, o BLAKE2s sem chave de
  `politica::auditoria::resumo_dos_parametros`, que quem lê a auditoria
  adivinha por dicionário. O que se digita depois do nome de um comando —
  uma senha no lugar errado também — vai assim à auditoria e ao journal
  ([Consoles](../README.md#consoles); `kernel/src/interpretador.rs`,
  `despachar`).
- **O que se faz.** A (b) da pendência: o comando que existe, sem ninguém
  entrado, gravado sem o resumo, como a linha que não é comando — a regra
  de que a senha não vai à auditoria, que o N6 aplicou como [B](README.md:5115-5120). Antes do login, a decisão e o registro não mudam
  com o parâmetro, nem com a presença dele.
- **O que não se propõe.** A (c), **(minha)**, um resumo com chave — um
  MAC com uma chave derivada da do Duke —: uma chave nova, e a custódia
  dela, seria [C].
- **O estado.** Feito, no lote B do #448: `autorizacao::recusar_sem_login`
  não recebe mais os parâmetros, e todo registro de quem não entrou leva o
  resumo do vazio — o tipo impede um caminho sem login de gravar um
  resumo. O caso `consoles: sem ninguem, o comando vai a auditoria sem o
  resumo dos parametros; com alguem, com ele` digita o mesmo comando com
  parâmetros diferentes, e com uma senha depois do nome, e confere o mesmo
  registro, sem o resumo do que se digitou.

  No lote B2, a troca da própria senha entrou na regra. Antes, `senha` com
  algo na linha, sem ninguém entrado, era recusado no console, sem
  registro e com uma resposta própria, e `senha` sozinho gravava: o
  registro mudava com a presença do parâmetro — não com o valor, e não era
  um oráculo. Agora a pergunta de quem está entrado vem antes da
  conferência da linha (`interpretador::comecar_troca`): os dois são a
  mesma recusa, o mesmo registro e a mesma resposta, e o que veio junto
  não vai a lugar nenhum (o caso `consoles: sem ninguem, a senha com algo
  na linha e a mesma recusa da senha sozinha`). Com alguém entrado, a
  linha é conferida antes de qualquer decisão, como antes. Sobra o
  `logout` sem ninguém, que só diz que ninguém entrou, sem registro: não
  há sessão a encerrar, e nada do que veio junto é lido.

### A9-RESUMO

**O tamanho do resumo na descrição de um programa** — o achado 9 do
adversário do passo 1.

- **O problema.** A auditoria e o NSF nomeiam um programa pelo nome, pelos
  8 dígitos hexadecimais do começo do BLAKE2s do executável — 32 bits — e
  pelo editor: com o mesmo nome e o mesmo editor, dois executáveis com os
  mesmos quatro primeiros bytes do resumo têm a mesma descrição — uma
  segunda pré-imagem de uns 2^32 resumos ([README, Decisões
  pendentes](../README.md#decisões-pendentes); [SEGURANCA, O modelo de
  evento](SEGURANCA.md#o-modelo-de-evento)).
- **O que se faz.** O resumo de 16 dígitos, 64 bits. O texto do detalhe
  da auditoria não é contrato (SDK.md:88-93). Mudam junto: o
  `resumo_e_editor` (`politica/src/auditoria.rs`), que só reconhecia
  um resumo de 8 dígitos, e é por onde o NSF lê o resumo e o editor de uma
  descrição (`seguranca/src/grafo.rs`, `o_mesmo_programa`); e a conta do
  teto de 96 bytes, medida — a descrição já
  encolhe o nome e o editor antes do motivo. As descrições já gravadas, de
  8 dígitos, ficam no journal da auditoria: o leitor continua a
  reconhecê-las. Este dossiê concorda com a classificação: a descrição diz
  a mesma coisa, com mais bits.
- **O estado.** Feito, no lote B do #448:
  - a largura mora em `politica::auditoria` (`DIGITOS_DO_RESUMO`,
    `comeco_do_resumo`), e o kernel a usa na descrição e no nascimento;
  - o leitor (`forma_do_resumo`, dentro de `resumo_e_editor`) aceita 8 e
    16 dígitos;
  - o NSF compara dois resumos do mesmo tamanho inteiros, e um de 8 com um
    de 16 pelos 8 do começo — o que o de 8 diz (`o_mesmo_resumo`): o par
    misturado só se forma com o journal de antes lido sem o `policy.load`
    do boot seguinte;
  - o teto, medido ("O pior caso, medido", em
    `politica::auditoria::detalhe_composto`): o detalhe cabe sempre, e o
    que encolhe é o texto, 8 bytes antes — o motivo de toda falta da
    procedência fica reconhecido enquanto os dígitos do fio e da decisão
    somam até 20 (eram 28), e mais registros abreviam o nome do programa
    (`(? <resumo>`).

  O adversário do lote achou duas consequências, corrigidas no lote B2:
  - o registro do firewall, que o NSF reconhecia pelo número da regra no
    fim do texto, perde o número antes: o NSF deixava de ver o bloqueio com
    os números grandes. Agora ele lê também o bloqueio cortado
    (`seguranca::evento`, `Tipo::Firewall { regra: None }`): a execução de
    `net.connect`, `net.send` ou `net.recv` com `DENY_POLICY` e a decisão
    citada, com o texto cortado no começo de `bloqueado pelo firewall,
    regra `, ou só a marca. Sem o número, o risco e o contorno do firewall
    não mudam — os dois contam destinos —, e a proveniência diz
    `firewall_blocked` em todo fluxo barrado, e o `firewall_rule` só quando
    algum registro do fluxo guardou o número. Pela mesma conta, o
    nascimento cortado (`processo N ?`) é reconhecido até os dígitos do
    filho, do fio e da decisão somarem 33, no pior caso — o processo de
    fora com o nome e o editor longos;
  - a descrição inteira de 8 dígitos seguida da inteira de 16 do mesmo
    executável ainda virava uma troca no grafo. Agora o processo fica com
    a de 16, sem aresta (`seguranca::grafo`).

  Fica de fora, para um próximo lote [B] do mesmo tipo, o atestado do
  enlace (`pela relacao <8>, atestado <8>`), que vai à auditoria com 32
  bits.

### DN-4

**O handoff como o próximo marco da fase 15** — o DN-4 do relatório da
continuidade.

- **O que se faz.** O roteiro já põe o handoff primeiro entre os marcos
  que faltam — "O handoff, os recursos remotos, a presença, a continuidade
  e os pacotes são os marcos seguintes" ([Roteiro](../README.md#roteiro),
  fase 15; README.md:12840-12842) —, e escolher a próxima tarefa dentro
  do roteiro é do coordenador
  ([5.1](../CLAUDE.md#51-o-que-o-coordenador-decide-sozinho),
  [5.2](../CLAUDE.md#52-a-continuidade)). As decisões do marco — a DH-1, a
  DH-2 e a DH-3 — continuam do dono: a [R15-HANDOFF](#r15-handoff).
- **O estado.** Decidido pelo roteiro.

### SDK-CANAL

**O canal sem nome** — a **DC-1′** do relatório da continuidade: o resto
do R6 do DN-3, a tomada dos nomes do laço.

- **O problema.** O `Laco::novo` tenta 16 nomes previsíveis
  (`laco-<id>`, `laco-<id>-1`…); quem os tomar todos — 8 processos de uma
  sessão de operador, com 2 canais cada — impede o laço daquele processo.
  `escutar` não reserva nome nem passa pelo gate: a mesma raiz dos nomes
  `terminal` e `janelas` da [DT-1](#dt-1) ([SDK, Limites
  conhecidos](SDK.md#limites-conhecidos)).
- **O que se faz.** A recomendação do relatório: **opcional; deixar
  documentado até um consumidor pedir.** Quando vier, o canal sem nome — o
  kernel dá a chave, sem um nome que outro tome — é crescimento do
  contrato v2, que o DS-2 faz pela lista conferida, e não muda quem decide
  nem o que se autoriza. A reserva dos nomes da DT-1 é outra coisa, e não
  depende dele.
- **O estado.** Documentado, até um consumidor pedir.

### R12-IC-NOS

**Os nós da rede principal pela árvore de estado** ([ICP, O que fica de
fora](ICP.md#o-que-fica-de-fora)).

- **O problema.** `icp-api.io` é servido por nós que giram — quatro
  endereços em pouco mais de uma hora. A política enumera os IPv4 que o
  pré-voo viu; quando a máquina recebe outro, o gate recusa, e a fumaça
  real falha fechada. O ICP diz que descobrir os nós pela árvore de estado
  (`api_boundary_nodes`) "seria uma decisão nova".
- **O que se faz.** A (b), **(minha)**: o programa descobre os nós pela
  árvore de estado, e o administrador os escreve na política pelo
  `policy.write`, com prova — a ferramenta muda; a política, o gate e a
  fonte da decisão, não.
- **O que não se propõe.** A (c), **(minha)**: a política aceitar os
  destinos que a raiz do IC certifica — uma fonte nova de destino, que
  esbarra na Policy como fonte da decisão: [C].
- **O estado.** No roteiro da fase 12, quando houver um consumidor.

### CERT-B

**A gestão das âncoras, conferida** — a parte [B] da
[R12-CERT](#r12-cert).

- **O problema.** As âncoras têm gestão — a da imagem —, mas o que ela
  garante não estava todo escrito nem testado: as recusas da fixação das
  raízes públicas não tinham teste; a raiz vencida valia, sem texto nem
  teste; o `serverAuth` que o [ICP](ICP.md#o-tls-público-icp-4a) promete e
  as restrições de base não tinham caso; o arquivo de âncoras com um bloco
  quebrado ao lado de uma raiz boa não tinha caso, e o bloco de outro tipo
  — uma chave — era pulado calado; e o `gestor` lia as âncoras de qualquer
  caminho absoluto que o pedido dissesse, também do armazém compartilhado,
  onde outra pessoa grava — o módulo, o pedido o prende pelo SHA-256; as
  âncoras, nada.
- **O que se faz.** A CERT-B1: o `gestor` só com âncoras de `/dados/tls`,
  na forma normal, e o resto recusado com a linha (`web3::icp::gestor`); a
  CERT-B2: a raiz vencida presa por um caso; a CERT-B3: as recusas da
  fixação, pela `publicas_de` do `xtask`; a CERT-B4 e a CERT-B4b: as
  âncoras que se leem pela metade e as com um bloco de outro tipo,
  recusadas inteiras (`tls::Ancoras::de_pem`); a CERT-B5: os usos da
  folha, as restrições de base e as de nome, presos por casos; e a
  CERT-B6: o texto — o README, o ICP, o SEGURANCA, o OPERACAO, o SDK, o
  roteiro e este dossiê. O kernel, a política, o gate e as permissões não
  mudam, e nenhuma raiz entra.
- **O estado.** Feito, no lote CERT-B. As mutações da análise, e três que
  o lote acrescentou à CERT-B1 — o diretório sem a barra que só deixa
  passar os vizinhos, o nome `.` e o vazio —, uma de cada vez e
  restauradas, reprovam pelo caso novo: as sete da CERT-B1, em
  `web3::icp::gestor`; as três da CERT-B3, no `xtask`; as duas da CERT-B4
  e a da CERT-B4b, no `tls` — e, sem o caso novo, as da CERT-B3, as da
  CERT-B4 e a da CERT-B4b passavam pelos outros testes que rodaram —; e a
  do braço geral de `Falha::do_rustls`, também pelos casos da CERT-B5. A
  CERT-B2 e a CERT-B5 prendem o `webpki`, e não têm mutação no Duke. O
  `gestor` ficou com 987 048 bytes no x86 (94,1% do teto) e passou de
  856 592 a 860 688 no ARM ([ICP, O gestor de
  canisters](ICP.md#o-gestor-de-canisters-uso-real), *As medidas*); os
  oito casos da suíte que o lançam — com o `bancada.pem`, pelo
  `Ancoras::de_pem` novo —, e mais dois que leem as âncoras da imagem por
  ele — o `publicas.pem`, no da rede principal, e o `bancada.pem` das três
  raízes, no do `cifrado` —, passaram nas duas arquiteturas, em depuração.
  Na rodada 12, o adversário não achou caminho, texto PEM nem raiz que
  passasse; o que achou — os cabeçalhos do RFC 1421 na fixação, o texto
  que cita a abertura fora de um bloco, o pedido em andamento de antes e o
  disco da fumaça chamado de imagem de produção — entrou: com casos e
  texto, e o do disco da fumaça, só no texto.
- **O que fica.** O teto de 16 KiB das âncoras do programa, sem caso —
  ele protege a memória, e não a confiança. E o que o lote não dizia: o
  pedido em andamento de antes, com `ancoras` fora de `/dados/tls`, não se
  retoma — repetido, é recusado; outro texto que muda alguma coisa,
  bloqueado por ele —, e a saída está no [ICP](ICP.md#o-gestor-de-canisters-uso-real)
  (*As proteções*). E, desde o lote HIGIENE-2, o limite da conferência das
  âncoras dos programas, que lê o texto — e, desde o lote HIGIENE-3, o que
  ela promete: uma guarda contra o engano nos programas do produto, e não
  contra o código escrito para se esconder dela. A regra vale em execução
  para o que passa pelo `tls::ancoras` (`TLS_ANCHORS_OUTSIDE_IMAGE`; no
  `gestor`, `failed_anchors`): a constante lida que uma macro de outro
  pacote definisse, ou a chamada que ela montasse, ela cobre; um
  `Ancoras::de_pem` — público no pacote `tls` — chamado por fora dele numa
  forma que a leitura do texto não alcança — escrito para se esconder dela
  —, por um programa, ou por uma macro de um pacote de fora do
  repositório, e o que o `unsafe` montasse na memória, nem a leitura nem a
  regra veem. O limite de verdade é o do processo: o que um programa lê, o
  gate decide.
- **Feito depois, no lote HIGIENE-1.** O resto do que ficava:
  - a CERT-B7: o `registro.txt` do operador diz cada arquivo do pacote do
    slot, lido da imagem conferida — `pacote dados/tls/publicas.pem
    <sha256>`, a rede do IC e os programas ([OPERACAO, A imagem de
    produção](OPERACAO.md#a-imagem-de-produção)); a proveniência do build
    (`target/proveniencia`) não o leva: pôr o pacote nela mudaria a lista
    do 4.4 do `CLAUDE.md`;
  - o caso da suíte do desfecho `failed_anchors` do `gestor` (`icp: o
    gestor sem as ancoras do pedido nao vai ao ic`): o pedido com `ancoras
    /dados/tls/nao-existe.pem` para nas âncoras, recusado, sem nada na rede,
    sem assinatura e sem mudar o registro da titular;
  - e a conferência que prende que o `gestor` é o único programa em que o
    pedido diz o arquivo (a I3 do adversário da rodada 12): o `cargo xtask
    invariantes` recusa, com o arquivo e a linha, o programa que lê as
    âncoras de outro lugar que um arquivo de `/dados/tls` escrito nele — nas
    formas que a leitura do texto via; o adversário da rodada 14 achou as
    que ela não via —, e confere a exceção do `gestor` no leitor do pedido
    dele ([ICP, O TLS público](ICP.md#o-tls-público-icp-4a)).
- **Feito depois, no lote HIGIENE-2.** O que o adversário da rodada 14
  achou na conferência do lote HIGIENE-1, [B]:
  - a regra também em execução: o `tls::ancoras` da biblioteca dos
    programas recusa, antes de qualquer `fs.read`, o caminho que não é um
    arquivo direto de `/dados/tls` (`TLS_ANCHORS_OUTSIDE_IMAGE`), pela regra
    do leitor do pedido do `gestor` — uma só, no pacote `web3`, que a
    conferência do `xtask` também usa —, e a conferência prende a guarda
    dele (a A1, em execução);
  - a exceção do `gestor` só para o pedido que o leitor devolveu, sem
    mudança até a leitura (a A1, no texto), e as fugas da leitura do texto
    nas fontes dos programas — o shebang, o `include!`, o recurso
    instável, o caractere fora do ASCII no código, a palavra `ancoras`
    numa macro que não é de formatação, o método `ancoras` e a constante
    definida noutra fonte (as M1 a M7) —, sem recusar o que um programa
    comum escreve: o número de raízes e o caminho no log, numa macro de
    formatação (o B1); e o alvo dos programas com o `path` de outro
    arquivo, pelo grafo do cargo (a M8);
  - o leitor que as conferências compartilham tira o shebang como o `rustc`
    (a I1), e o `Ancoras` do pacote `tls` só se monta pelo `de_pem` (a I4);
  - e, fora das âncoras: a guarda dos temporários dos testes recusa o nome
    com barra e não segue um link (a B3), e o `registro.txt` recusa o
    caminho da imagem com uma quebra de linha ou outro controle (a I2).
- **Feito depois, no lote HIGIENE-3.** O que o adversário e o revisor da
  rodada 15 acharam no lote HIGIENE-2, [B]:
  - o que a conferência promete, escrito (o H-E1 do revisor e o B1 do
    adversário): uma guarda contra o engano nos programas do produto, e não
    contra o código escrito para se esconder dela; a guarda em execução vale
    para o que passa pelo `tls::ancoras`; o limite de verdade é o do
    processo — neste dossiê, no README, no ICP, no SEGURANCA, na mensagem
    do `invariantes`, no doc de `ancoras_dos_programas` e no do
    `tls::ancoras`;
  - a leitura como a do `rustc`: o sufixo de um literal (o F1) e o
    frontmatter (o F2), no leitor que as conferências compartilham — na
    árvore de verdade, ele lê cada fonte como antes —, e todo alvo dos
    programas da edição 2024 (o F5);
  - o nome de uma macro dado por um fragmento (o F3: o `macro_rules! $n` e
    o `use x as $n;`), o `pedido` do `gestor` ligado de novo por uma macro
    (o F4) e a raiz de outro programa trazida como módulo, recusados; e a
    variável `ancoras` num `matches!` e num `vec!`, aceita (o B2);
  - os pacotes do repositório de que os programas dependem — a lista,
    conferida pelo grafo do cargo — sem chamar o `Ancoras::de_pem`, sem
    macro exportada, recurso instável nem outro arquivo, cada um com a
    biblioteca no `src/lib.rs`, da edição 2024 e sem `build.rs`, e os
    outros pacotes do grafo só do crates.io, travados pelo `Cargo.lock` (o
    H-E1); e nenhum outro verificador nem outra configuração das raízes do
    TLS, também neles (o F6);
  - e, fora das âncoras: o `registro.txt` recusa o caminho da imagem com
    um caractere de direção do Unicode, que mostraria a linha noutra
    ordem.
- **Feito depois, no lote HIGIENE-4.** O que o adversário e o revisor da
  rodada 16 acharam no lote HIGIENE-3, [B] — só o `xtask` e o texto; nada
  no kernel, na política, no gate, na identidade, na persistência nem na
  auditoria:
  - o `Ancoras` com o campo privado, e nada que o mude depois do `de_pem`
    (a M5): a conferência dos construtores recusa um `pub` nos campos da
    definição — a tupla, a tupla com o tipo entre parênteses, as chaves; o
    `pub(crate)` passa — e, no `tls`, o `&mut` do `Ancoras`, também por um
    caminho, e o `&mut self`, o `mut self` e o `&mut Self` de um `impl
    Ancoras`. Com o campo privado, é o `rustc` que recusa o
    `tls::Ancoras(…)` e o `ancoras.0` fora do pacote — a raiz lida do
    armazém ao lado das da imagem, que o `invariantes` não via, deixa de
    compilar —, e nenhum método que acrescente uma raiz depois do `de_pem`
    passa. Fica de fora, escrito, o código escrito para se esconder dentro
    do pacote `tls`, que é o guardado;
  - a biblioteca de cada pacote do repositório de que o kernel depende em
    `src/lib.rs`, e não em qualquer arquivo sob o `src/` (a M1): um `[lib]
    path = "src/lib.txt"` levava uma biblioteca inteira, com uma macro
    exportada, para um arquivo que as guardas não leem;
  - os falsos positivos da manutenção normal, fechados: o comentário e o
    texto que citam a API do `rustls` não são um atalho (a M2); nos
    pacotes de que os programas dependem, os idiomas comuns de macro — o
    `#[$doc:meta]` que repassa o doc de cada item, o `mod $nome { … }` com
    corpo — passam, e o `include!`, o `#[path]` e o `mod` sem corpo numa
    macro continuam recusados (a M3); o `de_pem` de outra coisa passa nos
    pacotes que não nomeiam o `Ancoras`, e o outro nome dele — `as`,
    `type` — é recusado neles (a M4); a captura precisa `use<>` não é um
    item `use` (a B1);
  - as conferências que ficavam sem caso: o `--locked` do grafo (a B2), a
    configuração legítima contada por ocorrência, e não por linha (o
    H3-P2), e a chamada do grafo dos programas pelo `invariantes`, com a
    lista dos dois alvos (o H3-P11); e o `[patch]` e o `[replace]` no
    `programas/Cargo.toml`, recusados (o B4);
  - o texto: os erros de fato do revisor — o sufixo de um literal, que a
    leitura come, e não recusa; o que fica de fora do `Ancoras::de_pem`,
    que é a chamada escondida da leitura, e não toda chamada de propósito;
    o caractere fora do ASCII no código, neste dossiê — e as melhorias de
    precisão (os caracteres de direção do Unicode, quem achou o quê, o
    grafo dos dois alvos);
  - e a linha HIGIENE se encerra aqui (6.2 do `CLAUDE.md`): as rodadas 14
    e 15 acharam formas escritas de propósito, e a 16, falsos positivos da
    manutenção normal e dois fechos de visibilidade, nenhum alto. O que a
    conferência promete está escrito; o limite de verdade é o do processo.

## As fechadas que não se reabrem

O que é CLOSED e toca nestes assuntos. Nenhuma entrada deste dossiê as
propõe de novo; quando uma esbarra numa delas, a fechada é restrição.

- **As invariantes** ([1.7](../CLAUDE.md#17-as-invariantes-permanentes)):
  nenhuma ABI do Linux; a Pessoa como identidade durável; a autoridade
  carregada pelo processo; o processo como endpoint; system/root como
  autoridade máxima, sem curinga; as permissões enumeradas, sem
  `ALLOW(*)`; um Gate, uma cadeia de autorização, nenhuma autorização
  paralela, e toda operação passa pelo Gate; a Policy como fonte da
  decisão; a auditoria e a proveniência; a Fabric, os fluxos e os avisos
  nunca como autoridade; o Noise nunca no lugar da autorização; a
  identidade própria de cada dispositivo, nunca clonada nem migrada; a
  custódia das chaves, nenhuma exportada.
- **B1 a B5** ([OPERACAO, grupo
  B](OPERACAO.md#o-que-o-duke-ainda-não-faz-grupo-b)): a atualização A/B,
  com a chave de quem publica, o quórum e o anti-rollback no TPM (B1); a
  identidade que nasce no primeiro boot, selada neste TPM (B2); o botão de
  energia pelo fluxo que o usuário fixou em 28/10 — o evento de hardware
  não é autoridade (B3); a troca da própria senha, provando a atual (B4); a
  cópia só dos dados, sem o estado de autoridade (B5).
- **O ICP-5**: a semente selada no TPM, e a custódia do kernel.
- **D1 a D10 e o Estágio 1** ([ENLACE](ENLACE.md#as-decisões)) — entre
  elas: a identidade do dispositivo é a chave do Duke, sem PKI (D2); a
  autoridade composta no destino (D4); sem armazenamento-e-envio (D5); a
  revogação local, sem propagação (D6); o endereço como configuração, sem
  descoberta (D7). E a porta própria do enlace, a 7071.
- **DN-1 (opção A) e D8** ([PAREAMENTO](PAREAMENTO.md#a-decisão-dn-1-opção-a)).
- **DN-2, com DF-1 a DF-6** ([FLUXOS](FLUXOS.md#as-decisões-df-1-a-df-6)).
- **DN-3, com DS-1 e DS-2** ([SDK](SDK.md#o-contrato-v2-ds-2)): o aviso só
  sinaliza; o contrato só cresce dentro da versão, crescer é decisão
  revisada, um nome nunca muda de sentido, e remover é só numa versão
  maior; a forma binária do programa — o ELF dos dois alvos — também é
  contrato.
- **A C1** (11/11/2026,
  [PERSISTENCIA](PERSISTENCIA.md#os-leitores-e-o-anexar-a-trava-do-gate-sem-o-alocador)):
  o elo BLAKE2s da auditoria fica com a trava — sem protocolo otimista, sem
  lotes, sem árvore de Merkle. Volta a ser considerada só se uma medida
  mostrar o elo como gargalo relevante.
- **A 14.1** (alternativa A, 7/11/2026) **e a alternativa 1 do A1**
  (8/11/2026) ([Coordenação](../README.md#coordenação)): a cota conta os
  zumbis e os mortos até o recolhimento. Que só o coletor recolhe é o que
  está feito, e não uma decisão: as alternativas não adotadas do A1
  ficaram registradas, "nenhuma descartada" (README.md:5236-5246) — a (2),
  as vagas reservadas aos fios do kernel, também uma das três da 14.1
  (README.md:8743-8746), segue aberta na [COTA-SOMA](#cota-soma); a (3) é
  uma mitigação [B]; a (4), investigada, não entrou.
- **O grupo C** ([OPERACAO](OPERACAO.md#o-que-fica-de-fora-de-propósito-grupo-c)):
  o watchdog e o reinício automático depois de um pânico — o post-mortem é
  decisão fechada —; a ACPI no ARM, as placas ARM físicas, o AHCI e o
  SATA, o USB de armazenamento e as placas de rede além da 82574L; as
  pontes PCI que o firmware não numerou; o IPv6; a ABI do Linux; e, do
  IC, a delegação, as chaves de sessão, outra identidade ou Principal, o
  mTLS, o HTTP/3, o QUIC, a EVM e o SDK — "nada disso tem uma necessidade
  demonstrada". O roteiro (fase 12, Web3) ainda põe as delegações entre os
  incrementos "que pedem, cada um, uma decisão nova", e o
  [ICP](ICP.md#o-que-não-existe-ainda) entre o que é "uma decisão nova
  quando vier"; o grupo C as deixa de fora de propósito. Este dossiê segue
  o grupo C.
- **As decisões consolidadas do tecido de segurança**
  ([SEGURANCA](SEGURANCA.md#as-decisões-consolidadas)): o DNS, o TLS e o
  HTTP são programas, e o gate decide o destino; o certificado prova um
  nome ao programa e não autoriza nada; o NSF recomenda a revogação, e
  quem tem a prova a executa.
- **R1 a R6 da persistência**
  ([R1](PERSISTENCIA.md#r1-a-revogação-é-uma-lápide-permanente),
  [R6](PERSISTENCIA.md#r6-restauração-de-um-estado-anterior)): a revogação
  é uma lápide permanente, e não existe desrevogar; a âncora recusa um
  estado anterior.
- **As decididas pela medida**, que só reabrem com uma medida nova: o gate
  sem cache ([README](../README.md#o-gate-sem-cache)).

### As decididas em 30/11/2026

Em 30 de novembro de 2026 o dono do projeto aprovou, de uma vez, as decisões
abaixo, observadas as condições que cada uma traz. **As condições são
requisitos de aceitação**, e não pedidos de aprovação a cada etapa: o
desenvolvimento segue sem autorização intermediária para o que é [A] e [B],
e uma mudança [C] que a implementação ainda descobrir volta ao dono,
isolada, sem parar o resto (5.4).

Valem as ordens gerais dele: executar as frentes aprovadas em conjunto, por
risco, prioridade e dependência, em paralelo só o que é independente; a
prioridade é da DT-1 (prioridade crítica de segurança), da COTA-SOMA, da
AUD-CAMPO e das exposições reais; uma linha oficial só; o roteiro e o dossiê
atualizados; a política de eficiência vale. E o que não muda: as decisões
fechadas e as invariantes — nenhuma autoridade paralela, nenhum contorno do
Gate ou da Policy, nenhuma identidade transferida ou clonada, nenhuma chave
exportada, nenhuma mudança nas garantias de persistência, nenhuma raiz de
confiança nova sem autorização, nenhum teste enfraquecido; testes de
unidade, de integração, de concorrência, adversariais, mutações, as duas
arquiteturas e a CI.

#### M-EXEC (fechada)
**O `exec` e a malha do processo (DE-1, com a F6).** Decidida em 30/11/2026.
- **Decidido.** o `exec` encerra os endpoints, as entregas pendentes e os
  fluxos associados à imagem anterior — a mesma coisa que o fim do processo
  —, e zera as janelas de nonces; a imagem nova não alcança o que a anterior
  mandou. Dentro da v2: muda o comportamento, e nenhum nome do contrato.
- **A alternativa.** (a). Não foram adotadas a (b), mudar a identidade dos
  endpoints para a da imagem nova, e a (c), manter como está, documentado.
- **As condições do dono — requisitos de aceitação.**
  - Preservar a correção da identidade e da proveniência.
  - Validar a concorrência, a revogação, as entregas pendentes, a
    reutilização de identificadores e as transições entre imagens.
- **O registro.** A proposta completa, com as evidências, está em
  [M-EXEC](#m-exec).
- **O estado.** Feito, no lote M-EXEC.
  - **Um caminho só.** O fim de um canal da malha
    (`malha::encerrar_o_canal`) serve à morte (`malha::canal_acabou`) e à
    troca (`malha::imagem_trocada`, chamada por `trocar_a_imagem`, logo
    depois do ponto sem volta e antes de a imagem nova rodar), na mesma
    ordem: as designações e os avisos na fila (o DS-1, antes do resto); os
    pedidos a outros dispositivos (`enlace::canal_acabou`, sem mudança); os
    fluxos de que o processo é ponta (`o processo acabou`, `o programa
    mudou`); o que ele ainda alcançava dos outros fluxos, largado
    (`fluxo::largar_do_processo`, a F6); a janela de nonces; o que ele
    mandou, largado (`Malha::largar_as_mandadas`); os endpoints fechados e o
    que esperava neles anulado, cada um gravado com o motivo — "fechado: o
    processo que o abriu trocou de imagem", "anulada: o processo do endpoint
    trocou de imagem" na troca. Nenhum mecanismo novo de encerramento.
  - **A marca da troca.** A entrega e a lápide guardam se o canal ainda as
    alcança (`largada`); a ponta de fluxo e a lápide dele, se o processo
    ainda é ela (`largou`). O `fabric.status`, o `fabric.cancel` e o
    `stream.status` da imagem nova respondem ao que a anterior mandou como
    ao que não existe — também na troca para o mesmo programa, que o
    programa não separaria —, e o que ela mandou segue para o destino com o
    programa que o mandou: a proveniência não muda. As largadas **contam**
    na cota de entregas do canal até saírem (o B1, em "Feito depois, no
    lote M-EXEC-2", abaixo); as pontas de fluxo largadas não contam na cota
    do processo: a imagem nova tem as dela.
  - **A ordem.** O dono de endpoint toma a ordem das gravações na troca,
    sem esperar, como quem é ponta de fluxo: o fecho de um endpoint acaba
    os pedidos de fluxo que esperavam nele, e isso se grava (o DN-2). A
    premissa — ninguém o faz dono de endpoint no meio da chamada — é a da
    ponta, conferida na suíte. O caso `fluxo: a troca de imagem sem fluxo
    nao espera a ordem` passou a retirar o endpoint do `fluxos` antes.
  - **A identidade.** O fio, a autoridade e o titular do processo não
    mudam; o Gate, a Policy e o manifesto decidem cada pedido da imagem
    nova, como antes. A F4 (a decisão de novo no ponto sem volta) já estava
    feita, no `869dc08`, e continua.
  - **Os testes.** Na `politica`, `a_troca_de_imagem_larga_o_que_o_canal_mandou`,
    `as_largadas_contam_na_cota_do_canal_ate_sairem` e
    `a_troca_repetida_nao_ocupa_a_malha_dos_outros` (a primeira versão
    dizia o contrário: ver o B1),
    `a_troca_de_imagem_larga_os_fluxos_da_anterior` e
    `a_ponta_largada_nao_conta_na_cota_do_processo`. Na suíte, os casos
    `exec:` — a troca para o mesmo programa duas vezes seguidas e para outro
    (o `fluxos` ganhou as trocas para si e para o `impostor`), o fim do
    processo como controle, as entregas de outros núcleos durante a troca, a
    entrega e o pedido de fluxo no meio dela, a revogação no meio e depois,
    e o dono de endpoint com a ordem com outro fio.
  - **O que fica.** As mensagens (`mensagens::canal_acabou`) não são da
    malha, e a janela de nonces delas continua na troca, como antes: o
    remetente de uma mensagem é o titular, e não o programa. As conexões de
    rede do processo também continuam (a proposta já as deixava).
- **Feito depois, no lote M-EXEC-2.** O que o adversário da M-EXEC deixou
  sem correção ou sem teste, tudo [B] dentro da (a) aprovada.
  - **O M1 do adversário** (média; corrigido antes, no `ea128b3`). O pedido
    de fluxo que ainda esperava num endpoint da imagem anterior escapava da
    largada: a imagem nova, no mesmo fio, via a lápide dele no
    `stream.status` (`closed`, o motivo e a intenção) e ouvia o motivo do
    fim no `stream.close`, enquanto um id que nunca existiu dava
    `DENY_RESOURCE`. `Fluxos::largar_o_processo` marca o aceitante em
    qualquer estado, o pedido e a lápide dele herdam a marca, e
    `primeiro_pedido` e `aceitar` não dão à imagem nova o pedido do
    aceitante largado. Casos: `o_pedido_no_endpoint_da_anterior_nao_e_da_imagem_nova`
    e `a_imagem_nova_nao_aceita_o_pedido_da_anterior`, na `politica`;
    `exec: o pedido que esperava no endpoint da anterior`, na suíte.
  - **O B1 (baixo): a cota de entregas.** As largadas saíam de
    `VIVAS_POR_CANAL`, e um processo que trocasse de imagem três vezes,
    mandando a um auxiliar dele que não lê, ocupava as 128 entregas da
    malha: o `fabric.send` dos outros titulares ouvia `Cota` por até 10
    minutos, e o ciclo recomeçava. **Agora as largadas contam na cota do
    canal até saírem** — confirmadas, anuladas ou vencidas —: o processo, e
    não a imagem, responde pelo que ocupa a malha, e o teto de um processo
    vivo volta a ser o de antes da M-EXEC, 32. A entrega continua largada
    para o `fabric.status`, o `fabric.cancel` e a `intencao_mandada` — só a
    conta muda. **O custo:** a imagem nova ouve `Cota` (`DENY_POLICY`, "quem
    manda ja tem 32 entregas vivas") enquanto as largadas da anterior não
    saem — até o prazo delas, 60 s por padrão e 10 min no máximo. É a
    escolha do coordenador, e nenhuma razão nova a desfez: o fio de um
    processo morto não volta, e a conta dele não pesa em ninguém. A outra
    forma — uma cota de entregas por titular, como a dos fluxos — não foi
    implementada: seria um teto novo, e não a volta ao de antes. Casos:
    `as_largadas_contam_na_cota_do_canal_ate_sairem` e
    `a_troca_repetida_nao_ocupa_a_malha_dos_outros` (a malha não passa de
    32 depois de três trocas, o outro titular ainda manda), e, na suíte,
    `exec: as largadas contam na cota do canal`, com a mutação que as tira
    da conta de volta.
  - **A lacuna do enlace.** Nenhum caso `exec:` passava pelo enlace: uma
    mutação que pulasse `enlace::canal_acabou` só na troca sobrevivia. O
    caso `exec: o enlace da imagem anterior`: o `fluxos` (que tem
    `fabric.remote` no manifesto) manda um `fabric.send` ao par de teste,
    que responde e deixa a entrega lembrada; um segundo vai a caminho e um
    terceiro espera na fila; o processo troca de imagem. Depois da troca, a
    tabela do enlace não tem pedido dele, quem esperava acorda, o
    `fabric.status` da nova sobre a entrega remota da anterior é
    `DENY_RESOURCE` (como sobre um id que nunca existiu), a resposta tardia
    do par ao pedido que ia a caminho não cria nem satisfaz nada, e o
    reenvio do segundo com o mesmo nonce é um pedido novo — o nonce seguinte
    do enlace, e o corpo dele —, e não o da anterior nem o terceiro.
  - **I2: as mensagens não zeram na troca.** A janela de nonces das
    mensagens (`mensagens::canal_acabou`) não sai, como já estava dito em
    "O que fica": a mensagem é do titular, e não da imagem. Sem alcance
    novo; o efeito é que um programa que recomeça os nonces depois de
    trocar de imagem ouve `DENY_REPLAY` — inclusive ao trocar para si mesmo.
    Decisão do lote: **não mudar**, e documentar (é o que o implementador
    recomendou). "Zera as janelas" da M-EXEC é lido como as da malha e do
    enlace.
  - **Os riscos residuais, I1 a I5** (informativos do adversário; nenhum
    muda a decisão, nenhum dá autoridade):
    - **I1.** As lápides são globais e FIFO (32 nos fluxos, 64 na malha):
      um titular empurra para fora a lápide de outro abrindo e acabando
      fluxos, ou mandando e deixando sair entregas, e a vítima ouve
      `NaoExiste` onde ouviria `Encerrado`. Anterior à M-EXEC; a troca só
      acrescenta lápides que a ponta largada nunca consome, como a morte.
      Se valer, a conta das lápides por titular ([B]).
    - **I2.** Ver acima.
    - **I3.** O exec adiado do dono de endpoint não tem teto de voltas sob
      contenção sustentada da ordem das gravações: cada volta perdida no
      ponto sem volta grava a decisão e a execução "adiada". Nada espera no
      handler, e nada prende para sempre.
    - **I4.** As conexões de rede atravessam a troca, sem desvio do gate: a
      imagem nova herda os bytes não lidos e a sessão.
    - **I5.** Os pedidos ao enlace somem na troca sem registro, como na
      morte: a auditoria tem "na fila do enlace: pedido N" e mais nada desse
      pedido. Anterior à M-EXEC (o mesmo `enlace::canal_acabou`).

#### DT-1 (fechada)
**O caminho seguro da Pessoa: o Terminal, o servidor de janelas e o
teclado.** Decidida em 30/11/2026.
- **Decidido.** as cinco partes. Nomes reservados, 1(b): a reserva de
  `terminal` e `janelas` é uma permissão enumerada, decidida pelo Gate. O
  controle do foco, 2(a)+2(b)+2(f): o foco muda pelo clique da Pessoa e para
  a janela que acaba de abrir, não sai de uma linha de credencial, e o foco
  na abertura é só de quem tem a permissão da 1(b). A sequência de atenção
  segura, 2(d). As linhas de credenciais, 3(a): são da Pessoa. Os rastros
  indiretos do teclado, 3(d)+3(c): a versão, o prazo e o `revision` só andam
  no Enter, e os contadores do `system.read` deixam de andar tecla a tecla.
  **Prioridade crítica de segurança.**
- **A alternativa.** as da recomendação do dossiê: 1(b), e não a 1(a), a
  regra do kernel fora do Gate; 2(a), 2(b) e 2(f); 2(d); 3(a), e não a 3(b);
  3(d) e 3(c).
- **As condições do dono — requisitos de aceitação.**
  - Preservar o Gate e a Policy como os mecanismos de autorização.
  - Impedir a captura de credenciais por processos não autorizados.
  - Garantir que a sequência de atenção segura não possa ser sintetizada por
    aplicações comuns nem por agentes remotos.
  - Impedir a sobreposição do console seguro por aplicações.
  - Validar a concorrência, as mudanças de foco, os eventos pendentes e o
    encerramento inesperado dos serviços.
  - Investigar os canais laterais do comprimento e do ritmo de digitação.
  - Documentar os riscos residuais, sem alegar uma proteção absoluta que não
    se demonstrou.
- **Feito, no sub-lote (a)** — a 1(b) e a 3(a).
  - **Os nomes, 1(b).** O `escutar` de `terminal` e de `janelas`
    (`eventos::NOMES_DO_SISTEMA`) é `system.listen`, uma permissão nova do
    vocabulário fechado — sensível, não administrativa, sem alcance, com o
    nome no recurso gravado —, decidida pelo gate na chamada de sistema
    (`usuario::escutar`), gravada permitida ou não, e recusada com
    `NEGADO`. A política a enumera só no `sistema`, nas duas embutidas e no
    exemplo de produção; o manifesto do `terminal` e o do `janelas` a
    declaram. Os outros nomes continuam do primeiro que os escuta. O
    pseudo-terminal continua pelo `terminal.attach`.
  - **As linhas de credencial, 3(a).** O `ui.claim` numa linha que pede o
    nome, uma senha ou um passo da cerimônia é recusado, de qualquer
    titular — `CONFLICT`, gravado pela coordenação —; a tecla da Pessoa numa
    dessas linhas solta antes o arrendamento de outro titular que esteja
    nela (`lease.invalidate`, "a linha pede uma credencial"); o `press` de
    um agente na caixa de fechar de um Terminal com alguém entrado, ou com
    a linha pedindo uma credencial, é recusado — `CONFLICT` — e gravado
    como a execução do `ui.act`; e também com a Pessoa digitando nele —
    algo na linha, ou o que ela digitou ainda a caminho do console: na fila
    do teclado para a janela, na do canal do Terminal ou no
    pseudo-terminal —, porque o `press` é conferido quando entra e o
    Terminal o atende depois do que ela digitou antes (o Enter do `login`
    a caminho fazia a linha pedir o nome antes de a janela fechar; achado
    do adversário do sub-lote). A tecla do Terminal é coordenada, e entra
    no histórico do teclado, onde o console dele a consome: a senha
    digitada adiantado na janela fica de fora, e a tecla que chegou antes
    de uma edição da árvore a caminho não é `CONFLICT` contra o
    arrendamento dela — sem ninguém entrado, passa como na linha livre;
    com a Pessoa entrada, a linha fica com ela, e as edições a caminho são
    recusadas no console.
  - **Os testes.** Os sete casos `caminho:` da suíte, com o programa
    `usurpador`; os casos do Terminal e do pareamento que mudaram com a
    3(a); e os da política no hospedeiro. Ver o README, [Consoles](../README.md#consoles)
    e [Coordenação](../README.md#coordenação).
  - **Os riscos residuais** — o que o sub-lote (a) não fecha, e não alega:
    - A 1(b) prende o nome à política e ao manifesto, e não à imagem (a
      1(a) não foi adotada): um programa que declare `system.listen` e que o
      `sistema` lance — da imagem, ou instalado com o selo de um editor em
      que o papel dele confia — escuta um nome livre. Quem lança como o
      `sistema` é a serial, o boot e o servidor de janelas.
    - A decisão é no `escutar`. Um processo que escuta um nome do sistema e
      troca de imagem continua com o canal — o `exec` não fecha os canais;
      é a decisão pendente do `exec` e da malha do processo (README,
      Decisões pendentes). O Terminal e o servidor não trocam de imagem.
    - Uma janela que se passa pelo Terminal sem escutar nome nenhum, e o
      foco tomado, continuam até a 2(a), a 2(b), a 2(f) e a 2(d); o rastro
      da tecla (a versão, o prazo, o `revision`, os contadores), até a 3(c)
      e a 3(d).
    - A soltura pela credencial cobre a tecla da Pessoa: o arrendamento de
      um `ui.claim` que passou pela conferência com a linha ainda pedindo
      um comando fica até a tecla seguinte dela, ou até vencer — sem editar
      nem confirmar nada: a regra da linha da pessoa recusa o agente nela.
    - O `press` de um agente é conferido quando entra. O que a Pessoa
      digita depois dele, e o que o Terminal guarda para depois com o
      pseudo-terminal cheio, não o recusam — a tecla que ele leu do canal e
      ainda não escreveu conta como a caminho desde o adversário do
      sub-lote (b) —: a janela fecha, e o que ela digitar em seguida — uma
      senha adiantada — vai ao console físico, onde ecoa, aparece na linha
      que a árvore mostra e entra no histórico do teclado (o A4, a senha no
      lugar errado). Quem aperta a sequência antes (o sub-lote (c)) já
      digita no físico; quem não aperta, continua exposto.
    - O `press` recusado é só o de um agente: o de uma pessoa pela árvore —
      também a de outra sessão — fecha o Terminal, como antes. As recusas
      do `set_value`, do `cancel` e do `confirm` de um agente numa linha de
      credencial continuam no log, sem registro próprio na auditoria além
      da decisão do `ui.act`.
    - A precedência da tecla sobre as edições a caminho vale quando o
      arrendamento do campo é exatamente o que a sequência delas deixou;
      fora disso — outra mudança no meio, uma conta ainda não anotada —, a
      coordenação de sempre decide, e a tecla pode ser `CONFLICT`.
- **Feito, no sub-lote (b)** — a 2(a), a 2(b) e a 2(f): o controle do foco.
  - **Um motivo, uma vez (2a).** O pedido de foco de um processo
    (`controlar` com `FOCO`) só vale para a superfície que acaba de abrir —
    o primeiro pedido dela, sem um clique da Pessoa desde que nasceu — ou
    para o serviço que a barra chamou pela Pessoa, no primeiro pedido dele,
    sem um clique desde o aperto (`superficies::motivo_do_foco`). Gasta-se
    no pedido, dado o foco ou não. Sem motivo, `NEGADO`, sem decisão. O
    clique da Pessoa conta antes de trocar o foco, e a troca confere que
    ela não clicou depois do motivo: o pedido atrasado — também o que o
    gate decidia enquanto ela clicava — não desfaz o clique. Toda escrita do
    foco e do clique anda com uma versão (`superficies::TROCA`), e a troca
    do pedido só vale se nada escreveu desde a conferência: o foco que sai
    e **volta** à mesma janela no meio — o fio do pedido parado pelo tique
    — não passa pela conferência velha (achado no sub-lote pelo caso dos
    três núcleos, que falhava às vezes; corrigido, e com um caso que o
    provoca sempre).
  - **A permissão (2f).** Com um motivo, decide o gate: `system.listen`, a
    permissão da 1(b), gravada permitida ou não — `surface.focus`, com o
    motivo no recurso (`abertura` ou `barra`) —; a janela de outro
    principal, e a do sistema sem ela no manifesto, só ganham o foco pelo
    clique. O kernel sabe quem apertou a barra (a origem do `ui.act`): o
    botão ou a F3 da Pessoa dão ao serviço que ouvia o canal do pedido uma
    licença de foco; o `press` de um agente a tira, e o Terminal vem para a
    frente sem o foco. O Terminal que o servidor lança ganha o foco na
    abertura, pela permissão dele.
  - **A linha de credencial (2b).** Nenhum pedido de processo — nem o de
    devolver o foco — o tira do console que o tem enquanto a linha dele pede
    o nome, uma senha ou um passo da cerimônia, ou engole o resto de uma
    senha, ou enquanto o que a Pessoa digitou ainda está a caminho dele
    (`interpretador::segura_o_foco`): `OCUPADO`, antes do gate, e de novo
    junto da troca. O console é o físico, com o foco no kernel, ou o de um
    Terminal, com o foco na janela dele. O clique da Pessoa o tira; a janela
    que fecha, ou cujo dono morre, também — o foco não fica preso num
    console nem numa janela mortos.
  - **Os programas.** O Terminal, o servidor, o `formulario` e a
    `conversa` acendem a barra de título só com o foco dado; o Terminal e o
    `formulario` não saem mais quando o foco é recusado.
  - **Os testes.** Seis casos `caminho:` novos — a barra pela Pessoa e pelo
    agente, uma vez, com o clique e o `press` do agente no meio; a linha do
    nome no Terminal; a do nome e o `login` a caminho no físico; a janela de
    um agente e a do sistema sem a permissão; o Terminal e o servidor que
    caem com o foco; e o foco que sai e volta no meio do pedido, e três fios
    do kernel pedindo o foco contra o clique e contra a senha que a Pessoa
    digita —, e os casos do `formulario` e da `superficie`, que passam a dar
    o foco pelo clique e a esperar a recusa. Catorze mutações, uma de cada
    vez, todas reprovadas (no relatório do sub-lote). E quatro casos do
    adversário: o clique numa janela que fechou, a tecla na mão do
    Terminal, a digitada antes do clique e o Enter no meio do tratamento.
  - **Os riscos residuais** — o que o sub-lote (b) não fecha, e não alega:
    - A janela que se passa pelo Terminal ganha o foco pelo clique; e o que
      a Pessoa digita antes de a linha pedir a credencial vai a quem tem o
      foco. Fecha, para quem aperta a sequência, com a 2(d) (o sub-lote
      (c)); para quem não aperta, fica.
    - O `press` de um agente no "Sobre", com o servidor no ar e a janela
      fechada, ou no botão Terminal sem um Terminal no ar, faz o servidor
      abrir uma janela que ganha o foco na abertura, pela permissão do
      servidor — a menos que uma linha de credencial o segure. A Pessoa
      digitando um comando no físico continua no "Sobre"; no Terminal novo,
      a linha de comando dele — e a senha que ela digitar adiantada ali
      aparece na linha que a árvore mostra a quem tem `ui.read`, como o
      agente que apertou o botão costuma ter: é captura por outro
      principal, pela árvore (o achado F do adversário do sub-lote (b); o
      texto anterior dizia o contrário), além do A4. Com o console por cima
      depois da sequência (o sub-lote (c)), nada ganha o foco ao abrir; sem
      ela, fica.
    - O botão Terminal sem um Terminal no ar não dá licença ao servidor (o
      Terminal novo ganha o foco pela abertura); o "Sobre" dá, e ela fica
      até o primeiro pedido do servidor, ou até um clique ou outro aperto
      da barra.
    - Uma superfície criada e guardada sem pedir o foco, por quem tem
      `system.listen`, pode pedi-lo depois, uma vez, se a Pessoa não clicou
      desde então — quem tem a permissão é o Terminal e o servidor.
    - O Enter que o console trata segura o foco, e a tecla na mão do
      Terminal também (os dois do adversário do sub-lote (b)). Ficam as
      passagens do próprio kernel — o Enter entre sair do pseudo-terminal e
      ser marcado, e a tecla da janela entre sair da fila das janelas e
      entrar no canal do Terminal: microssegundos com um pedido só,
      alargados por uma corrida de muitos fios —, e o que o Terminal guarda
      para depois com o pseudo-terminal cheio. Com o console por cima,
      nenhum pedido passa.
    - O clique da Pessoa tira o foco de uma linha de credencial — o clique é
      dela; a 2(b) segura o foco contra o pedido de um processo.
    - O Terminal que cai, ou que um administrador encerra, no meio de uma
      senha devolve o foco ao físico, e o resto do que a Pessoa digita vai
      à linha de comando dele: ecoa, entra no histórico e na árvore (o A4;
      o achado E do adversário do sub-lote (a)) — também o que ela digitou
      antes da queda e ainda estava na fila das janelas. A 2(b) não segura
      o foco num console que não existe mais. Quem aperta a sequência antes
      da senha já digita no físico (o sub-lote (c)); a regra de o físico
      engolir até o Enter não foi adotada (ver o sub-lote (c)).
    - A política gravada na raiz antes do sub-lote (a), sem
      `system.listen` no `sistema`, deixa o Terminal e o servidor sem os
      nomes e sem o foco na abertura — falha fechada —, e uma atualização
      A/B não a muda (a raiz fica fora dos slots). Ver
      [ATUALIZACAO](ATUALIZACAO.md#o-que-fica-de-fora). O que fazer é a
      [C] [POL-RAIZ](#pol-raiz), com o dono.
- **Feito, no sub-lote (c)** — a 2(d): a sequência de atenção segura.
  - **A tecla.** Ctrl+Alt+Del — o `ctrl` e o `alt` de qualquer lado, e o
    `delete` —, tratada em `teclado::evento`, antes do foco e de qualquer
    fila, nos três teclados: o PS/2 passa a traduzir três estendidas (o
    `ctrl` e o `alt` da direita e o `delete`, `0xE0 0x53`) para os números
    do `evdev`, que o `virtio-input` já entrega; o USB, os bits de `ctrl` e
    `alt` do byte dos modificadores e o *usage* do `delete`. Ela não vira
    caractere e não está em fila nenhuma: é um estado
    (`superficies::trazer_o_console`, na interrupção, como o clique fora
    das janelas) e um passo que a tarefa do interpretador completa
    (`interpretador::atender_a_atencao`). Nada que um programa, um agente
    ou um canal produza chega a `teclado::evento`. O `Esc` de um teclado a
    desfaz. Não é exigida antes de credencial nenhuma.
  - **O console por cima.** As camadas de processo deixam de ser compostas
    e de receber o ponteiro (`compositor::Entrada::na_composicao`): a tela
    mostra o console, a barra e o cursor, e nenhuma janela — opaca,
    transparente ou invisível — fica entre ele e a Pessoa, nem a que um
    processo move, traz para a frente ou deixa opaca depois. O foco vai ao
    kernel, quem o tinha é avisado, e fica: nenhuma escrita do foco numa
    janela vale — o pedido de processo é `OCUPADO` antes do gate
    (`superficies::segurado`), o clique não acha janela, e o que leu a
    janela antes da sequência não a escreve (`escrever_o_foco`) —; a
    sequência sobe a versão do foco, e a troca lida antes dela confere de
    novo. A janela arrastada perde o ponteiro. O `Esc` conta como um clique
    da Pessoa: o pedido e a janela de antes não ganham o foco depois. O
    console vem limpo, na interrupção (`interpretador::limpar`, o do botão
    Limpar), e a limpeza suja a tela inteira: a composição sai já, ou no
    tique seguinte, sem esperar a tarefa do console; e, enquanto ele está
    por cima, o que os processos escrevem no log (`log::DOS_PROCESSOS`) vai
    ao anel e à porta serial, e não à tela
    (`interpretador::por_cima_do_processo`) — os achados A1 a A3 do
    adversário do sub-lote (c).
  - **A linha do físico** (o achado B do adversário do sub-lote (a), a
    alternativa (b) dele). A sequência solta o arrendamento de outro na
    linha de comando do físico, gravado em nome dele (`lease.invalidate`,
    `coordenacao::SOLTO_PELA_ATENCAO`); enquanto o console está por cima, a
    tecla da Pessoa nessa linha o solta de novo, na mesma seção da tabela
    da edição (`coordenacao::editar_pela_pessoa`; o A4 do adversário do
    sub-lote (c)) — o agente que renova o `ui.claim`, mesmo em laço, não
    impede o `login` de quem apertou a sequência. Sem a sequência, a regra
    de sempre: a alternativa (a), que daria a linha de comando do físico à
    Pessoa também sem a sequência, é regra nova, e vai ao dono (o C2).
  - **Os eventos pendentes.** O que a Pessoa digitou antes da sequência vai
    aonde ela o digitou; o de depois, ao físico.
  - **Os testes.** Oito casos `caminho:` novos — os três teclados e o que
    não é a sequência; nenhum caminho de fora (`press`, `confirm`,
    `cancel`, `set_value`, `ui.claim`, o pseudo-terminal, um evento
    publicado, o caractere no console) que a produza ou desfaça; a janela
    quase invisível de um agente por cima do Terminal (o achado A do
    adversário do sub-lote (b)), que some, não recebe o clique, o soltar do
    botão nem a tecla; nada com o foco ao abrir; a sequência no meio do
    pedido e contra três núcleos; o `ui.claim` na linha do físico; as
    teclas a caminho; o Terminal e o servidor que caem com o console por
    cima. E quatro do adversário: a saída de um processo no console por
    cima e antes dele, as janelas fora da tela sem a tarefa do console, e
    o `ui.claim` renovado em laço noutro núcleo. As mutações, uma de cada
    vez, no relatório do sub-lote e no do adversário.
  - **Os riscos residuais** — o que o sub-lote (c) não fecha, e não alega:
    - **Quem não aperta a sequência.** Ela só protege quem a aperta antes
      de digitar: é um hábito. A janela que imita o Terminal, ou que o
      cobre quase invisível — `MOVER`, `FRENTE` e `OPACIDADE` não passam
      pelo gate, e o clique vai à camada de cima com opacidade maior que
      zero —, recebe o clique e a senha de quem não a apertou. Fechar isso
      sem a sequência é regra nova de composição ou de autorização: a
      proposta ao dono, no relatório do sub-lote.
    - **O `press` que abre uma janela, sem o console por cima**, e a queda
      do Terminal no meio da senha: como no sub-lote (b), para quem não
      apertou a sequência. O físico "engolir até o Enter" quando o foco cai
      de um console que pedia a credencial não foi adotado — regra nova no
      console físico, com o dono.
    - **A linha do físico com o console por cima.** A tecla da Pessoa
      solta o arrendamento de um agente; a edição dele pela árvore — o
      `set_value` entre as teclas dela — continua possível, e se vê no
      console. Fazê-la da Pessoa contra a árvore é regra nova da
      coordenação, com o dono.
    - **O que aparece nele.** Só o que o kernel escreve: a saída dos
      processos não chega à tela enquanto ele está por cima, e a sequência
      o limpa. As linhas do kernel continuam ecoadas, e o eco não filtra
      caracteres de controle: uma linha do kernel que um dia carregar um
      texto de processo sem o filtrar reabre o caminho. Os avisos de uma
      cerimônia de pareamento escritos acima da linha somem com a limpeza
      (a linha e o prompt dela ficam). Nenhum indicador fora do console diz
      que ele está por cima, além de as janelas sumirem.
    - **A sequência não é exigida**, e um teclado de verdade que não a
      entregue — um *firmware* que a intercepte, um emulador que a tome
      para si — a tira da Pessoa. A fumaça do kernel de produção a aperta
      pelo emulador, como a Pessoa (`sendkey ctrl-alt-delete` e `sendkey
      esc`, no lote CAD-FUMACA; ver o README, em Consoles): o log diz o
      console por cima — o foco é a palavra do kernel no log, não
      provada por uma tecla (ver o README, em Consoles) —, e o clique do
      mouse não alcança a janela. O lote fechou na CI 617 (`b2be576`):
      os quatro passos passaram nas oito fumaças — a de depuração, a
      `--release`, a `--teclado usb` e a `--video virtio`, nas duas
      arquiteturas. A fumaça prova a sequência no kernel de produção pelo
      teclado do emulador. Não prova o foco, a entrega das teclas, a
      síntese por software nem as teclas a caminho: isso é da suíte, que
      a aperta, além disso, pelos eventos de cada driver.
    - **A validação comportamental (SAS-VAL, 7/12/2026).** A sequência e
      o `Esc` foram validados por comportamento, e não por um registro
      declaratório do kernel, em três casos `caminho:` novos. (1) **A
      entrega:** com o console por cima, o texto que a Pessoa digita pelo
      **mesmo teclado** que apertou a sequência — o caminho comum, o
      `virtio-input`, o USB e, no x86, o 8042 — chega à linha do físico e
      executa; o histórico das teclas tem exatamente o que foi digitado.
      (2) **A ausência:** nenhum evento de tecla entra em canal nenhum, o
      pseudo-terminal e a linha do Terminal não mudam, a janela com o foco
      da Pessoa — o Terminal ou o formulário de um agente — não recebe
      nada, nem o `delete` da sequência nem o `Esc`; e, depois do `Esc`, até
      a Pessoa clicar, a tecla continua indo ao console. A conta é do
      kernel (`eventos::teclas_oferecidas_de_teste`, só em `modo-teste`:
      todo evento de tecla oferecido a um canal), sem espera de relógio.
      (3) **A síntese:** só `teclado::evento`, chamada pelos três drivers,
      aperta a sequência ou o `Esc`; o `ui.act` (`cancel`, `set_value`), o
      pseudo-terminal, um evento publicado num canal, o caractere de um
      console e o botão Limpar não o fazem, e nove mutações que os fazem
      apertá-la reprovam o caso `nao se sintetiza por fora`. (4) **Os
      pendentes:** a tecla digitada na janela vai a ela e a da fila do
      físico ao físico, na ordem, na sequência e no `Esc`; soltar depois da
      sequência uma tecla apertada antes não gera tecla nem prende
      modificador; a sequência apertada duas vezes, ou com o console já por
      cima, conta uma vez por aperto e não muda fila nem linha. **As
      mutações:** 50 reprovadas — as 17 do sub-lote (c), as 4 do
      adversário, 20 novas por regra e as 9 de síntese —; duas equivalentes
      sobrevivem, por escrito: o ramo do `delete` e o do `Esc` sem o
      `return`, que a tabela de caracteres já não traduz em texto. **O que
      fica:** o hardware real, um *firmware* ou um driver comprometido
      abaixo de `teclado::evento`, e quem não aperta a sequência; o laço de
      produção (`Proximo::poll`) não é exercido pela suíte; os canais
      `fabric.*`, `message.*`, `stream.*`, `net.*`, `fs.*` e `user.run` não
      levam a sequência pela estrutura — nenhum chama `teclado::evento` —,
      sem um caso próprio. Observado, sem regra nova: a repetição automática
      do `delete` do `virtio-input` reaperta a sequência (lido no código,
      inofensivo: cada aperto só traz o console por cima); o histórico
      (`keyboard.read`) recebe o que a Pessoa digita no console, por
      desenho; e uma tecla de função com o console por cima age na barra.
- **Feito, no sub-lote (d)** — a 3(d) e a 3(c): o rastro da tecla.
  - **A medida, antes do código.** A sonda `rastro:` da suíte lê tudo o que
    um processo de outro principal lê — os relatórios do `system.read` sem
    parâmetro, a árvore, a versão e o prazo do campo, o `revision` —
    antes e depois de cada tecla da senha, e em outros tantos intervalos
    parados. No código de antes, no Terminal (x86_64, 4 núcleos), cada
    tecla andava: o `scheduled` do Terminal em `threads.list` e
    `process.list` (+1), o do ocioso do núcleo que ele acorda (+1), a linha
    do aviso entre núcleos em `irq.stats` (+1) e a do teclado (as duas
    interrupções do aperto e do soltar), o total, as trocas de contexto
    (+2), as chamadas de sistema (+3), o `core_wakeups_sent` do
    `system.info` (+1) e as alocações do `heap.stats` (de 6 a 27 a mais
    que parado) — nada disso andava nos intervalos parados, menos o total
    e as alocações, que andavam menos; e, na troca da senha, com a Pessoa
    entrada, a versão do campo (+1) e o prazo do arrendamento dela (+8,7 s
    por tecla). No físico, o `revision` andava com cada tecla, também a da
    senha (o `ui::mudou` do fim da tecla). Não andavam: a árvore no
    Terminal (a linha secreta não ecoa nem se redesenha), o valor da linha
    (vazio), o `display.info` e a memória. O relatório do sub-lote tem os
    números.
  - **A 3(d).** Numa linha de credencial, a tecla da Pessoa só solta o
    arrendamento de outro: não arrenda a linha, não sobe a versão, não
    renova o prazo; o Enter sobe a versão uma vez, se a linha tinha algo e
    há quem digitou, na mesma seção da tabela que solta o de outro
    (`coordenacao::confirmar_a_credencial`); no login, sem ninguém
    entrado, nada sobe, como antes. A tecla do físico não anda o
    `revision` numa linha de credencial; o Enter anda. O eco do nome e do
    código do par muda o texto do console, e o `revision` anda com o
    texto: o nome e o código não são segredo, e aparecem na tela.
  - **A 3(c).** A opção "dobrá-los com a versão": enquanto algum console
    pede uma senha — o bit que já tira a tecla do histórico do teclado
    (`teclado::pedindo_alguma_senha`) —, os contadores que a medida achou
    ficam retidos (`kernel/src/rastro.rs`): cada um mostra o valor da
    última leitura de antes — desde o sub-lote (e), semeada no fim do boot
    —, conferido com a tabela na mão, e só volta a andar no Enter que tira
    a linha do modo secreto. Os relatórios dizem `"held": true` — menos o `system.info`, cujo
    `core_wakeups_sent` fica retido sem o campo. A escolha, pela
    medida: agregar por janela de tempo deixava o ritmo na resolução da
    janela e mudava, sempre, o que os casos e as bancadas leem; omitir
    tirava os contadores de todos, sempre, e as trocas, as chamadas e as
    alocações andam com a tecla misturadas ao resto. A retenção só vale
    com uma linha secreta: fora dela, os relatórios são os de antes, dados
    a quem eram — nada se restringiu ao `sistema`, nenhuma permissão nova.
  - **A pendência do histórico.** O texto depois de `senha ` numa linha de
    comando entrava no histórico tecla a tecla, antes de o Enter mostrar que
    a linha leva uma senha. O especialista a levantou como [C]; o
    coordenador a fez como [B] dentro da DT-1 aprovada — a condição do dono
    de impedir a captura de credenciais —, pela alternativa mais estreita,
    sem nada retroativo nem leitor novo: enquanto a linha de comando começa
    por `senha ` (a palavra e o espaço, conferidos no consumo de cada
    tecla), o que vem depois não entra no histórico, como a tecla de uma
    linha secreta — no físico e num Terminal; o `senha ` entra, e outra
    palavra que começa por `senha` não muda nada. Não foram adotadas gravar
    a linha no Enter (mudaria o momento de todo registro) nem apagar o que
    já se gravou (não alcança quem já leu). O caso `consoles: a senha junto
    do comando nao entra no historico`; as duas mutações (sem a conferência
    no físico, sem a no Terminal) o reprovam. O resto: a senha como
    argumento de outro comando (um nome digitado com a senha junto, por
    exemplo) entra como antes.
  - **Os testes.** Quatro casos `rastro:` — a sonda no físico e no
    Terminal, no login e na troca, com o Enter que anda a versão uma vez;
    fora da linha secreta, tudo como antes (a linha de comando arrenda e
    sobe a versão a cada tecla, a do nome espera o Enter e ecoa, os
    relatórios ao vivo); e três leitores em vários núcleos contra a linha
    que vira secreta, três vezes. E dois do adversário: a tabela da
    retenção, que não cresce com os fios que nascem e morrem na linha, e a
    linha de interrupção que a leitura cortada não perde. As mutações, uma de cada vez, no
    relatório do sub-lote.
  - **Os riscos residuais** — o que o sub-lote (d) não fecha, e não alega:
    - **O comprimento, no Enter.** O salto de cada contador no Enter soma
      tudo o que se acumulou durante a linha secreta. A linha do teclado,
      num sistema parado, dá o número de interrupções do teclado — o
      comprimento da senha, com as correções e as teclas de maiúscula —;
      as trocas, as chamadas e as alocações, uma estimativa dele. O ritmo,
      não. Esconder o comprimento pede tirar os contadores de todos, ou
      restringi-los — muda o que os relatórios prometem, ou a quem: com o
      dono.
    - **O tempo da linha.** Quando a linha secreta começa e acaba se vê —
      a retenção começa e acaba, a árvore mostra o prompt, a tela também —:
      a duração dela é uma estimativa do comprimento.
    - **O estado e o núcleo de cada fio.** Não são contadores, e são os de
      agora: uma leitura em laço de `threads.list` pode pegar o Terminal
      pronto ou rodando no meio do trabalho de uma tecla.
    - **A retenção é de todos.** Vale enquanto qualquer console pede uma
      senha: uma linha secreta esquecida aberta segura os contadores de
      todos os leitores até o Enter, o `Esc` ou o fechamento do console. É
      observabilidade, não autoridade: nada é permitido nem negado por ela.
    - **O tempo de CPU e das travas.** Cada tecla toma CPU — a
      interrupção, a tarefa do console, o Terminal — de quem roda no mesmo
      núcleo: um processo que mede o próprio tempo em laço vê os buracos.
      E noutro núcleo também (o I2 do adversário do sub-lote (d)): a tecla
      toma a trava do escalonador e a do heap, e um fio que cronometra a si
      mesmo, alocando ou cedendo em laço, vê a espera andar com o ritmo.
      Nenhum relatório o mostra; o relógio do processo, sim. Não medido.
    - **A senha digitada adiantado**, antes de a linha pedir a senha: o
      console ainda não sabe, e os contadores andam com ela.
    - **A linha que não é secreta.** O nome e o código do par ecoam: a tela
      e o texto do console mostram cada caractere, e o ritmo deles.
    - **Os relatórios fora da lista.** A medida cobriu os do `system.read`
      sem parâmetro e a árvore, num x86_64 e num aarch64 com quatro
      núcleos, com as teclas pelo caminho do teclado da suíte (sem a
      interrupção de verdade, que a sonda conta à mão). Um contador novo
      que ande com a tecla precisa entrar na retenção — a sonda o pega se
      estiver num relatório sem parâmetro.
    - **A senha junto de um comando, fora do histórico** (o A2 do
      adversário do sub-lote (d)). O texto depois de `senha ` numa linha
      de comando sai só do histórico do teclado, que é do `sistema`.
      Continua no eco do console (a tela, o `video.sample`), no valor da
      linha de comando que a árvore mostra — o `ui.read`, que o papel
      `observador` tem — e na versão da linha, que arrenda e sobe a cada
      tecla. A senha digitada depois de `login <nome> ` não tem nem a regra
      do histórico: entra nele, no eco, na árvore e na versão. Mascarar a árvore e o eco de
      uma linha de comando muda o que a árvore e a tela prometem mostrar: é
      uma decisão [C], levada ao dono, e não feita.
- **Feito, no sub-lote (e)** — o que o adversário do sub-lote (d) deixou
  (o A4, o A5 e o texto dos residuais).
  - **As contas do teclado, retidas (o A4).** O `keyboard.read`, que só o
    `sistema` tem, contava as teclas da senha ao vivo — `pressed`,
    `dropped`, `device_events` e `usb_reports` —: o histórico dele deixa a
    senha de fora de propósito, e a conta dava ao mesmo leitor o
    comprimento e o ritmo dela. Agora passam pelo mesmo
    `rastro::mostrado`, e o relatório diz `"held"`, como os outros. As
    bancadas que digitam uma senha a conferiam por essa conta, tecla a
    tecla, antes do Enter; agora conferem o **bloco secreto** inteiro —
    as linhas de senha seguidas, do Enter que o abre ao que o fecha —:
    quando a conta volta a andar, ela tem de ter subido exatamente todas
    as teclas dele, sem descarte, e o desfecho (o login, a troca) se
    confere na auditoria, como antes (`xtask/src/digitacao.rs`). Uma
    tecla perdida numa senha não se corrige mais antes do Enter: a bancada
    a vê pela conta do bloco e a dá como erro. O último Enter de um bloco
    que a máquina não sobrevive se confere pelo desfecho, no boot seguinte.
  - **A primeira leitura (o A5).** Um contador que ninguém tinha lido
    desde o boot, ou o `scheduled` de um fio que nasceu depois da última
    leitura da lista, se fixava na primeira leitura durante a linha, na
    hora que o leitor escolhesse: até um ponto da conta das teclas por
    relatório. Agora o fim do boot lê cada contador retido uma vez, antes
    de o primeiro console abrir (`agent::commands::semear_o_rastro`, pelos
    próprios relatórios, com o texto descartado: nada sai dali, e não é
    um pedido de ninguém), e o fio ou o processo que a lista ainda não
    mostrou aparece, durante a linha, com o valor do nascimento, zero
    (`rastro::mostrado_desde_o_nascimento`). A escolha, contra semear a
    cada abertura de um pseudo-terminal: o zero do nascimento fecha
    também o fio que não é de um Terminal e o que nasce durante a linha,
    sem ler a tabela inteira a cada abertura. Fica: um contador de um
    elemento que aparece durante a própria linha (um dispositivo, uma
    lista nova) se fixa na primeira leitura.
  - **Os testes.** `rastro: a primeira leitura na linha secreta nao
    mostra o de dentro dela` (refaz o boot: a tabela vazia e a
    semeadura; o total das interrupções e o `scheduled` de um fio nascido
    depois) e `rastro: o keyboard.read nao conta as teclas da senha`; os
    testes do hospedeiro da conta e do bloco da bancada; as mutações, uma
    de cada vez, no relatório do sub-lote.
- **O registro.** A proposta completa, com as evidências, está em
  [DT-1](#dt-1).

#### COTA-SOMA (fechada)
**A soma das cotas de processos e a cota por sessão.** Decidida em
30/11/2026.
- **Decidido.** as cotas por identidade, as reservas para o kernel e as
  reservas delimitadas para os serviços essenciais do sistema.
- **A alternativa.** (a)+(c)+(d). A (b), encerrar os processos com a sessão,
  e a (e), aceitar como está, não foram adotadas.
- **As condições do dono — requisitos de aceitação.**
  - As reservas são dimensionadas por medições reais.
  - Preservam a capacidade de administração e de recuperação sob saturação.
  - Não conferem autoridade adicional.
  - Não ficam disponíveis, sem critério, a qualquer processo do titular
    `sistema`.
  - São protegidas contra o abuso e o esgotamento.
  - Investigar, sem implementar uma arquitetura nova sem aprovação, a
    viabilidade futura de trocar a tabela fixa por uma estrutura escalável,
    com limites de memória.
- **O registro.** A proposta completa, com as evidências, está em
  [COTA-SOMA](#cota-soma).
- **O estado.** Feito, no lote COTA-SOMA.
  - **A medida, antes do código.** O caso `cota: a medida das vagas`, nas
    duas arquiteturas, com 1, 4, 8, 16 e 64 núcleos (8 no ARM, o teto do
    GICv2): na suíte, 95 − 4 − (núcleos − 1) vagas vazias depois do boot;
    fora dela, mais quatro fios do kernel e os dois processos do sistema
    (82 vazias com 4 núcleos, 22 com 64); o Terminal aberto pela barra toma
    2 vagas no pico. Os números estão em *A cota pela identidade e a reserva
    das vagas*, na [Coordenação](../README.md#coordenação).
  - **(a)** A cota é da identidade (`fios::IdentidadeDaCota`): o agente pela
    chave, a pessoa pelo identificador, o outro dispositivo pela relação, e
    quem não tem outra — o sistema, a serial, um serviço — pela autoridade,
    a divisão do dono no armazém. Resolvida no nascimento de um lançamento,
    fora da trava do escalonador, e herdada na bifurcação; a conta, sob a
    trava de sempre, na seção crítica que reserva a vaga. A linha
    `processos <papel> <n>` não mudou de gramática.
  - **(c)** 6 vagas só dos fios do kernel (`fios::RESERVA_DO_KERNEL`): a
    cerimônia, as sessões de fluxo que chegam e saem, um de diagnóstico.
  - **(d)** 4 vagas, acima delas, só do filho de um serviço essencial
    reconhecido (`fios::RESERVA_DOS_SERVICOS`, `fios::ServicoEssencial`):
    o servidor de janelas e o Terminal, pela identidade do programa que o
    kernel carregou — o nome do manifesto e o resumo que o próprio kernel
    guardou ao lançá-lo no boot, sem editor, com a autoridade do sistema.
    Outro processo do `sistema`, o mesmo nome com outro resumo e a imagem
    selada não a tomam; o serviço não toma a do kernel; o `xtask` protege
    quem guarda o resumo.
  - **As condições.** A reserva é vaga, e não permissão: nenhuma permissão
    nova, o `fork` e o `exec` pelo gate; a recusa é falta de vaga
    (`so restam as vagas reservadas da tabela de fios`). Sob saturação, o
    fio do kernel nasce, o Terminal abre, e o login, o `process.terminate`
    e o `system.reboot` não pedem vaga.
  - **Os casos** `cota:` e as mutações, uma por regra, cada uma reprovada
    por um caso (ver [As mutações da
    COTA-SOMA](../README.md#as-mutações-da-cota-soma)).
  - **Os riscos que ficam.** A soma de muitos titulares registrados, cada
    um dentro da cota, ainda enche as vagas de todos; com muitos núcleos as
    vagas de todos são poucas; a reserva dos serviços se gasta se o
    servidor de janelas bifurcar sem parar — fica a do kernel. E o processo
    de uma pessoa que saiu — o `logout`, o console que fecha, a sessão
    revogada — **não é encerrado**: continua na cota da pessoa (é o que
    fecha "uma cota nova a cada login"), mas o `process.terminate` e o
    `process.isolate` do sistema e do administrador dão `DENY_RESOURCE`
    ("processo sem papel"), porque o alcance é o papel da sessão que lançou,
    e a sessão acabou; a suspensão da pessoa também não o alcança. Ele fica
    até **sair sozinho ou até o reboot**. A entrega dizia "até sair ou ser
    encerrado": estava errado, e o adversário o mostrou (M1). A correção
    muda o alcance de uma decisão do gate e é uma **[C] pendente com o
    dono**, sem nada implementado — a recomendada é o alcance pelo papel de
    agora da pessoa guardada no fio, enumerado, sem curinga; as outras
    são encerrar os processos com a sessão (a (b) desta decisão, que o dono
    não escolheu) e o papel do nascimento guardado no fio.
  - **O lote COTA-2.** Depois, no lote COTA-2, fechou-se o que o adversário
    da COTA-SOMA achou, fora o M1 (a [C] acima): as reservas **separadas**
    (B1) — cada fio do kernel por demanda na tabela (`fios::criar_por_demanda_como`,
    `fios::criar_no_nucleo_por_demanda`: a cerimônia, as sessões e os
    fluxos do enlace, o travamento de diagnóstico) gasta uma das 6 do kernel
    e baixa as linhas dos outros por ele, até o teto de 6; passando de 6, o
    excedente come as vagas dos serviços, e só ele —, o servidor de janelas
    que diz `o terminal nao foi lancado` quando o neto não nasce (B2), o
    reconhecimento do serviço pela autoridade do sistema com caso e
    mutação (I1), e a sessão que acaba no meio do lançamento. A semântica
    aprovada — 6 só para o kernel, 4 acima só para os serviços, sem
    autoridade — não mudou. O canal do Terminal de quem escutar primeiro
    (I4) já está fechado pelo `system.listen` da DT-1 (a). Ver *As
    mutações do lote COTA-2*, no [README](../README.md#as-mutações-do-lote-cota-2).
  - **A tabela escalável**, investigada sem implementar: a vaga custa 1 232
    bytes no x86_64 e 1 504 no aarch64 (o escalonador inteiro, 117 e 143
    KiB), e o fio vivo, 60 KiB de pilha de kernel; `MAX_FIOS` dimensiona
    também os canais do `eventos`, a fila do `nativo`, as vagas do `aviso` e
    o `EM_EXECUCAO` do gate, e o escalonador não pede memória sob a trava.
    As alternativas — subir a constante; uma tabela dimensionada no boot
    pela memória, com teto; uma tabela que cresce em blocos alocados fora da
    trava; ficar como está — e a recomendação, a tabela dimensionada no
    boot, vão ao dono como uma [C] à parte, que esta decisão não aprova.

#### R15-HANDOFF (fechada)
**O handoff, o próximo marco da fase 15 (DH-1 a DH-3).** Decidida em
30/11/2026.
- **Decidido.** um protocolo de programas sobre a malha existente, sem
  autoridade nova no kernel: DH-1(a), só o estado viaja e, na dúvida, a
  origem não solta; DH-2(a), o acolhedor da Pessoa, com o aceite só pela
  entrada dela, e o kernel não lança nada por pedido remoto; DH-3(a), o nome
  que a Pessoa deu no pareamento, sem lista neste marco.
- **A alternativa.** DH-1(a), DH-2(a) e DH-3(a), as recomendadas. Não foram
  adotadas a DH-1(b) e (c), a DH-2(b) e (c), e a DH-3(b).
- **As condições do dono — requisitos de aceitação.**
  - Transferir estado, nunca identidade, autoridade, credenciais, chaves,
    sessões nem decisões de autorização.
  - Reautorizar as operações no destinatário; o estado recebido é uma
    entrada não confiável.
  - Usar o caminho seguro da Pessoa (a DT-1) para o aceite confiável, já no
    primeiro marco.
  - Validar o replay, a duplicação, a interrupção da conexão, a perda da
    confirmação e a revogação concorrente.
  - Restringir o primeiro marco às atividades cujo estado se transfere com
    segurança.
  - Não prometer a execução exatamente uma vez diante de falhas
    distribuídas.
  - Preservar as dependências da M-EXEC e da DT-1.
- **O registro.** A proposta completa, com as evidências, está em
  [R15-HANDOFF](#r15-handoff).

#### R13-BOOT (fechada)
**A cadeia de boot confiável.** Decidida em 30/11/2026.
- **Decidido.** a **direção**: o boot medido, (b), com a (b1) — a versão que
  roda, medida e conferida, sela de novo para a medição da versão armada,
  dentro da instalação pelo quórum `system.update` —, e o PCR de fecho
  depois de abrir. É uma direção **condicionada**: a implementação só se
  consolida depois das demonstrações abaixo. O Secure Boot fica no roteiro
  como proteção complementar.
- **A alternativa.** (b)+(b1) com o PCR de fecho. Não foram adotadas a (b2),
  a política autorizada por uma chave, e a (c); a (a), o Secure Boot, fica
  no roteiro como proteção complementar, e não como esta direção.
- **As condições do dono — requisitos de aceitação.**
  - Demonstrar, antes de consolidar: a cadeia completa de medição e a raiz
    de confiança dela; a seleção dos PCRs e a política dos selos; a proteção
    contra a adulteração do iniciador e do kernel; a proteção contra o
    rollback indevido; a segurança das atualizações e da recuperação; o
    tratamento dos selos existentes; o comportamento diante de falhas de
    energia e de alterações de firmware; as diferenças entre as garantias
    com o `swtpm`, com um TPM físico discreto e com um TPM integrado.
  - A recuperação não pode ser um bypass.
  - Se a arquitetura aprovada não bastar, apresentar a limitação como uma
    nova [C], sem introduzir, por conta própria, uma nova raiz de confiança.
- **O registro.** A proposta completa, com as evidências, está em
  [R13-BOOT](#r13-boot).

#### AUD-ANEL (fechada)
**Os registros do boot que saem do anel antes do journal.** Decidida em
30/11/2026.
- **Decidido.** aceitar o limite, como limitação escrita, **com** medições,
  testes preventivos e margens de segurança que detectem a aproximação da
  capacidade do anel durante o boot.
- **A alternativa.** (b). A (a), marcar a perda com uma lacuna de outra
  numeração, é uma [C] que volta ao dono se a medição mostrar que a margem
  acabou.
- **As condições do dono — requisitos de aceitação.**
  - Medir quantos registros o boot faz antes de o journal ser lido, e cobrir
    a conta com um teste que reprove perto do anel.
  - Manter a margem de segurança; a aproximação da capacidade é detectada, e
    não descoberta depois da perda.
- **O registro.** A proposta completa, com as evidências, está em
  [AUD-ANEL](#aud-anel).
- **O estado.** Feito, no lote AUD-ANEL. A adoção conta os registros que o
  boot fez antes de o journal ser lido e os diz no log, com a margem —
  `autorizacao::MARGEM_DO_BOOT_NO_ANEL`, a metade do anel, 512 —; acima
  dela, um aviso; acima do anel, um erro com quantos saíram. Nenhum
  registro de auditoria novo, nenhuma numeração nova. Medido: o boot da
  suíte e o da fumaça — 4 agentes, 1 pessoa, 9 papéis — fazem 1 registro
  antes do journal (o `policy.load`), nas duas arquiteturas, e o número
  não cresce com a configuração; a margem fica 512 vezes acima.
  O caso `adocao: o boot de verdade fez poucos registros antes do journal,
  dentro da margem do anel, e a adocao acima da margem avisa no log`
  reprova perto do anel. Ver [PERSISTENCIA, Os registros do boot antes do
  journal](PERSISTENCIA.md#os-registros-do-boot-antes-do-journal-a-aud-anel).

#### AUD-JUNTO (fechada)
**A decisão de uma mudança no mesmo registro do journal que ela.** Decidida
em 30/11/2026.
- **Decidido.** cada mudança decidida pelo Gate grava, com a ordem na mão, a
  execução que cita a decisão, no mesmo registro da mudança — a decisão pode
  ir antes, a execução nunca —, o padrão do armazém. A gravação exige a
  execução, e não a decisão, e a documentação passa a dizer isso no lugar da
  promessa de hoje.
- **A alternativa.** (b3). Não foram adotadas a (a), só documentar, a (b1),
  o kernel esperar o journal em toda decisão, a (b2) e a (c), deixar como
  está.
- **As condições do dono — requisitos de aceitação.**
  - Registrar atomicamente a alteração de autoridade e a execução vinculada
    à decisão.
  - Preservar as otimizações da auditoria.
  - Distinguir a autorização da execução persistida.
- **O registro.** A proposta completa, com as evidências, está em
  [AUD-JUNTO](#aud-junto).
- **O estado.** Feito, no lote AUD-JUNTO. `persistencia::gravar_sozinho`
  exige a **execução** — o registro feito com a ordem das gravações na mão,
  que cita a decisão — no registro da mudança, e recusa, com erro e a
  persistência indisponível: a operação (`OPERACAO`) ou a atualização A/B
  (`ATUALIZACAO`) sem execução; a execução que já foi ao journal antes do
  registro dela; a que não cabe; a que saiu do anel. Os caminhos que
  passavam a decisão do gate — `device.forget` (a CI 509), `key.create` e
  `key.destroy` — gravam a execução com a ordem na mão, logo antes da
  gravação; a atualização A/B grava o desfecho do kernel com a ordem; o
  armazém já o fazia, e registra a execução do lote depois da escrita no
  volume, que pode compactar o journal dos metadados num registro do
  kernel (o adversário: com a execução antes, o lote que compactava caía
  na recusa e deixava a persistência indisponível até o boot, e a execução
  ficava no disco sem a mudança); as operações administrativas e de
  quórum, a troca da
  própria senha e a cerimônia de pareamento já decidiam de novo com a
  ordem e gravavam o desfecho executado com ela. A decisão vai junto ou
  antes; a execução, no registro, nunca antes. Nada esperou o journal a
  mais: o coletor, o anel e a gravação em lote ficam como estavam (a b1
  não foi adotada), e o custo é um registro de auditoria a mais por
  `device.forget` (a execução com a ordem, além da que o handler já dava
  depois). O formato do disco não mudou: a reposição não exige nada da
  auditoria de um registro, e lê os discos de antes — a decisão no
  registro da operação, sem execução, ou nada — sem erro. O `cargo xtask
  invariantes` reprova uma gravação de mudança com `decisao_atual()` nos
  argumentos. Os casos: `auditoria: a mudanca sem a execucao no registro
  dela e recusada`, `auditoria: a execucao vai no registro da mudanca com
  varios nucleos`, `chaves: a execucao vai no registro da operacao, com a
  decisao antes`, `pareamento: esquecer com o coletor solto, a execucao
  junto` (o coletor de verdade, solto, leva a decisão na janela, por um
  gancho da suíte antes do handler), `pareamento: a queda entre a decisao
  e a desfeita` e `armazem: o lote que compacta o journal dos metadados
  leva a execucao no registro dele` (um gancho da suíte antecipa a
  compactação no meio do lote; o código de antes, com a execução antes da
  escrita no volume, o reprova). As mutações, uma de cada vez e
  restauradas, todas
  reprovadas: a gravação que aceita a execução já no journal; a que aceita
  zero; o `device.forget` com a decisão no lugar da execução; o código de
  antes no `device.forget` (sem a execução, com a decisão, e a gravação
  que aceita a já gravada); o `key.destroy` com a decisão; e a
  atualização A/B sem a ordem (a M6), pelo caso `atualizacao: o desfecho
  do kernel vai com a ordem na mao, e nenhum fio o leva antes` — um
  gancho da suíte entre o desfecho e a gravação, em que outro fio pede a
  gravação da auditoria: com a ordem, ele espera; sem ela, leva o
  desfecho, e a gravação o recusa.
- **Os riscos residuais.**
  - A conferência é do registro, e não do conteúdo: `gravar_sozinho` sabe
    que o registro citado foi feito depois da última gravação, e não que
    ele cita a decisão certa. Um caminho que registrasse a execução fora da
    ordem passaria enquanto o coletor não chegasse primeiro — é o que o
    caso de cada caminho e o `xtask` vigiam, este só na forma
    (`decisao_atual()` nos argumentos). Desde o adversário, a gravação
    recusa também, sempre, a execução registrada antes de a ordem ser
    tomada — a cabeça da cadeia na tomada (`CABECA_NA_TOMADA`) —, sem
    depender do coletor: o caso `auditoria: a execucao registrada antes da
    ordem e recusada, sem esperar o coletor`. Continua sem saber se ela
    cita a decisão certa.
  - A queda entre a decisão e a mudança deixa no disco a decisão sem a
    execução: autorizada, não executada. A suíte a reproduz com a gravação
    que falha, e não pela bancada de quedas, que não tem um ponto nem um
    cenário do `device.forget` ou das chaves.
  - ~~Uma falha ao montar as entradas de `concluir` — antes da gravação —
    não põe a persistência indisponível, e a execução já registrada pode ir
    ao disco depois, num registro sem a mudança, seguida do registro da
    falha.~~ Feito (a I3 do adversário, commit b308563): toda falha antes de
    o registro ir ao disco — as entradas, a selagem, o conteúdo — põe a
    persistência indisponível, registra a execução e zera os pendentes.
  - A janela da atualização A/B se abre na suíte só pelo gancho, com a
    falha provocada no lugar da escrita: o caso confere que a gravação
    passou das recusas sem deixar no journal o estado de uma atualização
    de teste, e não uma gravação inteira dela.
  - As mensagens não entram na regra: não são mudança de autoridade, cada
    transição é registrada com a ordem, e o registro delas leva toda a
    auditoria pendente — junto ou antes, como antes.
- **Depois do adversário (I1 e I2, 5/12/2026)** — implementação, sem
  mudança na decisão nem na semântica da persistência ou da auditoria:
  - **I1.** A lista dos tipos de registro que vão sem execução é fechada
    (`AUDITORIA`, `MENSAGENS`, `ABERTURA`, `BOOT`, `SELAGEM`, `ARMAZEM`),
    e todo outro tipo a exige — antes, a lista era a dos que exigem, e um
    tipo novo esquecido nela iria sem execução, calado.
  - **I2.** Numa morte de chave, a execução era registrada antes da
    selagem das vivas no TPM (63, centenas de milissegundos), e uma
    enxurrada de registros na auditoria nessa janela a tirava do anel: a
    gravação a recusava, a lápide não ia ao disco e a chave destruída
    voltava no boot. Era alcançável: as recusas pelo caminho das chamadas
    de sistema são decididas no núcleo do processo, sem o executor e sem a
    taxa do papel. Agora a gravação registra a execução depois da selagem,
    logo antes de copiar o anel (`concluir` e `gravar_operacao` recebem
    quem a registra), e, quando o pendente antes dela não cabe com ela, as
    cópias da gravação saem de uma fotografia só do anel, até a execução.
    Nos caminhos que registram pela gravação — as chaves e as operações
    administrativas e de quórum —, uma falha ao montar as entradas não
    deixa execução registrada no journal sem a mudança. Uma
    selagem que falha registra a execução (o adversário das I1 e I2): a
    morte vale até o boot, e a persistência, indisponível, não a leva ao
    journal sem a mudança. A I3 do mesmo adversário — uma entrada que não
    se monta, ou o conteúdo do registro que não se monta, voltava calada,
    sem a persistência indisponível e sem a execução, e deixava na fila os
    pendentes que o próximo registro de mensagens levaria sem execução —
    cai no mesmo caminho da selagem que falha: a persistência indisponível,
    a execução na auditoria uma vez só, os pendentes zerados, e a concessão
    desfeita em `concluir`. Alcançável só com um campo de mais de 64 KiB;
    o caso usa um gancho da suíte (nenhuma semântica nova: a regra "uma
    gravação que falhou deixa a persistência indisponível, e a morte vale
    até o boot" estendida a toda falha antes da gravação).
  - **O adversário do lote da I3 (A1 a A3).** A1: o `Indisponivel` era
    posto por cima de uma `Recusada` — por uma gravação que falhava, ou por
    esta mesma falha antes da gravação —, o que zerava
    `revogacoes_desconhecidas()` e reabria as credenciais que o gate fecha
    no journal recusado; o `key.destroy`, que não conferia a persistência,
    chegava lá. Agora o rebaixamento é um auxiliar só, e **só de
    `Disponivel`** — a `Recusada` nunca é rebaixada, que é a semântica que
    ela já tinha —, e o `key.destroy` confere a persistência antes de
    destruir, como o `key.create`. A2: a lápide que o dono não monta, depois
    de a chave morta, pulava a gravação e perdia a execução; agora cai na
    regra da I3. A3: a criação desfeita deixa um registro de erro depois do
    "criada", como a administração. Endurecimento, sem semântica nova.
    Casos: `persistencia: a recusada nao e rebaixada por uma gravacao que
    falha`, o da I3 com a lápide e a concessão no conteúdo, e o da criação
    sem o journal. O zeramento da memória das entradas e dos pendentes não
    tem caso: é higiene sem gancho de memória.
    Os números e os casos estão em [PERSISTENCIA, A auditoria no
    journal](PERSISTENCIA.md#a-auditoria-no-journal).

#### AUD-FALHA (fechada)
**A morte de um processo por uma falha, na auditoria.** Decidida em
30/11/2026.
- **Decidido.** registrar na auditoria as categorias selecionadas de falhas,
  observáveis pelo Security Fabric (NSF). O NSF continua observação e
  resposta, nunca uma autoridade paralela.
- **A alternativa.** (c), **no lugar da (a)** — deixar como está —, que o
  dossiê recomendava. A (b), um registro para toda morte por falha, não foi
  adotada.
- **As condições do dono — requisitos de aceitação.**
  - Limites de frequência.
  - A atribuição correta da identidade e do processo.
  - Um tratamento verificável dos eventos suprimidos.
  - O registro não pode virar um vetor de indisponibilidade.
- **O registro.** A proposta completa, com as evidências, está em
  [AUD-FALHA](#aud-falha).
- **O estado.** Feito, no lote AUD-FALHA. A seleção é a da (c): a leitura
  de um contador e a instrução privilegiada, pela instrução que falhou e não
  só pela exceção — no x86, os bytes da instrução do `#GP` do anel 3
  (`traps::categoria_x86`: o `rdtsc`, o `rdtscp`, o `rdpmc`, o `rdpru`; o
  `hlt`, o
  `cli`, o `sti`, a E/S, as tabelas do processador, os registradores de
  controle e de depuração, os MSR, o `swapgs`, o `sysret`, o `sysexit`, o
  `clts`, o `invd`, o `wbinvd`, o `invlpg`, o `xsetbv`, o `invpcid`, o
  `xsaves`, o `xrstors`, o `pconfig`, o `wrmsrns`, o `invlpgb`, o
  `tlbsync`, o `lkgs`, e o que o UMIP prende); no ARM,
  a classe (`traps::categoria_arm`: a 0x18, contador se o registro é do
  temporizador, da PMU ou dos monitores de atividade, e privilegiada
  senão; a 0x01, o `wfi` e o `wfe`; a 0x00 só com uma palavra de sistema,
  o `eret`, o `eretaa`, o `eretab`, o `drps`, o `hvc` ou o `smc`). O
  tratador só põe a morte no fio
  (`fios::marcar_morto_por_falha`); o coletor a grava, fora de toda trava,
  na passada dos zumbis ou no recolhimento, com a autoridade e o programa
  do fio (`autorizacao::auditar_morte_por_falha`): `process.fault`
  (`politica::auditoria::MORTE_POR_FALHA`, que não é uma permissão), o
  mesmo `Quem` de uma decisão do processo, a categoria no recurso, `ERROR`
  e `morto em pc=P`. As condições:
  - **os limites de frequência**: por principal (`MORTES_POR_PRINCIPAL`, 8
    e uma por segundo) e de todos (`MORTES_NO_TODO`, 32 e quatro por
    segundo), numa trava só deles, com o balde da taxa do gate
    (`politica::taxa::Balde`);
  - **a atribuição**: `quem_do_processo` da autoridade do fio e `pelo
    processo N (programa)` no detalhe, como a bifurcação; o principal do
    limite é o da capacidade da auditoria;
  - **os suprimidos**: contados por principal e categoria, e resumidos
    (`suprimidas`, `N mortes por falha suprimidas: C contador, P
    instrucao-privilegiada`) antes da morte registrada seguinte do
    principal, ou pela passada do coletor quando ele tem a vez; os de quem
    não achou vaga — as 16 com um resumo devido —, em nome do kernel. Toda
    morte selecionada é um registro ou uma unidade de um resumo;
  - **nenhum vetor de indisponibilidade**: todo registro do caminho — a
    morte e o resumo — gasta uma ficha do todo; o registro vai ao anel e
    não espera o journal; nenhum caminho de decisão toma a trava das
    mortes, e o tratador da exceção só lê a instrução que falhou.

  Medido na enxurrada da suíte (`DUKE_NUCLEOS=4`, 96 processos de cinco
  principais morrendo do contador nos quatro núcleos): no x86, 96 mortes
  em 1360 ms, 41 registros — 34 mortes e 7 resumos, que contam as outras
  62 —, com o teto de 44; no ARM, 96 em 1710 ms, 43 registros — 34 e 9
  resumos de 62 —, teto 44. O registro de antes da enxurrada ficou no
  anel, e o gate decidiu no meio dela e depois. Os casos `morte:` conferem
  a regra de seleção, o registro de cada categoria com a atribuição de
  dois principais, a falha de página sem registro, o journal, a cadeia, a
  leitura pelo NSF, o limite e a conta exata das suprimidas — pela regra
  pura e pela auditoria, contra as contas do kernel —; cada regra tem uma
  mutação reprovada por um caso (ver o relatório do lote).
  - **Os riscos residuais.** A seleção do x86 lê os bytes da instrução no
    tratador do `#GP`, sem o SMAP — quem não o liga é o kernel
    (`cr4_do_kernel`), com qualquer `-cpu` — e com o processo de um fio só;
    no ARM, a palavra, com o `SPAN` em 1 e o `PSTATE.PAN` nunca escrito. Um
    SMAP ou um PAN ligados, ou processos com vários fios, pedem a leitura
    com a proteção desligada e uma conferência de novo. Uma instrução de 16
    bytes ou mais pode ser selecionada a mais, nunca a menos. O
    registro é gravado pelo coletor depois de o fio sair da tabela: entre
    a saída e o registro há uma janela curta, em que quem procura o
    registro pelo fio ainda não o acha — a suíte espera o recolhimento
    acabar (`fios::recolhendo_de_teste`). Mais de 16 principais com um
    resumo devido ao mesmo tempo põem as suprimidas dos outros num resumo
    do kernel, sem o principal — a conta fica exata, e a atribuição, só a
    do principal que achou vaga. O NSF lê o registro, mas nenhuma regra
    dele o usa ainda: uma regra para as sondagens seria outro incremento.
    O nome `process.fault` não é reservado: um pedido com esse método grava
    um `INVALID_ARGUMENT` com o mesmo método, em nome de quem pediu — nunca
    o `ERROR` com a categoria, nem em nome de outro —, e quem lê as mortes
    filtra pelo método e pelo `ERROR`. Reservar os nomes que só o kernel
    grava muda o que a auditoria guarda do pedido desconhecido, e é uma
    [C]: fica para quando uma regra do NSF usar o registro. Depois da
    primeira supressão, a pergunta barata do resumo das suprimidas deixa de
    ser barata; sob uma enxurrada longa, o resumo de um terceiro pode
    esperar o fim dela (suspeito, não medido). Um registro feito antes de
    `autorizacao::carregar` some sem conta, e a medida da AUD-ANEL não o
    veria — hoje nenhum caminho do boot audita antes disso.
  - **O adversário** (em 1/12, sobre `fccaefe`) não achou nada alto nem
    médio, e cinco baixos, corrigidos: a seleção sem as privilegiadas dos
    processadores de verdade (o `xsetbv`, o `wrmsrns`, o `invpcid`, o
    `xsaves`, o `rdpru` e as outras; no ARM, o `eretaa`, o `eretab` e o
    `drps`); a morte gravada depois do fim da sessão sem a pessoa — as
    sessões encerradas lembram a dona, só para a auditoria; quem decide não
    a acha —; o `process.fault` de um pedido contado como morte pela
    suíte; e dois casos que faltavam, o filho zumbi e as dezesseis vagas,
    que reprovam as mutações que antes sobreviviam. A leitura da
    instrução, a atribuição por pid ou vaga reaproveitados, a negação de
    serviço (no máximo 32 + 4/s registros, numa trava que nenhuma decisão
    toma) e a AUD-ANEL não quebraram.

#### AUD-CAMPO (fechada)
**A chave de JSON que a Pessoa digita no console, no detalhe da auditoria.**
Decidida em 30/11/2026.
- **Decidido.** eliminar a exposição em claro dos campos não declarados que
  se digitam no console: o `detalhe` diz o que o log diz — o nome que o
  comando declara, ou `(campo nao declarado)`.
- **A alternativa.** (a), a do console. A (a′), os três caminhos, e a (b),
  um resumo da chave, não foram adotadas; a (c), não mudar, tampouco.
- **As condições do dono — requisitos de aceitação.**
  - Investigar a inferência por dicionário contra o resumo dos parâmetros.
  - Se a mitigação exigir uma semântica nova de auditoria ou uma custódia
    criptográfica, apresentar uma [C] específica.
  - Preservar a C1 e as decisões fechadas da auditoria.
- **O registro.** A proposta completa, com as evidências, está em
  [AUD-CAMPO](#aud-campo).
- **O estado.** Feito, no lote AUD-CAMPO. `despachar`
  (`kernel/src/interpretador.rs`) passa a `autorizacao::auditar_invalido` o
  campo que já dizia ao log (`campo_para_o_log`): o `detalhe` do registro
  `INVALID_ARGUMENT` do console é o nome que o comando declara, ou `(campo
  nao declarado)`, e a chave digitada não vai à auditoria nem ao journal. A
  tela continua dizendo a chave a quem digitou; o canal do agente e o nativo
  ficam como estão (a (a′) não foi adotada); o formato do registro, a
  cadeia e o journal não mudam, e os registros já gravados ficam como
  estão. O caso do lote EXECUTADO confere o `detalhe` de cada recusa — o
  campo declarado e o marcador — e, com a sonda das sete senhas da suíte
  digitadas como chave, sem e com login, que nem a chave do caso nem as
  senhas estão na auditoria, no log do caso, nos relatórios nem no journal;
  a mutação "o detalhe com a chave como veio" o reprova nas duas
  arquiteturas, e a "a chave como veio só quando tem espaço" — a das senhas
  da suíte —, também.

  A investigação do dicionário contra o `parametros` do mesmo registro, com
  as medidas — o relatório do lote tem a sonda e a saída: o `parametros` do
  registro de uma recusa de quem entrou é o BLAKE2s sem chave do texto que
  veio depois do nome do comando, e o caso agora confere que é exatamente
  isso para cada senha da sonda. Numa sonda de hospedeiro que usa a mesma
  `resumo_dos_parametros`, o resumo se adivinha: 6,1 milhões de hashes por
  segundo num núcleo e 23,1 milhões em quatro; com um dicionário de 50
  palavras e nove modelos da linha (um objeto de uma chave com um dos oito
  valores comuns, ou o texto cru), as três senhas de teste de três e quatro
  palavras saíram do `parametros` — as de três palavras em 0,1 s, a de
  quatro, de 6,25 milhões de frases, em 15 s. Esgotar 40 bits custa uns 5
  dias com nove modelos nestes quatro núcleos; 50 bits, uns 14 anos; uma
  senha escolhida por uma pessoa pode ficar abaixo disso. Quem lê o
  resumo tem `audit.read` — o administrador, o `sistema` e a `seguranca` — ou
  o journal decifrado. Isto **não** muda o `detalhe` do lote, e o que
  mitigar o `parametros` — gravar o resumo do vazio nas recusas por campo
  não declarado do console, ou um resumo com chave — mexe no que o campo
  diz, ou pede custódia: é [C], e nada foi implementado. A proposta
  (AUD-CAMPO-RESUMO) segue, para o dono decidir.
- **A proposta [C] (AUD-CAMPO-RESUMO), a decidir.**
  - *O problema.* O `parametros` do registro de uma recusa do console, o
    BLAKE2s sem chave nem sal do que se digitou, confirma um palpite por
    dicionário a quem tem `audit.read` ou o journal decifrado — as medidas
    acima.
  - *As alternativas.* (R0) Não mudar, e dizer no texto que o resumo é uma
    confirmação de palpite. (R1) Nas recusas por campo não declarado do
    console, o `parametros` com o resumo do vazio — a regra do
    `recusar_sem_login` (I7) estendida a esse registro. (R2) A regra do I7 a
    todo comando de quem entrou: fecha também o texto cru depois do nome,
    mas reabre o I7, fechado. (R3) Um resumo com chave (MAC): uma chave nova
    da auditoria, a custódia dela e a conferência de fora do `xtask`. (R4)
    Um sal por registro, ou um KDF lento: o sal iria no registro, o formato
    mudaria (C1, fechada) — fora.
  - *Os riscos.* R1: a auditoria deixa de distinguir entre si os pedidos
    recusados por campo desconhecido — o `detalhe` já não diz a chave —, e o
    campo ganha uma exceção a documentar. R2: a leitura de quem audita perde
    o que distingue dois pedidos do mesmo comando; nenhuma decisão do kernel
    lê o `parametros`, só o `audit.read`, o elo — que entra no hash seja
    qual for o valor — e o journal. R3: custódia criptográfica nova.
  - *O impacto (R1).* Uma ou duas linhas em `despachar`; o caso do lote
    EXECUTADO confere o resumo do vazio, e a sonda confere que nenhum dos
    nove modelos das sete senhas casa com um `parametros`. O Gate, a Policy,
    a cadeia, o journal, o formato e os registros já gravados não mudam; o
    canal do agente e o nativo ficam como estão.
  - *A recomendação.* R1: o registro não carrega autoridade, o `detalhe` já
    não distingue as chaves, e o I7 é o mesmo princípio. R2 só se o dono
    quiser reabrir o I7 — o resíduo mais sério, a senha nua depois do nome
    de quem entrou, está lá, e é outra proposta. R3 não: custódia nova para
    o que a R1 fecha sem chave.
  - *O plano de validação.* O caso confere o resumo do vazio; a mutação "o
    `parametros` com o resumo do que se digitou" o reprova; a sonda de 9
    modelos por 7 senhas não casa com nenhum `parametros` da auditoria nem
    do journal; os casos do canal do agente e do nativo e o do I7 seguem
    verdes; as invariantes, os lints, a suíte nas duas arquiteturas e a CI.

#### R12-CERT-RAIZ (fechada)
**Quem admite uma raiz de certificado, e por que critério.** Decidida em
30/11/2026.
- **Decidido.** o modelo de hoje, escrito como regra: a imagem leva, por
  consumidor, as raízes que a cadeia real pede, cada uma fixada pela
  impressão. A autoridade que uma âncora da imagem já assina de forma
  cruzada só é [B] se a demonstração abaixo se fizer; uma autoridade nova é
  [C].
- **A alternativa.** (a). Não foram adotadas a (b), toda raiz nova [C], a
  cruzada também, a (c), a lista da Mozilla inteira, e a (d), âncoras
  instaláveis em execução. A REVOGA não está aqui: foi aprovada só
  provisoriamente, e segue aberta no [dossiê](#r12-cert).
- **As condições do dono — requisitos de aceitação.**
  - A autoridade cruzada só é [B] com a demonstração de que **nenhuma**
    ampliação efetiva da confiança ocorreu: a identidade criptográfica, a
    assinatura, as restrições de nomes, os usos de chave, a validade, o
    escopo e as demais restrições.
  - A assinatura cruzada, sozinha, não prova a equivalência.
  - Toda ampliação efetiva da confiança é [C].
- **O registro.** A proposta completa, com as evidências, está em
  [R12-CERT](#r12-cert).

### As decididas em 7/12/2026

Em 7 de dezembro de 2026 o dono do projeto aprovou, em duas mensagens, as
decisões abertas do documento consolidado daquele dia, observadas as
condições de cada uma. Como em 30/11, **as condições são requisitos de
aceitação**, e não pedidos de aprovação a cada etapa; só uma decisão
genuinamente nova [C] interrompe o que depende dela, e as frentes
independentes continuam. A prioridade é da AUD-INUNDA, da C-1 e da C-2 da
R13, dos residuais da DT-1 e da validação comportamental da sequência de
atenção segura (SAS-VAL); as demais avançam por risco, dependência e custo.
**Não começam agora** as decisões do roteiro sem consumidor (a R13-DESFAZER,
a R12-SIMD, a R12-mTLS, a R12-PROXY, a R12-QUIC, as R12-IC, as R15 de
remotos, presença, continuidade e pacotes, e as B5), nem a portabilidade
para outra placa. Continuam fechadas todas as decisões fechadas, **menos a
revisão pontual da DH-3** que a I-4a autoriza. Nenhuma autoridade, Gate,
Policy ou raiz de confiança paralela ou nova sem autorização.

#### R13-BOOT: a C-1, a C-2, a C-3 e a C-4 (fechadas)
**As limitações da direção (b)+(b1).** Decididas em 7/12/2026; as propostas
em [As demonstrações e as [C] novas](#as-demonstrações-e-as-c-novas).
- **C-1 — (b).** Medir a configuração de confiança **efetivamente
  utilizada** antes da abertura dos selos, com as precedências, os valores
  padrão e os arquivos relevantes. Preservar o quórum `system.update` e a
  semântica do R1. Validar: o provisionamento inicial, a substituição
  concorrente da configuração, as alterações legítimas, a atualização
  conjunta de kernel e configuração, as falhas de energia e a adulteração
  do disco.
- **C-2 — (b'), o selo em dois estágios, com a (e2).** Preservar os
  atributos e o nome do índice do ICP-5. Validar a atomicidade entre o
  avanço do contador e o selo pendente, a concorrência, a recuperação, a
  revogação, a reutilização de selos antigos e a proteção da autorização do
  índice. A (e2) — reinstalar, não migrar — foi confirmada: não há
  instalação, identidade ou chave a preservar, e a migração (e1) não se
  desenvolve agora.
- **C-3 — (p)**, a previsão das medições do iniciador e do Secure Boot. O
  **estudo** da (j), só para o PCR 0 e depois da C-2; antes de ativá-la em
  produção, demonstrar a segurança dela diante de firmware hostil, de
  interrupções de energia, da reutilização e da manipulação das medições
  posteriores — se não for possível, ela volta ao dono como exceção de
  manutenção, com o risco explícito. **Nenhuma janela que tire o PCR 2 ou o
  PCR 4.**
- **C-4 — (a)+(b)+(f1)+(g).** As garantias documentadas por classe de
  plataforma. Nas imagens de produção, nada nasce nem migra como identidade
  protegida sem boot medido válido. Não confiar só no que o iniciador
  relata: conferir a cadeia de medições, o registro de eventos, os bancos
  PCR e as condições da plataforma. A falta da IOMMU e as limitações físicas
  ficam como riscos explícitos. Nenhuma garantia de hardware físico
  declarada só pelo QEMU ou pelo `swtpm`.
- **O estado (10/12/2026).** A C-1 (b) e a C-2 (b') com a (e2) estão
  feitas no **lote da troca** — a I4.3, a I4.4, a I5.1 e a I5.2, cada uma
  com a revisão adversarial dela, e a consolidação (a
  [I4.5](#i45-a-consolidação-do-lote-da-troca-10122026)) —, à espera da
  validação do lote inteiro e da integração na linha oficial. Da C-4, a
  (a) está escrita em [PLATAFORMAS](PLATAFORMAS.md), e a produção recusa
  todo nascimento até a (f1) e a (g), trabalho seguinte, como a C-3 (p). A
  C-ORIGEM (a prova de origem do selado) e a ordem do `configure` na base
  compactada estão com o dono.
- **O estado (13/12/2026).** A C-3 (p) dos PCR 4 e 7 está feita e
  publicada (a R13-I6, da I6.3 à I6.7). A I6.6, a validação do lote, e a
  I6.7, a previsão de um acréscimo, estão **encerradas**: no `b8ece83` e no
  `f29aa6f`, cada um com a série local inteira e a CI verde — a CI 633 e a
  CI 634, os 50 jobs cada. A previsão da I6.7 só se confrontou com o
  firmware no `dbx` do ARM; o `KEK`, o `db` e o x86_64 seguem sem
  demonstração, com os requisitos de validação antes da produção em
  [PLATAFORMAS](PLATAFORMAS.md#a-previsão-de-um-acréscimo-o-que-falta-antes-da-produção).
  Do adversário final da I6.6 nasceu a C-CANCEL7 (a recusa do `cancel` sob
  a `C_c` que muda o PCR 7), com o dono, junto da [C] da janela entre o
  `configure` e a confirmação (o `policy.write` e o `policy.assign` com a
  `C_c` armada).

#### R15-HANDOFF: a DH-4 e o que se decide com ela (fechadas)
**De onde vem o aceite, e as restrições dele.** Decididas em 7/12/2026; as
propostas no documento consolidado de 7/12 (ver o [HANDOFF](HANDOFF.md)).
- **DH-4 — (b)**, no lugar da (a) recomendada: o aceite do primeiro marco
  pelo **console seguro que já existe**, porque o aceite confiável pelo
  caminho seguro da Pessoa era uma condição anterior. Concluir a SAS-VAL
  antes de depender dessa garantia. O procedimento é fixo e verificável, e
  não ensina a Pessoa a executar comandos que uma janela comum mostre. A
  **direção** da (c) — uma pergunta do kernel no console — é aprovada como
  evolução compartilhada com a R13-CONSENT (abaixo).
- **HO-A3 — (b).** Começar o handoff exige a manifestação legítima da
  Pessoa; a ação genérica da árvore de interface não basta.

  **Implementado** (sublote 3c do ML-3). O botão Continuar em da `conversa`
  e do `formulario` só começa o handoff por uma manifestação da Pessoa na
  janela dela — o clique do ponteiro ou o Enter do teclado: a ação que
  chega pela árvore de interface (`ui.act`, de um agente
  ou mesmo com a origem `Pessoa`) é recusada pelo programa — o braço
  `pela_arvore` —, e o log diz `o Continuar em pela arvore nao comeca o
  handoff`. Nenhuma autoridade nova: o gate decide o `ui.act` como sempre,
  e o programa só não toma a ação como manifestação da Pessoa. Os casos
  `handoff origem: a acao da arvore nao comeca (HO-A3)` e
  `handoff formulario: a acao da arvore nao comeca (HO-A3)`
  (`kernel/src/testes/handoff_origem.rs` e
  `handoff_origem/formulario.rs`) conferem que nada começa — nenhuma
  pergunta ao par, nenhum código — e que o clique da Pessoa, depois,
  começa.
  **Demonstrado** (16/12/2026, `8930731`): o V1; os dois casos nas suítes
  filtradas das duas arquiteturas; as mutações H1 e H2, que tiram a guarda
  de cada atividade, morreram. As suítes inteiras (V3) e a CI (V5) ficam
  para o fim do ML-3.
- **HO-B3 — (a)**, condicionada à identificação **inequívoca** da instância
  do processo filho: o pid sozinho não basta se puder ser reutilizado.
  Reutilizar um mecanismo existente, ou um interno equivalente, sem criar
  uma identidade nova de autoridade.
- **I-1.** O aceite não pode vir da árvore de acessibilidade nem de ações
  de agentes não autorizadas.
- **I-4a — a revisão pontual da DH-3.** O residual não é aceito como
  solução definitiva. Só para isto: vincular o handoff à identidade
  criptográfica do dispositivo selecionado e à relação de pareamento
  dele. O nome continua servindo para a Pessoa escolher, mas não redireciona
  uma operação pendente para outro dispositivo. Validar a revogação, o novo
  pareamento com o mesmo nome, as consultas pendentes, a perda de conexão e
  as respostas de outro dispositivo.

  **Implementado (15/12/2026).** Os identificadores que já
  existem — a chave do dispositivo, que o Noise IK do enlace prova, e o
  identificador da relação do registro —, sem identidade nova nem mecanismo
  de confiança novo:
  - na escolha, a resposta de um pedido a outro dispositivo traz a chave e a
    relação inteira (`key`, `relation`; `kernel/src/enlace.rs`,
    `escrever_desfecho`), e a origem do handoff as guarda
    (`programas/src/malha.rs`, `Fixo` e `Par::descobrir_fixando`;
    `programas/src/continuacao.rs`, o campo `fixo`);
  - toda abertura seguinte — a do handoff e a de cada `CONSULTA` — vai com
    `expect_key` e `expect_relation`, dois parâmetros opcionais novos do
    `stream.open` (crescimento do contrato v2, `sdk/contrato.txt`): com a
    decisão do gate pelo nome reconfirmada, o kernel só abre se o nome ainda
    resolve naquela chave e naquela relação, senão `CONFLICT`
    (`kernel/src/fluxo.rs`, `abrir_no_par` e `Falha::OutroDispositivo`;
    `kernel/src/agent/commands.rs`, `fixado_do_pedido`), antes de o pedido
    sair. Só restringe, como o `expect_version`: o gate decide como sempre;
  - a tabela do enlace (`politica/src/enlace.rs`, `Enlace::pedir`) só
    devolve uma resposta ao pedido do mesmo dispositivo e da mesma relação:
    se o nome passou a outro antes da leitura, `CONFLICT`
    (`OUTRO_DISPOSITIVO`), e a pergunta seguinte vai ao de agora.

  **Demonstrado** (15/12/2026: as mutações I1 a I10, todas mortas, e o
  adversário, sem crítico nem alto; a suíte inteira, as bancadas e a CI
  no V3 e no V5 do lote). Os casos HO45 a HO47
  (`kernel/src/testes/handoff_origem.rs`) — a abertura fixada e as recusas
  dela; a `CONSULTA` depois da perda da conexão (ao mesmo dispositivo), da
  revogação (`DENY_RESOURCE`), do nome com outra chave e do nome com a mesma
  chave por um pareamento novo (`CONFLICT`); a resposta de outro dispositivo
  —, `enlace: a resposta e de quem o pedido foi (I-4a)`
  (`kernel/src/testes/enlace.rs`) e o teste do hospedeiro
  `a_resposta_do_dispositivo_de_antes_nao_e_a_de_agora`
  (`politica::enlace`), com as mutações de cada um descritas no
  [HANDOFF](HANDOFF.md#a-i-4a-o-dispositivo-fixado).
- **HO-D1 e HO-RELOGIO — (t1)+(r2).** Temporizadores do kernel para os
  programas, limitados por titular, e uma permissão específica de relógio;
  o `system.read` sai dos manifestos que não precisam das outras operações
  dele. Validar os prazos vencidos, o escalonamento, os limites de recursos
  e os canais laterais.

  **HO-RELOGIO — a permissão, implementada** (sublote 3a do ML-3). Uma
  permissão nova do vocabulário fechado, `time.read` (a sexagésima
  terceira, no fim da lista — nenhuma muda de bit), sem alcance, não
  sensível e que não muda o estado de ninguém: autoriza o `system.uptime`
  e o `time.wake`. O `system.uptime` deixa de pedir `system.read`; o
  `system.info` continua pedindo. Os papéis `sistema`, `administrador` e
  `observador` a recebem, ao lado de `system.read`. O `acolhedor`, a
  `conversa`, o `formulario`, a `carga` e o `incansavel` trocam
  `system.read` por `time.read` — só mediam prazos —; os programas que
  ainda usam outra operação de `system.read` ficam com as duas. O caso
  `manifesto: o relogio dos prazos (HO-RELOGIO)` (`kernel/src/testes.rs`)
  confere a separação nos dois sentidos — `time.read` dá o `uptime` e não
  o `info`; `system.read` sozinho não dá mais o `uptime` —, o papel de
  operador com `time.read` e os manifestos dos três programas do handoff.
  **Demonstrado** (16/12/2026, `d927f42`): o V1; o caso nas suítes
  filtradas das duas arquiteturas; a mutação R1 — o `system.uptime` pelo
  `system.read` de novo — morreu. O V3 e o V5 ficam para o fim do ML-3.

  **HO-D1 — o temporizador, implementado** (sublote 3b do ML-3; a permissão
  `time.read` e os manifestos são do 3a). Um comando novo, `time.wake`
  (`ms`, `notify`, `cancel`), com `time.read` e sem recurso, só de processo:
  arma, ou rearma, **o** temporizador do processo — de um tiro, um por
  processo, de 1 ms a dez minutos —, e o kernel publica no canal de eventos
  dele, no primeiro tique depois do prazo, um evento novo, `RELOGIO` (tipo 10,
  no contrato: a geração do armamento em `a`, um contador do processo, e mais
  nada). O módulo `kernel/src/temporizador.rs` guarda a tabela por fio sob uma
  trava, e a passada do coletor de fios — a do aviso da malha — entrega o que
  venceu: o canal cheio deixa o evento devido, e a passada seguinte tenta de
  novo; o processo que não escuta mais o canal o perde, sem publicar. Morre
  com o processo e com a troca de imagem, no mesmo ponto do aviso da malha
  (`malha::encerrar_o_canal`); o filho de um `fork` não herda. Os tetos: 16
  armados por `IdentidadeDaCota` (a régua da COTA-SOMA) e um por fio na
  máquina; acima, `DENY_QUOTA`, e o rearme não conta de novo. Nenhuma
  autoridade nova: o gate e a Policy decidem o `time.wake` como a todos, o
  evento só acorda, e cada ação depois dele passa pelo gate. O runtime
  (`programas::relogio`, `Acontecimento::Relogio`) e o uso: o acolhedor, a
  `conversa` e o `formulario` armam o prazo mais próximo da máquina
  (`Acolhedor::proximo_prazo`, `Origem::proximo_prazo`, em
  `protocolo::handoff`), e os prazos de 60, 30, 10, 90 e 40 s vencem **no
  prazo**, e não no acordar seguinte: o pior caso de 180 s da pergunta deixou
  de existir. **Os canais laterais:** a resolução é a do tique (10 ms), a do
  `system.uptime`, e o evento nunca chega antes do prazo — o temporizador não
  dá uma régua mais fina do que o relógio que `time.read` já dava —; a
  geração é do processo, e não diz nada do que os outros armaram; o
  `due_ms` é o uptime que o `system.uptime` já diz; o teto por titular
  limita quanto um titular acorda a máquina. Ver [HANDOFF](HANDOFF.md#os-prazos-com-o-temporizador-a-ho-d1)
  e o [SDK](SDK.md#o-temporizador-do-processo-ho-d1).
  **Demonstrado** (16/12/2026, `d927f42`): o V1, com os testes do
  hospedeiro; os casos `temporizador:` (TM01 a TM09) e os `handoff` que
  vencem os prazos sozinhos, nas suítes filtradas das duas arquiteturas; as
  mutações T1 a T8 e C1 morreram — o temporizador que não dispara, o que
  dispara um segundo antes, o cancelamento que não desarma, o teto que não
  conta, o fim que não leva o temporizador, o canal de outro processo que
  acorda quem não armou (T6), o canal cheio que perde o evento, o cancelado
  que passa no teto como um rearme (T8) e o prazo fora da faixa. A T6 e a
  T8 sobreviveram à primeira rodada e morreram depois de reforçados o
  TM06 e o TM08. As suítes inteiras (V3) e a CI (V5) ficam para o fim do
  ML-3.

  **O adversário** (16/12/2026, duas rodadas, uma sem e outra com o mapa de
  contexto — ver [EFICIENCIA](EFICIENCIA.md#a-medição-do-mapa-de-contexto)):
  nenhum bypass do Gate ou da Policy, nenhuma autoridade nova. Os achados,
  corrigidos no ML-3:
  - **A raiz antiga perde o `system.uptime`** (média, disponibilidade): a
    HO-RELOGIO tira o `uptime` do `system.read`, e a política gravada antes
    não tem `time.read`. A conferência da POL-RAIZ (1), que diria isso antes
    de armar a atualização, não está implementada: o efeito e o caminho
    (acrescentar `time.read` à raiz pela configuração nova) estão em
    [ATUALIZACAO](ATUALIZACAO.md#o-que-fica-de-fora), e a conferência é o
    trabalho seguinte da POL-RAIZ. Aceitar o `uptime` pelo `system.read` OU
    pelo `time.read` reabriria a (r2), e não se fez.
  - **O `icp` lia o relógio sem declarar `time.read`** (baixa): as medidas
    saíam zeradas, e cada leitura era uma recusa na auditoria e um
    `ForaDoManifesto` no NSF. O manifesto dele declara `time.read`
    (`0d5c28b`).
  - **O armamento e o cancelamento aceitos não iam ao registro da
    execução** (baixa): só as recusas. Agora vão, como a designação do
    aviso — "armado no canal C para N ms", "desarmado", "nada
    armado" —, e o TM03 confere (`5eb56bf`).
  - **A troca de imagem com o RELOGIO já na fila não era exercitada**
    (baixa): o TM07 deixa o evento na fila de um processo parado e confere
    que a troca o tira (`5eb56bf`).
  - **Os tetos** (informativo): a cota de processos da COTA-SOMA já é pela
    mesma identidade, e um titular com cota de até 16 processos nunca passa
    dos 16 armados, e o teto nunca o recusa; o teto por titular só pesa
    para o `sistema` (32) e para
    papéis com cota maior, e o global, um por fio, não se alcança. Revogar
    um papel não desarma o temporizador já armado, como não desfaz a
    designação de um aviso: ele só acorda, e cada ação depois passa pelo
    gate.
- **HO-I1 — (a)**, no lugar da (b) recomendada: separar a permissão de usar
  o fluxo remoto aceito da de iniciar fluxos remotos novos, preservando a
  semântica dos fluxos, o Gate, a Policy e o menor privilégio.

  **HO-I1 — implementada.** Uma permissão nova do vocabulário fechado,
  `fabric.accepted` (a sexagésima segunda, no fim da lista — nenhuma muda
  de bit), sobre `dispositivo:<nome>`, com o alcance enumerado e resolvido
  no espaço da pessoa de quem pede, sensível e não administrativa: a
  segunda decisão de cada `stream.write` e `stream.read` do fluxo que outro
  Duke abriu e a ponta daqui aceitou. A `fabric.remote` fica com o que é de
  iniciar — o `stream.open` com `device`, a escrita e a leitura do fluxo
  que a ponta daqui abriu, e o enlace. Uma não traz a outra; nenhum comando
  a exige; o lado sai da tabela de fluxos (`fluxo::dispositivo_do_pedido`),
  e a decisão o guarda para a reconfirmação; `abrir_no_par` e
  `pelo_enlace` só andam com uma decisão de `fabric.remote`; o
  `cargo xtask invariantes` confere que só `kernel/src/fluxo.rs` nomeia a
  permissão nova. Um Gate, uma Policy, nenhum `ALLOW(*)`, o `sistema` sem
  ela (não é pessoa); o `operador` e o teto do `administrador` a têm, com o
  alcance de `fabric.remote`. O acolhedor, o `recebedor`, o
  `recebedor-lento` e o `eco-malha` trocam `fabric.remote` por
  `fabric.accepted`; a `conversa`, o `copiador`, o `modelo` do SDK e os
  programas da suíte que também abrem declaram as duas. **A política
  gravada antes** continua valendo sem ela — nada a concede sozinho (a
  [POL-RAIZ](#pol-raiz) (1)) —, e a ponta que aceita de outro Duke numa
  máquina assim ouve `DENY_PERMISSION`, fechada. Ver
  [FLUXOS](FLUXOS.md#usar-o-que-se-aceitou-não-é-abrir-a-ho-i1) e
  [HANDOFF](HANDOFF.md#a-ho-i1-o-acolhedor-sem-fabricremote).
  **Demonstrado** (15/12/2026): o caso FS29 (`fluxo: usar o fluxo aceito
  do par nao e abrir para ele`), os HO do acolhedor e os testes do
  hospedeiro (`o_fluxo_aceito`, `o_fluxo_aceito_na_padrao`); as mutações
  H1 a H6 e H9 mortas, e a H7 e a H8 equivalentes. A suíte inteira nas
  duas arquiteturas e as bancadas de duas máquinas (`cargo xtask fluxo`,
  `cargo xtask sdk`) são o V3 do lote, e a CI o V5.

#### As exposições achadas no desenvolvimento (fechadas)
Decididas em 7/12/2026.
- **[POL-RAIZ](#pol-raiz) — (1).** Conferir a compatibilidade da política
  efetivamente aplicável antes de armar uma atualização; dizer as
  permissões que faltam, preservar a versão anterior e não conceder
  permissão nova automaticamente.
- **COTA-ORFAO — (1)+(3)** — a (3) só como recurso para **identificar o
  alvo** quando a Pessoa estiver removida ou revogada. O papel histórico não
  restaura permissão do processo órfão nem dá autoridade a quem pede; o Gate
  continua decidindo a contenção.
- **AUD-INUNDA — (c), com controle hierárquico de carga**: limites por
  processo, por titular e da capacidade global, sem que vários processos ou
  sessões os contornem; nenhum fio em espera segurando o que a drenagem da
  auditoria precisa; o coletor e os serviços essenciais disponíveis. **A
  revogação confirmada não é revertida pela inundação nem pelo reboot** —
  demonstrado diretamente, sem presumir que a contrapressão sozinha baste.
  Uma mudança a mais na semântica da persistência é uma [C] própria.

  **AUD-INUNDA — CLOSED (7/12/2026), implementada.** As chamadas de sistema que o gate decide
  (fs.open, process.exec, process.fork, terminal.attach, system.listen dos nomes do sistema e
  surface.focus) pedem a **vez** antes de decidir (`kernel/src/contrapressao.rs`): uma ficha do
  balde do processo (32/s, rajada 64), do titular — a identidade da COTA-SOMA, a do nascimento do
  processo, guardada no fio e herdada na bifurcação: a sessão de pessoa que acaba não faz dos
  processos que ficaram outro titular —, em todas as sessões e processos, com a parte dele em três
  quartos do balde de todos dividida pelos titulares que pedem no último segundo, até 64/s e
  rajada 128 — e de todos (256/s, rajada 384, teto de defesa); e, acima delas, a marca do anel (o
  `TETO` do caminho da auditoria: com o journal três quartos de anel atrás, toda chamada espera).
  Sem a vez, o fio dorme com um prazo do escalonador, sem trava nenhuma na mão (conferido a cada
  espera na suíte), e a chamada roda de novo pelo gate inteiro: nada é recusado nem gravado por
  volume. Não esperam — mas decidem e vão à auditoria como todos — o kernel (o coletor) e os
  serviços essenciais reconhecidos (janelas e Terminal).

  **O fecho do I1.** A execução de uma mudança e a fotografia do que a gravação leva saem da mesma
  tomada da trava da auditoria (`persistencia::FotografiaNaExecucao`), sem mudar a semântica da
  persistência (o que vai ao disco, em que ordem, o que o boot aceita), para toda mudança que
  registra a execução — ou a decisão que é a execução dela — dentro do fecho da gravação
  (`persistencia::concluir`, `persistencia::confirmar_a_restauracao`): as mortes de chave e as
  revogações de identidade (`key.destroy`, `agent.revoke`), a desfeita de uma relação de
  dispositivo (`device.forget`, e a do outro que desistiu), a troca da própria senha, o
  pareamento e a restauração de uma cópia — esta registrada com a base já escrita, logo antes do
  ponto de commit, e não antes da E/S da base. Para essas, a revogação confirmada não volta pelo
  reboot nem pela inundação. **Ficam com a fotografia da gravação**, e com a janela entre o
  registro e ela: o lote do armazém (a execução registrada com a ordem logo antes da confirmação,
  sem E/S no meio), o desfecho da atualização A/B, e as gravações que recebem uma execução
  registrada fora do fecho. O lugar da fotografia (8 KiB) é pedido sem abortar: sem ele, a gravação
  fotografa como antes.

  **Medidas** (x86_64 e aarch64): um processo fica em 64/s com a rajada; quatro de um titular em
  duas sessões, no do titular (≈128/s); seis titulares dividem o ritmo (258–264/s no total, nenhum
  abaixo de 2/3 do maior) e um sétimo que pede pouco não espera; o maior atraso do journal fica
  perto de 520 (marca 768, anel 1 024), sem auditoria perdida; o journal leva ≥1 200 registros/s,
  quase cinco vezes o ritmo de todos. **Casos**: os onze `inunda:`, entre eles a revogação
  (`key.destroy` e `agent.revoke`), a desfeita (`device.forget`) e a restauração de uma cópia com
  um anel inteiro de registros logo depois da execução (e, na restauração, outro no meio da E/S da
  base), que reprovam com o código de antes e passam a passar; o processo de verdade que espera e
  roda a chamada de novo; e o processo de uma sessão encerrada no nascimento dele, que espera pelo
  titular da pessoa. **Mutações**: oito mortas no primeiro lote; a do balde de todos sozinho
  sobrevive, equivalente (as partes já o respeitam). Nas correções do adversário: a identidade do
  nascimento desfeita, a desfeita com a execução antes da gravação, a restauração com a execução
  antes da base e a restauração sem a fotografia do anexo, mortas; a leitura do fio do núcleo fora
  das interrupções mascaradas sobrevive (a corrida da preempção não se provoca: a prova é a
  leitura). **Riscos residuais**: os serviços essenciais não
  esperam nem na marca; acima de 16 titulares simultâneos, os excedentes dividem um balde; a espera
  vai só às contas do `security.metrics` (`budget.syscall_waits`), não à auditoria; o prazo tem a
  granularidade do tique; dentro de um titular a ficha é de quem chega primeiro, sem justiça entre os processos dele; sem journal não há marca; o pedido nativo (PEDIR) de um processo gravava
  as recusas do manifesto, do comando só do canal e do processo sem papel antes da taxa do papel e
  fora da vez — anterior a este lote, decidido à parte na [C-PEDIR](#c-pedir-fechada): a taxa do
  papel antes das duas primeiras, e as do processo sem papel sob os mesmos baldes do processo, do
  titular e de todos, sem espera, com a soma de cada série no registro seguinte.

  **A revisão adversarial.** Duas rodadas. A primeira achou A1 a A8: a A1 é a [C] C-PEDIR, anterior ao
  lote, à espera do dono; A2, A3, A4 e A7 se corrigiram em [B] e A5, A6 e A8 ficaram escritas. A segunda,
  contra as correções, achou só informativos anteriores ao diff ou impossíveis de provocar — entre
  eles, a restauração que falha grava primeiro a execução de sucesso e depois a falha (`copia.rs`) —,
  e as quedas das bancadas `senha` (11 fronteiras) e `copia` (12) passaram nas duas arquiteturas:
  a linha de rodadas acabou ali, pelo critério de 6.2 do CLAUDE.md.
- **AUD-CAMPO-RESUMO — R1.** O resumo do vazio nas recusas do console por
  campo não declarado; o formato, a cadeia, o journal, a C1 da auditoria e
  o I7 preservados; os registros anteriores não se corrigem, e isso fica
  escrito.
- **`process.fault` — (a)**, no lugar da (b) recomendada: reservar os
  identificadores de evento exclusivos do kernel, para que um pedido
  inválido não se confunda com um evento interno, preservando a
  identificação e a auditoria do pedido recusado. O NSF continua
  observação e resposta, nunca uma segunda autoridade.

#### DT-1: os residuais C1 a C5 (fechados)
Decididos em 7/12/2026; as propostas nos relatórios dos sub-lotes e na
[fechada da DT-1](#dt-1-fechada).
- **C1 — (2)+(4)**: nenhuma camada de outro principal acima da janela com o
  foco enquanto a linha dela pede uma credencial, e o indicador do dono da
  janela, **controlado pelo kernel e protegido contra sobreposição e
  imitação no lugar reservado**. **C2 — (a)**: sem ninguém entrado, a tecla
  da Pessoa na linha de comando solta o arrendamento de outro. **C3 —
  (a)+(b)**: o físico engole até o Enter quando o foco cai de um console que
  pedia uma credencial, e as teclas da fila de uma janela de Terminal morta
  somem. **C4 — (a)**: com o console por cima, a linha do físico é da
  Pessoa. **C5 — (b)**: o texto depois de `senha ` e de `login <nome> `
  não ecoa nem aparece na árvore — e investigar também o histórico, as
  versões, as revisões, os eventos de edição, o comprimento das credenciais
  e os demais metadados observáveis.
- Validar as mudanças de foco, a concorrência, o fim do Terminal, o descarte
  dos eventos pendentes e a exclusividade da entrada protegida.
- **A SAS-VAL** se conclui com testes comportamentais reais — a tecla que
  chega ao console seguro e não chega às aplicações —, sem usar só os
  registros declaratórios do kernel como prova.
- **Feito** (o lote DT1-R, 7/12/2026) — cada parte prova pelo efeito: o
  que chegou a quem, o que a tela e a árvore mostram, o que o histórico
  tem, o que executou.
  - **C1 (2), a composição.** A janela com o foco é **protegida** enquanto
    a linha do console dela pede uma credencial — o nome, uma senha, um
    passo da cerimônia, o resto de uma senha que ele engole, ou a senha
    junto do comando (a C5) — e o console não está por cima
    (`superficies::reavaliar_a_protecao`, conferida depois de toda mudança
    do foco e de toda tecla, Enter ou aviso que muda uma linha). Nenhuma
    camada de outro principal fica acima dela: ela sobe ao topo das camadas
    de processo quando a proteção começa, e de novo acima de cada janela que
    outro principal cria enquanto ela dura (na mesma seção da tabela que
    guarda a vaga); a `FRENTE` e o `MOVER` de outro principal são
    `OCUPADO`, como o foco pedido na 2(b) — na mesma seção da tabela em que
    a proteção sobe a janela, e a recusa e a subida não se cruzam. O
    principal de cada janela é a autoridade do processo que a criou, guardada
    na vaga (`Autoridade::mesmo_principal`: o mesmo agente pela chave, a
    mesma sessão de pessoa, ou a mesma autoridade). A `OPACIDADE` não é
    recusada: abaixo da protegida, ela não põe nada por cima. O toolkit
    (`programas::janela::Janela::com_interface`) abre a janela onde ela
    nasceu quando o `MOVER` inicial é `OCUPADO`, como abre sem o foco
    quando o kernel o recusa. Nada passa pelo gate: não há permissão nova
    (a C1 (3) não foi escolhida), nem piso de opacidade (a C1 (1)).
  - **C1 (4), o dono do foco.** Logo depois dos botões da barra, `foco:
    console`, ou o principal dono da janela com o foco
    (`Autoridade::rotulo_do_principal`: `sistema`, `agente:<nome>`,
    `pessoa:<nome>`, `servico:<nome>`, `serial`, `remoto`), pelo registro de
    quando a janela nasceu — nunca o título nem nada que ela diga de si.
    O kernel o redesenha a cada mudança do foco, também na interrupção do
    ponteiro e do teclado (`barra::atualizar_o_dono_do_foco`), na faixa da
    barra que nenhuma superfície de processo alcança nem cobre, e a árvore o
    publica (`"label":"dono do foco"`, o id 11).
  - **C2 (a).** Sem ninguém entrado no console, a tecla da Pessoa na linha
    de comando solta o arrendamento de outro, na mesma seção da tabela da
    edição, gravado em nome dele (`lease.invalidate`,
    `coordenacao::SOLTO_SEM_NINGUEM`) — no físico e num Terminal; o Enter da
    linha vazia também (`coordenacao::soltar_sem_ninguem`). A tecla que
    chegou antes de uma edição da árvore a caminho continua passando como
    antes, sem soltar nada. Com alguém entrado, a regra de sempre.
  - **C3 (a)+(b).** O foco que cai de um console que pedia uma credencial —
    a janela do Terminal fecha, ou o dono dela morre, com o foco nela — põe
    o físico a engolir até o Enter, dizendo isso na tela
    (`interpretador::AVISO_DA_QUEDA`): o mesmo engolir da cerimônia que
    acaba no meio da senha — sem eco, fora da linha, da árvore e do
    histórico, sem coordenação, e o Enter não executa nada. As duas ordens
    da saída: o pseudo-terminal que fecha com o foco ainda na janela
    (`interpretador::fechar_console`) e a janela que sai antes
    (`interpretador::o_foco_caiu_do_terminal`, chamada por `superficies`
    fora da tranca). A vaga sabe se a janela é de um Terminal (o
    pseudo-terminal do dono quando ela nasceu), e as gerações das últimas
    janelas de Terminal que fecharam ficam num anel: a tecla da fila das
    janelas para uma delas some, e também a da janela de um Terminal cujo
    pseudo-terminal fechou, ou sem quem escute nela
    (`interpretador::tratar_tecla_de_janela`).
  - **C4 (a).** Com o console por cima, a linha do físico é da Pessoa para a
    árvore: o `ui.claim` (`interpretador::ARRENDAR_O_CONSOLE_POR_CIMA`,
    gravado pela coordenação com `CONFLICT`), o `set_value` e o `cancel`
    (de qualquer origem, como numa linha de credencial) e o `confirm` de um
    agente (`interpretador::LINHA_DO_CONSOLE_POR_CIMA`) são recusados,
    quando a ação entra e de novo na seção que edita; e o `confirm` de um
    agente que passou pela conferência antes da sequência não executa a
    linha. A tecla da Pessoa segue a regra da sequência (a 2(d)).
  - **C5 (b).** O que vem depois de `senha ` e de `login <nome> ` numa linha
    de comando (`protocolo::usuario::terminal::inicio_da_credencial`, com os
    testes do hospedeiro): não ecoa — na tela do físico nem no
    pseudo-terminal de um Terminal, e o apagar não apaga o que se vê —, não
    aparece no valor da linha que a árvore mostra, e a linha que o leva é
    uma linha de credencial (`interpretador::pede_a_pessoa_em`): a tecla não
    arrenda a linha nem sobe a versão, o prazo ou o `revision`, só solta o
    arrendamento de outro, e o Enter anda a versão uma vez
    (`coordenacao::confirmar_a_credencial`, a 3(d)); a árvore não a edita
    nem um agente a confirma; o foco não sai dela por pedido (a 2(b)); a
    janela dela é protegida (a C1). A investigação dos outros metadados: o
    histórico já deixava o resto de fora, e agora também o resto depois de
    `login <nome> `; o bit que retém os contadores do `system.read` (a 3(c))
    fica ligado enquanto a linha leva a credencial, e o comprimento dela não
    anda tecla a tecla neles nem no `keyboard.read`; os eventos de edição
    (o `ui.claim` implícito, a versão) não andam; o `revision` não anda. O
    Enter recusa `senha <algo>` — como antes — e `login <nome> <algo>`, sem
    guardar o resto como parte do nome; a cópia da linha confirmada é
    apagada depois de executar.
  - **Os testes.** Sete casos `caminho:` novos (`kernel/src/testes/residuais.rs`)
    — a janela de outro principal que não cobre o Terminal da senha; a
    `FRENTE` em laço noutro núcleo contra a linha que passa a pedir a senha;
    o dono do foco na barra, que uma janela não cobre, não imita nem troca;
    a tecla sem ninguém que solta o `ui.claim`, no físico e num Terminal; o
    Terminal que cai ou sai no meio da senha, com as teclas da fila — e com
    os coletores segurados, a janela do morto ainda na tela —; a árvore que
    não edita a linha do físico com o console por cima, e o `confirm` na
    corrida; e a senha junto do comando, com um leitor da árvore em laço
    noutro núcleo —, o caso `caminho: a sequencia solta o ui.claim da linha
    do fisico` invertido nas duas partes que a C2 e a C4 mudam, e o teste do
    hospedeiro do prefixo.
  - **As mutações e a validação.** Vinte e seis mutações, uma de cada vez,
    no x86_64, com a suíte filtrada aos casos novos e ao do histórico; a
    última rodada de cada uma: vinte e cinco reprovadas — a guarda de cada
    parte tirada morre num caso que confere o efeito. A da ordem da saída do
    Terminal (o pseudo-terminal que fecha antes da janela) e a da edição
    conferida de novo na seção, e a do apagar que apagava o que se vê,
    sobreviviam na primeira série e reprovam depois de os casos ganharem a
    rodada com os coletores segurados, a edição que chega com o console por
    cima e a tela depois do apagar. Uma equivalente, por escrito: tirar a
    conferência do prefixo do histórico tecla a tecla
    (`interpretador::leva_a_senha_na_linha`) não muda nada, porque o bit da
    linha (`pedindo_senha`) já fica ligado desde o espaço que completa o
    prefixo, e com ele nada entra no histórico; a conferência fica, como a
    regra da 3(d). A suíte filtrada aos casos que tocam o mesmo código
    (`caminho:`, `rastro:`, `consoles:`, `coordenacao:`, `pareamento:`,
    `terminal:`, `barra:`, e afins): 182 de 182 no x86_64 e 181 de 181 no
    aarch64; os casos novos e os da coordenação, de novo, duas vezes em
    cada arquitetura, sem falha; a ordem das travas sem inversão. Um caso
    de antes mudou com a C2 — `coordenacao: pessoa e agente simetricos`, a
    tecla sem ninguém na linha de um agente, que era `CONFLICT` e agora o
    solta —, e o da sequência que solta o `ui.claim`, nas duas partes que a
    C2 e a C4 mudam. O compilador: `nightly-2026-11-15`, `rustc
    1.102.0-nightly (5f4effd57 2026-11-13)`.
  - **O adversário dos residuais** (quatro achados baixos, corrigidos):
    - **A1, a barra do agente.** O `press` de um agente no "Sobre" ou no
      "Terminal" da barra punha uma janela do servidor de janelas — do
      mesmo principal que o Terminal, o `sistema` — por cima do Terminal
      protegido. Agora, com uma janela protegida, esse `press` é recusado
      (`CONFLICT`, `ui::BARRA_COM_A_JANELA_PROTEGIDA`) e gravado pela
      coordenação (`coordenacao::recusar_pela_linha_da_pessoa`); o da
      Pessoa — o clique, a F2, a F3 — continua.
    - **A2, a queda contra o coletor.** O `fechar_console` do Terminal que
      cai e o coletor que tira a janela dele correm em fios diferentes — o
      Terminal novo que reaproveita a vaga do pseudo-terminal fecha o
      console do anterior noutro fio —, e uma ordem deixava nenhum dos dois
      pôr o físico a engolir. Agora cada metade marca o console antes de
      olhar a outra (`interpretador::QUEDA`, `SeqCst` nos dois lados, a
      ordem de Dekker): o `fechar_console` marca que fechou pedindo e lê o
      foco; o coletor marca que o foco caiu **antes** de escrever o foco a
      zero, na seção da versão do foco (`superficies::soltar_o_foco`), e lê
      o console. Numa ordem só dos `fetch_or`, a que vem por último vê a
      outra; e o `fechar_console` que lê o foco ainda na janela engole por
      si. Uma marca a mais faz uma só delas engolir, e o `abrir_console`
      zera as marcas do anterior.
    - **A3, o aviso do pareamento.** O aviso escrevia o bit do histórico e
      da retenção sem a senha junto do comando, e soltava a retenção dos
      contadores no meio dela; agora escreve o bit da linha
      (`bit_da_linha`), como os outros caminhos do pareamento.
    - **A4, o `confirm` na corrida com a sequência.** A conferência do
      console por cima é repetida na seção que copia a linha: a sequência
      entre a conferência e a seção não deixa o `confirm` do agente
      executar.
    - **Os casos.** `caminho: com a janela protegida a barra do agente e
      recusada` (a camada no cruzamento do Terminal com o "Sobre" continua
      a do Terminal, e nenhuma camada nova); `caminho: a queda do terminal
      contra o coletor nas duas ordens` (com os coletores segurados, a suíte
      põe cada metade no meio da outra, por ganchos de teste, e o físico
      engole nas duas); no caso da C3, as rodadas com o coletor de cada
      lado segurado — o físico engole pela metade que vê a queda primeiro;
      o aviso no meio de `senha qz` no caso da C5 (o
      `irq.stats` continua `held`); e a sequência no meio do `confirm` no da
      C4. As mutações das guardas novas, uma de cada vez: ver o relatório.
  - **Os riscos que ficam** — escritos, sem alegar mais:
    - **Antes da credencial.** A janela que imita o Terminal, ou que o cobre
      quase invisível, antes de a linha pedir a credencial, recebe o clique
      e o que a Pessoa digita nela; a proteção começa com a linha da
      credencial, e o dono do foco na barra só mostra. A sequência de
      atenção continua sendo o caminho que fecha isso.
    - **O mesmo principal.** A janela de um processo do mesmo principal do
      Terminal — o `sistema`, como o servidor de janelas e o "Sobre" — pode
      ficar acima dele; e um programa que declare `system.listen` e que o
      `sistema` lance (o residual da 1(b)) aparece na barra como `sistema`.
    - **O console físico.** A proteção é da janela com o foco: com o foco no
      kernel — o físico pedindo uma credencial —, as janelas ficam acima
      dele como sempre; a tecla vai ao físico sem clique, e o clique numa
      janela é da Pessoa.
    - **O rótulo é de quando a janela nasceu.** O agente revogado depois
      continua com o nome; a sessão de pessoa que acaba, também.
    - **A queda com o `login` a caminho.** O físico só engole se a linha do
      Terminal já pedia a credencial: o `login` e o nome que a Pessoa
      digitou e que ainda estavam no pseudo-terminal quando ele caiu se
      perdem com ele, e o que ela digitar depois — a senha que viria —
      vai ao físico, com eco.
    - **A linha do nome.** O nome ecoa, e a regra estreita não cobre a
      senha digitada depois de um espaço na linha que pede o nome (`nome:
      bia segredo`); o nome não tem espaço, e o login recusa, mas o eco e a
      árvore já a mostraram.
    - **O falso positivo.** `senha` seguida de outra coisa, e `login`
      seguido de duas palavras, também se escondem — inofensivo: o Enter as
      recusa.
    - **A janela do Terminal morto com o foco.** Até o coletor tirá-la, a
      tecla que a Pessoa digita nela some, em vez de ir ao físico.
    - **A marca da queda que sobra** (A2). O coletor que marca a queda da
      janela do Terminal anterior depois de o Terminal novo abrir na mesma
      vaga deixa a marca no console novo; se ele fechar mais tarde pedindo
      uma credencial, sem o foco, o físico engole até o Enter, com o aviso.
      Inofensivo: só descarta, e diz.
    - **A barra recusada na corrida** (A1). O `press` do agente conferido
      antes de a proteção começar, e atendido pelo servidor depois, ainda
      abre ou traz a janela: a borda de microssegundos entre a conferência
      e a linha que passa a pedir a credencial.
    - **I1, a linha que o agente preencheu antes da sequência** (o
      adversário). A sequência guarda a linha que estava sendo digitada —
      a 2(d) —, e ela pode ser um `set_value` do agente: aparece inteira na
      tela, e a Pessoa a confirma com a autoridade dela. Apagá-la na
      sequência muda a 2(d), fechada: é [C], não feita.
    - **I2, o agente que torna a linha da Pessoa.** O `set_value` de `senha
      x` ou de `login bia x` passa — a linha ainda não leva a credencial —
      e então a linha esconde o `x`, a árvore não a edita, a 2(b) segura o
      foco e a C1 protege o Terminal: uma negação curta contra as janelas
      de outro principal, até o Enter ou o apagar, que recusam o resto.
    - **I3, o anel das janelas de Terminal fechadas.** Oito entradas: um
      agente que abrisse e fechasse oito Terminais pela barra enquanto a
      fila de um morto ainda tem teclas faria a tecla do primeiro ir ao
      físico. Não é praticável: a tarefa do interpretador esvazia a fila
      muito antes.
    - **`SENHA` em maiúsculas.** A regra estreita é `senha ` e `login <nome>
      `, em minúsculas, como os comandos: `SENHA x` não se esconde (e o
      console não a conhece como comando).

#### A persistência: a P-HISTORIA e a C-COMPACTA (fechadas)
Decididas em 7/12/2026.
- **[P-HISTORIA](#a-proposta-nova-1122026) — (3)**, os checkpoints
  verificáveis, com as quatro condições da proposta e mais estas: distinguir
  o compromisso criptográfico da recuperação integral da história;
  preservar os registros que as garantias de auditoria aprovadas pedem;
  demonstrar a equivalência entre a reconstrução integral e a consolidada;
  preservar integralmente as lápides e as revogações; medir o crescimento
  residual das lápides; validar a migração, o rollback A/B, as interrupções
  de energia e a recuperação sob saturação; reinstalar não é solução
  definitiva. O formato novo respeita o piso da atualização e as decisões
  fechadas; uma garantia aprovada que a (3) não consiga preservar volta ao
  dono antes da consolidação.
- **C-COMPACTA — (a), temporariamente**, e o **estudo** da (c) junto com a
  P-HISTORIA — as reservas para as operações críticas e a gravação da
  auditoria em segmentos —, preservando a AUD-JUNTO. O estudo não autoriza
  uma ordem nova de persistência sem a validação e a decisão
  correspondentes.

#### R12-CERT: a Root YE e a REVOGA
Decididas em 7/12/2026. A [R12-CERT-RAIZ](#r12-cert-raiz-fechada), a regra
geral, continua fechada como estava.
- **RAIZ-YE — (Y1), só para a ISRG Root YE**, com a ampliação no tempo
  aceita — como âncora, ela vale depois de o certificado cruzado pela X2
  vencer. A admissão segue condicionada à conferência da identidade
  criptográfica, da impressão, do `pathLen`, das restrições de nome, dos usos
  e do escopo de confiança; qualquer outra ampliação volta ao dono. **A Root
  YE não entra antes do tempo**, enquanto a cadeia de hoje funcionar. As
  âncoras aprovadas passam por uma revisão administrativa periódica.
- **REVOGA — a (a), ainda provisória**, reavaliada antes do mTLS, de
  certificados de longa duração ou de aplicações comerciais sensíveis; a
  ausência de revogação não é uma característica definitiva.

#### R13-CONSENT e ALC-TEMP (direção decidida)
Decidida em 7/12/2026: a **direção** [R13-CONSENT](#r13-consent) (b)+(c) e
[ALC-TEMP](#alc-temp) (b).
- A autoridade temporária tem: escopo explícito; prazo verificável; limite
  na autoridade de quem concede; revogação efetiva; auditoria da concessão,
  do uso, da expiração e da revogação; comportamento seguro depois de um
  reboot; nenhuma delegação implícita; e a reconfirmação pelo Gate quando
  couber. Ela não vira autorização genérica para qualquer operação
  sensível.
- A Pessoa consulta as operações feitas em nome dela, sem obter registros
  confidenciais de outros titulares.
- **Uma infraestrutura só** de confirmação segura, compartilhada com a (c)
  da DH-4.
- O consentimento específico por operação é uma evolução a especificar à
  parte.

### As decididas em 14/12/2026

O dono decidiu, em 14/12/2026, as cinco [C] do documento
[DECISOES-PENDENTES](DECISOES-PENDENTES.md), "exclusivamente nas condições
estabelecidas". A C-CANCEL7, a C-JANELA e a C-COMPACTA-ORDEM são
**interdependentes** e se desenvolvem e validam juntas. Cada entrada separa
três coisas: o que se **decidiu**, o que se **implementou** e o que se
**demonstrou**. Nenhuma garantia de hardware físico se afirma só pelo QEMU
ou pelo `swtpm`, e as limitações da I6.7 continuam escritas até a validação
das variáveis e das arquiteturas que faltam
([PLATAFORMAS](PLATAFORMAS.md#a-previsão-de-um-acréscimo-o-que-falta-antes-da-produção)).

**Na produção, nenhuma troca irreversível do PCR 7** — uma variável do
Secure Boot que não volta — enquanto os impasses administrativos conhecidos
(a confirmação que não passa, a compactação na janela, a C-CANCEL7) não
tiverem solução operacional segura (a condição do dono na
C-COMPACTA-ORDEM).

#### C-CANCEL7 (fechada)
- **Decidido.** (2): o kernel recusa o `cancel` executado num boot sob a
  `C_c` que muda o PCR 7, antes de qualquer alteração no journal, nos selos
  ou no contador do TPM, com o motivo e as opções seguras de recuperação.
  Não aprovada a exceção assinada (3). Preservar a revogação e a contenção.
- **Implementado** (o lote JANELA). `configuracao_nova::cancelar` recusa
  (`CONFLICT`, `CANCELAR_SOB_O_PCR7`, com as saídas: confirmar, ou voltar
  as variáveis, a raiz e, se mudou, o iniciador, e cancelar sob a `C_a`)
  pela condição pura `cancelar_recusa_pelo_pcr7` — num boot sob a `C_c`, o
  PCR 7 previsto dela diferente do guardado para a `C_a` —, antes de
  `anotar_com_as_configuracoes`, a primeira escrita. A revogação e a
  contenção não passam por ali.
- **Demonstrado** (QEMU e `swtpm`; o mecanismo, não o hardware físico). Na
  suíte, a recusa sob a `C_c`, sem mudar o estado da atualização, as
  configurações nem a geração, e o `cancel` da mesma `C_c` sob a `C_a`; a
  condição pura (só o PCR 7, só sob a candidata). Na bancada da
  atualização, nas duas arquiteturas, "o dbx cancelado num boot sob ele":
  a recusa sem escrever nada, a máquina de pé, a `C_c` abrindo de novo, e o
  `cancel` sob a `C_a` com as variáveis de antes. As mutações da condição
  (tirá-la; sem o `neste_boot`; pelo PCR 4; todo `cancel` sob a `C_c`)
  morrem.

#### C-JANELA (fechada)
- **Decidido.** (a): com uma `C_c` armada, o `policy.write` e o
  `policy.assign` recusam. A confirmação, as revogações e as contenções
  ficam; o `cancel` segue a C-CANCEL7. Validar a concorrência entre o
  `configure` e as mudanças da Policy, também a operação começada antes de
  a janela abrir. Investigar o residual M-1 das trocas legítimas de
  credencial, sem bloquear de forma indiscriminada as trocas de senha, as
  revogações e as operações de emergência.
- **Implementado** (o lote JANELA). `fora_da_janela_da_configuracao`, no
  começo dos executores do `policy.write` e do `policy.assign` — os dois
  únicos caminhos que mudam a política e os papéis em execução —, recusa
  (`CONFLICT`) com uma candidata no journal. Os executores rodam com a
  ordem das gravações na mão, a mesma em que o `configure` grava e
  atualiza o estado: a conferência é atômica com ele.
- **Demonstrado** (QEMU e `swtpm`). Na suíte, nas duas arquiteturas: os
  dois recusam na janela, também o pedido cujo desafio foi tirado antes do
  `configure`; a política não muda; um agente se registra e se revoga na
  janela; depois do `cancel`, as recusas de sempre. As mutações que tiram
  a recusa de cada um morrem.
- **O M-1, investigado.** A troca da própria senha de uma pessoa que a
  `C_c` muda, num boot da `C_a` depois do `configure`, tranca a
  confirmação, e precisa trancar: desfaz uma troca de credencial aprovada.
  Recusar na janela só a troca dessas pessoas — e não a de todas — fecharia
  o gatilho sem um bloqueio indiscriminado; é uma recusa nova, a (c)
  estreitada, que o dono não aprovou: foi a ele como a
  [C-M1](DECISOES-PENDENTES.md#8-c-m1--a-troca-de-senha-de-quem-a-c_c-muda-na-janela),
  sem implementar.
- **O que o adversário do lote achou** (14/12/2026; nada crítico nem alto):
  - **O impasse conjunto** (médio): sob a `C_c` que muda o PCR 7, a
    confirmação que não passa deixa a máquina sem `cancel`, `configure`,
    instalação, `policy.write` e `policy.assign`. Os gatilhos G1 (a
    compactação), G2 (a citação depois do `configure`), G3 (o
    `admin.revoke` na janela: o piso se confere no grupo de agora), G4 (o
    registro de eventos ausente) e G5 (o registro de 64 KiB ou mais, que o
    iniciador não entrega e o `configure` não confere) estão no
    [OPERACAO](OPERACAO.md), com a ordem segura. O que os fecha de fato é a
    C-COMPACTA-ORDEM (G1) e propostas novas; até lá, a condição do dono
    vale: **na produção, nenhuma troca irreversível do PCR 7**.
  - **A premissa da (a)** (médio): o `cancel` não é livre sob a `C_c` que
    muda o PCR 7; o aperto urgente da política ali só vem depois de
    confirmar. O procedimento de emergência está no ATUALIZACAO (as
    revogações e a contenção passam sempre).
  - **Baixos, corrigidos em [B]**: um agente revogado e registrado de novo
    muda de papel na janela (o texto diz agora o que o kernel recusa e o
    que não); o controle "só o PCR 4" do caso não testava nada (a condição
    virou pura, testada à parte); os textos e as mensagens que mandavam
    cancelar sob a `C_c` do PCR 7; o `cancel` sob a `C_a` cortado sem
    resposta (a ordem segura confere o estado antes de gravar as
    variáveis).

#### C-ORIGEM (fechada)
- **Decidido.** (o1)+(o4): a prova de origem pelos dados e pelo bilhete de
  criação do TPM, com `TPM2_CertifyCreation`, condicionada à demonstração
  das garantias: o comportamento com `TPM_RH_NULL`; o vínculo entre o
  objeto, o bilhete e os dados de criação; a origem e a geração do segredo
  protegido; a segurança do selo em dois estágios; a impossibilidade de
  trocar objetos ou evidências de criação; a resistência a journals antigos
  ou adulterados; as atualizações, as revogações, o `TPM2_Clear` e as quedas
  de energia. A prova de criação do objeto **não** prova que o segredo
  nunca existiu fora. Preservar o ICP-5, a identidade própria de cada
  dispositivo, a custódia e as invariantes fechadas; nenhuma raiz de
  confiança externa; as garantias do `swtpm` separadas das do TPM físico.
- **Implementado.** Ainda nada. O desenho (15/12/2026) achou um limite que
  pede a palavra do dono: a (o1) fecha a injeção de uma identidade com a
  partição zerada, mas não a com um journal forjado, e o que a prova aceita
  numa transição (uma atualização, um `configure`, um `cancel`) é a
  [C-ORIGEM-TRANSICAO](DECISOES-PENDENTES.md#10-c-origem-transicao--o-que-a-prova-de-origem-aceita-numa-transição),
  pendente. Sem ela seguem a sonda no `swtpm`, a primitiva do
  `TPM2_CertifyCreation` e a área nova do selo; as transições esperam.
- **Demonstrado.** Ainda nada.

#### C-PEDIR (fechada)
- **Decidido.** (a)+(b): os limites antes das recusas pertinentes do pedido
  nativo, e limites para os processos sem papel. Preservar os controles
  hierárquicos da AUD-INUNDA (processo, titular, global); impedir que
  vários processos ou sessões contornem os limites; preservar a
  identificação dos eventos agregados e a disponibilidade do coletor.
  Investigar os caminhos `Sessao` e `Remoto`. Não aprovadas a limitação de
  todos os pedidos nativos nem o encerramento automático dos processos.
- **Implementado** (14/12/2026). Uma Policy só e um Gate só: a decisão, o
  código e o motivo de cada recusa continuam os da decisão; muda só a ordem
  em que o gate consulta a taxa e o que se grava de uma recusa repetida.
  - **(a)** — `kernel/src/autorizacao.rs:3313-3348`: no pedido de um
    processo, as recusas de antes da decisão — a sessão de pessoa que
    acabou, o comando que só o canal do agente pede e o que o manifesto não
    declara — são escolhidas primeiro, e a recusa paga a ficha do papel de
    quem lançou o processo (`passar_pela_taxa`) **antes** de se gravar, como
    o processo contido (o precedente, mais abaixo no mesmo gate). O programa
    que insiste esgota a ficha e passa a ouvir `RATE_LIMIT`, que a taxa já
    agrega (a primeira de cada série e a soma). A recusa da taxa
    (`taxa_esgotada`) foi para antes do `match` (`:3276`), sem mudar.
  - **(b)** — o teto de quem não tem papel:
    `kernel/src/autorizacao.rs:1851` (`sem_taxa`: sem papel, com um papel
    que a política não tem, ou sem o principal da taxa — onde a taxa não se
    aplica) e `:1878` (`auditar_recusa`), usada nas recusas do processo
    sem taxa: as de antes da decisão (`:3345`), a do journal recusado
    (`:3473`), a da contenção (`:3504`), a da decisão (`:3710`, só quando
    recusa: a licença se grava sempre) e a do pedido inválido
    (`auditar_invalido`, `:3857`). Ela pede a vez aos **mesmos** baldes da
    AUD-INUNDA — `kernel/src/contrapressao.rs:468` (`teto_sem_papel`) e
    `:390` (`recusa_sem_papel`): o do processo (32/s, rajada 64), o do
    titular do nascimento (a identidade da COTA-SOMA, pelo
    `fios::identidade_do_processo`, `kernel/src/fios/mod.rs:4511`; vários
    processos e várias sessões do mesmo titular dividem o dele) e o de
    todos; na marca do anel, nenhuma vez. Os baldes são os das chamadas de
    sistema: as recusas e as chamadas de um processo somam no mesmo teto.
    Ninguém espera, nada é recusado por volume, nenhum processo é
    encerrado. Com a vez, a recusa se grava; sem ela, a **mesma recusa**
    volta ao processo sem registro, contada na série dele
    (`contrapressao::Serie`, uma vaga por processo que pode existir); a
    próxima que se grava leva a soma antes do motivo —
    `<n> contadas acima do teto; <motivo>` (`AGREGADO_SEM_PAPEL`, `:1862`) —
    no registro de sempre: quem (o processo, o programa e o titular), o quê
    (o método, o código e o motivo da última) e quantas. Um registro por
    ficha: a soma não gasta ficha a mais. As contadas vão também às contas
    da contrapressão (`Contas::sem_papel_contadas`). O formato do registro,
    a cadeia, o journal e a AUD-JUNTO não mudam.
  - **A investigação de `Sessao` e `Remoto`.** O `Sessao` sem aperto e com
    a chave revogada (`autorizacao.rs`, o braço `Chamador::Sessao`) grava
    antes de toda taxa, mas não é alcançável em volume por quem não tem
    privilégio: o canal só decifra e entrega pedidos depois de um aperto
    com uma chave do registro e da confirmação (`agent/seguro.rs`,
    `receber` e `apertar`), e a revogação (`seguro::revogar`) esquece a
    sessão, marca o aviso e fecha o transporte — sobram as linhas já
    decifradas de um quadro, um número limitado. O `Remoto` inativo (o
    braço `Chamador::Remoto`) é alcançável: um dispositivo **pareado**, com
    o enlace de pé, nomeia uma relação que não é do par — ou a de uma
    pessoa inativa — e cada pedido grava `DENY_NOT_AUTHENTICATED` antes de
    toda taxa, sem processo nem titular de nascimento a que o teto de (b)
    se aplique; a relação é escolhida por ele, e um teto por relação se
    contornaria trocando o número. É uma proposta [C] à parte (o titular
    seria a chave provada do dispositivo, uma semântica nova de limite para
    quem pede de fora): a [C-PEDIR-REMOTO](DECISOES-PENDENTES.md#6-c-pedir-remoto--o-dispositivo-pareado-sem-relação-válida),
    que também cobre o dispositivo com uma relação ativa cujo papel a
    política não tem. Também ficam antes da taxa, para quem **tem** a taxa
    de um papel: o conjunto fechado do domínio remoto, o `so_de_processo`
    da malha e o do fluxo (do agente com chave e do dispositivo com relação
    ativa), e o journal recusado (também do processo com papel). São do
    mesmo mecanismo da (a), mas a (a) aprovada é a do pedido nativo de um
    processo: a extensão foi ao dono como a
    [C-PEDIR-PAPEL](DECISOES-PENDENTES.md#7-c-pedir-papel--as-recusas-de-quem-tem-papel-antes-da-taxa).
    Nenhuma das duas está implementada.
  - **As contas.** As contadas e, delas, as **perdidas** vão ao
    `security.metrics` (`budget.syscall_waits.unprivileged_counted` e
    `unprivileged_lost`): com todas as vagas de série ocupadas, a nova
    toma a usada há mais tempo, e as recusas da que sai vão às perdidas
    (`Contas::sem_papel_perdidas`) — nenhuma some sem rastro (o achado 1 do
    adversário do lote). Um fio do kernel que pede pelo gate como processo
    — a hora, o enlace, o NSF — não passa pelo teto, nem quando a política
    não tem a linha do serviço dele: a contrapressão nunca é do kernel (o
    achado 2).
  - **Os residuais.** A série de um processo que para de pedir — ou acaba —
    sem que outra recusa dele volte a se gravar não vira registro: a soma
    vai no registro seguinte do mesmo processo, como a da taxa do papel, e
    só sai da vaga como perdida. Gravar o agregado pendente na morte do
    processo seria um registro novo no caminho da morte, fora da (b); fica
    como residual. Acima da taxa, a recusa do manifesto vira `RATE_LIMIT`:
    a regra do NSF do comando fora do manifesto continua a casar nas
    gravadas (as regras de motivo procuram por trecho), mas não lê a soma
    do agregado, e conta menos. A ficha que o programa gasta é a do
    principal de quem o lançou — o canal, a sessão —, dividida com os
    outros programas dele: o que já valia para o programa que exerce uma
    permissão declarada e para o contido.
- **Demonstrado** (15/12/2026, QEMU e `swtpm`, nas duas arquiteturas).
  Os dez casos `pedir:` (`kernel/src/testes/pedir.rs`):
  - o programa que insiste num comando não declarado: as recusas do
    manifesto gravadas ficam na taxa do papel, o resto ouve `RATE_LIMIT`, e
    a auditoria agrega;
  - o processo da pessoa que saiu e os processos de um agente revogado em
    duas sessões: no teto do processo e no do titular, a mesma recusa, e a
    soma das séries fecha com os pedidos;
  - os processos **vivos** de quatro sessões encerradas da mesma pessoa:
    o titular é o do nascimento (`identidade_do_processo`), e todos dividem
    o teto dele;
  - a marca do anel: a recusa só se conta, e o registro seguinte diz as
    contadas;
  - o papel que a política não tem e o pedido inválido: no mesmo teto;
  - a série que sai da vaga: contada como perdida;
  - o fio do kernel sem papel: cada recusa se grava, nenhuma se conta;
  - o controle: o processo contido paga a taxa antes da recusa, como antes.

  As mutações, uma de cada vez e restauradas, morrem todas: a taxa de volta
  para depois da recusa; o teto tirado; o teto contado sem o processo; o
  titular pela autoridade (pelo `de`, e pela `Autoridade` crua); a
  identidade do nascimento sempre `None`; a soma da série perdida; a série
  que não zera; a decisão sem teto; a marca do anel ignorada; o `sem_taxa`
  só com o papel ausente; o pedido inválido sem teto; as perdidas sem
  conta; e o fio do kernel de volta ao teto. O journal recusado não tem
  gancho de teste (`persistencia.rs`, `revogacoes_desconhecidas`): o teto
  ali é o mesmo `auditar_recusa`, sem caso próprio. O adversário do lote
  (15/12/2026, só leitura) não achou nada crítico nem alto; os dois achados
  [B] e os quatro casos que faltavam entraram no lote.

#### C-COMPACTA-ORDEM (direção decidida)
- **Decidido.** A direção (ii), a ordem nova do estado da atualização na
  base, no lugar de manter a (i) indefinidamente, coordenada com a
  P-HISTORIA e a C-COMPACTA, sem mudanças incompatíveis nem retrabalho na
  persistência. Validar junto o cenário da recusa de hoje com a C-CANCEL7
  depois de uma troca irreversível do PCR 7 (a máquina sem confirmar,
  cancelar nem atualizar). Preservar a atomicidade da AUD-JUNTO, as lápides
  e as revogações, a ordem lógica das operações, a compatibilidade A/B e o
  piso da atualização, a recuperação das quedas e a equivalência da
  reconstrução antes e depois da compactação. Investigar o residual B-1.
  **Até a validação, a recusa de hoje fica como proteção.**
- **Implementado** (14/12/2026). A compactação acha o registro do
  `configure` da candidata de agora e escreve o estado da atualização
  **no lugar dele** na história da base, numa parte só dele, selada à
  parte e marcada (o motivo `base no configure`); sem candidata, ou sem
  achar o registro, no fim e sem a marca, como antes. A leitura só confia
  na posição com a marca: a base sem ela — de uma versão de antes, ou da
  que não achou o registro — continua recusando a confirmação, e **a
  recusa de hoje fica como proteção** para ela. Nenhum grupo de autoridade
  se parte (cada mudança na parte das decisões dela, a AUD-JUNTO), nenhuma
  lápide ou revogação sai, e o `ATUALIZACAO_ESTADO` nunca é copiado de uma
  base para outra: só a compactação escreve a marca. Uma versão de antes
  ignora a marca e recusa: a volta A/B falha fechada.
  - **A revisão adversarial** (Opus, esforço máximo, só leitura) achou um
    **alto** e um **médio**, os dois [B] e corrigidos no lote:
    - **A1 (alto):** a base sem a marca ganhava a marca na compactação
      seguinte — a primeira passada aceitava como o `configure` a parte de
      base com o estado no fim —, e a ordem perdida voltava a parecer
      íntegra: a confirmação passava onde devia recusar, também na ida e
      volta A/B. Agora só conta como o `configure` um registro de operação
      ou a parte de base marcada.
    - **A2 (médio, de antes do lote):** as duas passadas da compactação
      leem o disco e não se comparavam — uma leitura que parasse antes
      tiraria da base o fim da história, lápides e revogações incluídas,
      ou a última política. Agora as duas têm de dar o mesmo, e tudo o que
      a persistência gravou; senão, a compactação falha sem fechar a base.
      A conferência achou na suíte o caso dela: o limite que a suíte põe no
      tamanho das regiões, encolhido depois de o journal crescer, cortava a
      leitura da região de agora, e a base saía sem o fim (ali, só
      auditoria). A região de agora se lê agora inteira; o limite vale só
      para a de destino.
    - **A3 (baixo):** o `selar()` depois do estado é necessário; o de antes
      e o `vista == candidata` são equivalentes em produção (a memória e o
      journal só mudam juntos, com a ordem na mão), documentados.
  - **O resíduo B-1** não se alarga: a base marcada dá o mesmo veredito da
    confirmação que o journal sem compactação, e o A1, que o alargava, está
    fechado. A C-JANELA não o fecha (o `agent.register` e o
    `person.register` ficam livres na janela); fechá-lo seria uma recusa
    nova na confirmação — registrado, sem proposta.
- **Demonstrado** (a suíte, nas duas arquiteturas). Uma política gravada
  depois do `configure`, compactada duas vezes, continua depois dele, e a
  confirmação recusa **por ela**, não pela compactação; sem citação, a
  confirmação **passa depois de duas compactações** — o gatilho G1 do
  impasse conjunto com a C-CANCEL7 deixou de existir para a base nova —;
  a base na ordem de antes recusa, e continua recusando depois de
  recompactada na ordem nova e na ida e volta; e a compactação com as duas
  leituras diferentes, ou com as duas iguais e um registro a menos que o
  gravado, falha sem fechar a base, e a seguinte passa. As
  mutações: o teste da marca tirado ou sempre verdadeiro, o estado de
  volta no fim, o `selar()` de depois tirado, o primeiro `configure` em vez
  do último, a parte de base sem a marca contada como o `configure` (A1),
  a comparação das duas leituras e a contagem tiradas (A2) — mortas; o `vista == candidata` tirado sobrevive, equivalente
  (acima). **Não demonstrado**: a falha real de um disco que devolve outra
  coisa na segunda leitura (o caso a simula na contagem), e a subida da
  versão de antes com uma compactação dela na janela, que fica no G1 — o
  custo aceito: reinicie antes que o coletor de antes compacte.

### As decididas em 15/12/2026

O dono decidiu, em 15/12/2026, as cinco [C] novas do
[DECISOES-PENDENTES](DECISOES-PENDENTES.md#as-novas-pendentes-achadas-na-implementação-de-14122026),
"exclusivamente nas alternativas e condições estabelecidas". Foram duas
mensagens:
- a primeira decidiu a C-PEDIR-REMOTO, a C-PEDIR-PAPEL e a C-M1;
- a segunda, a C-ACEITE-CONSOLE e a C-ORIGEM-TRANSICAO, e a ordem dos
  macro-lotes: ML-0 → ML-1 → ML-3 → ML-4 → ML-2 → ML-5.

O objetivo é concluir o M1, o handoff seguro entre dois Dukes, sem
atrasá-lo. Se uma dependência técnica, ou um risco de disponibilidade ou
de segurança, pedir que parte do ML-2 venha antes do ML-4, o trabalho se
reorganiza dentro do escopo autorizado, com a justificativa escrita.

**Não é preciso implementá-las já.** O dono as organiza pelas dependências,
pelos riscos e pelos objetivos:
- a C-PEDIR-REMOTO e a C-PEDIR-PAPEL podem formar um lote integrado (a
  proteção da auditoria e o controle de carga), com os testes, as
  evidências e o critério de aceitação de cada uma identificáveis;
- a C-M1 entra no lote da segurança da configuração e da atualização.

Cada entrada separa, como nas de 14/12, o **decidido**, o
**implementado** e o **demonstrado**.

#### C-PEDIR-REMOTO (fechada)
- **Decidido.** (r1)+(r2):
  - o limite das recusas de quem pede de fora pela identidade
    criptográfica comprovada do dispositivo;
  - o fim da sessão quando a relação que o pedido informa não é do
    dispositivo.
- **As condições:**
  - uma reconexão não zera os limites;
  - a relação legítima de uma pessoa inativa não encerra a sessão
    sozinha;
  - os dispositivos legítimos, os serviços essenciais e as operações
    locais continuam disponíveis;
  - os eventos agregados, contados e descartados continuam observáveis;
  - validar contra a abertura repetida de sessões, a relação forjada e o
    esgotamento dos recursos globais;
  - nenhuma autoridade nova, nem autorização paralela.
- **Implementado:** nada ainda.
- **Demonstrado:** nada ainda.

#### C-PEDIR-PAPEL (fechada)
- **Decidido.** (p1): os mecanismos de taxa que já existem estendidos às
  quatro recusas de quem tem papel que se gravavam antes da taxa: o
  conjunto fechado do domínio remoto, o `malha::so_de_processo` e o
  `fluxo::so_de_processo` (a `Sessao` e o `Remoto`), e o journal recusado
  (todo chamador com credencial e taxa).
- **As condições:**
  - o Gate e a Policy continuam os únicos mecanismos de autorização;
  - nenhuma permissão a mais;
  - a revogação e a contenção preservadas;
  - as recusas agregadas, contadas e rastreáveis;
  - validar os chamadores, os limites e a concorrência nas duas
    arquiteturas;
  - nenhuma limitação fora do escopo aprovado.
- **Implementado:** nada ainda.
- **Demonstrado:** nada ainda.

#### C-M1 (fechada)
- **Decidido.** (m1): com uma configuração pendente, a troca e a rotação
  de credencial ficam suspensas **só para as pessoas que ela muda**.
- **As condições:**
  - ninguém mais é restrito;
  - a revogação, a suspensão de credenciais e a contenção emergencial
    continuam;
  - atômico e seguro sob concorrência;
  - o normal volta depois da confirmação ou do cancelamento, pelas regras
    de autoridade vigentes;
  - validar as interações com a C-CANCEL7, a C-JANELA e a
    C-COMPACTA-ORDEM;
  - continua vedada a troca irreversível do PCR 7 enquanto houver impasse
    operacional relevante sem solução segura demonstrada.
- **Implementado:** nada ainda.
- **Demonstrado:** nada ainda.

#### C-ACEITE-CONSOLE (fechada)
- **Decidido.** A (B): o kernel marca a entrega de uma sessão de pessoa
  com a proveniência que ele conhece — o console e se a linha foi
  executada no físico com o console por cima. O acolhedor exige as duas.
  A ativação do console seguro limpa a linha, e o kernel administra o
  `nonce`.
- **As condições:**
  - a proveniência é só do kernel: nenhum programa, agente,
    pseudo-terminal ou dispositivo remoto a fornece, muda ou forja;
  - o `nonce` vinculado sem ambiguidade ao pedido, ao titular, ao destino
    e ao contexto do handoff, de uso único e com prazo verificável;
  - validar contra a repetição, a troca de contexto, a reutilização de um
    aceite e as corridas;
  - as garantias da DH-4, da I-1, da DT-1 e da SAS-VAL preservadas;
  - o Gate e a Policy intactos, sem autoridade nova;
  - as validações por comportamento, as mutações e o adversário, nas
    duas arquiteturas.
- **A (C), a pergunta do próprio kernel,** fica como evolução futura com a
  R13-CONSENT, **sem** autorização para antecipá-la.
- **Implementado:** nada ainda. É o macro-lote ML-4.
- **Demonstrado:** nada ainda.

#### C-ORIGEM-TRANSICAO (fechada)
- **Decidido:**
  - **C1, (t1),** como solução intermediária: o conjunto de criadores
    aceitos do journal, com a detecção O2 e a re-selagem na medição de
    agora;
  - **C2:** recusar a abertura de uma identidade O2 sem journal válido;
  - **P1, (i):** os criadores aceitos gravados em cada escrita da área do
    selo;
  - **(t3):** só investigação e estudo, sem custódia nova nem
    implementação definitiva.
- **As condições:**
  - escrever que a (t1) **não** elimina a injeção acompanhada de um
    journal forjado;
  - não dar à detecção O2 garantia que não se demonstrou;
  - a re-selagem não eleva sozinha uma identidade de origem duvidosa a
    comprovadamente autêntica;
  - preservar a origem, a geração, a custódia, a revogação, a A/B, o
    ICP-5 e a persistência;
  - demonstrar a resistência à troca de objetos e de evidências, à perda
    do journal, aos cortes de energia e às transições inconsistentes;
  - preservar as garantias aprovadas da C-ORIGEM;
  - separar com rigor o que se demonstrou no `swtpm` do que se demonstrou
    num TPM físico;
  - se a (t1) não puder satisfazer uma condição, o conflito vai ao dono
    antes de consolidar a implementação.
- **A C3 não está aprovada.** Se a sonda P12 falhar, a decisão específica
  vai ao dono, com as evidências, as alternativas e os impactos.
- **Implementado:** nada ainda. A sonda e os incrementos 1 a 4 da
  C-ORIGEM vão no macro-lote ML-5.
- **Demonstrado:** nada ainda.

