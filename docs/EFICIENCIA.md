# A eficiência do desenvolvimento

A linha de base de 15/12/2026 e os indicadores da seção 7 do
[`CLAUDE.md`](../CLAUDE.md#7-os-lotes-e-a-validação-progressiva) (os lotes
e a validação progressiva). Os números saem:
- dos registros das rodadas locais, `resumo.txt` e os horários dos logs de
  cada série;
- da API da CI, as durações dos jobs e as conclusões dos runs;
- do `git log`;
- de `.claude/medir-consumo.py` (6.5).

Nada aqui é estimado sem dizer que é.

## A linha de base (15/12/2026)

### A série local completa

Antes da seção 7, toda publicação esperava a mesma série, no mesmo
contêiner de 4 núcleos, uma rodada de cada vez. É a série do `fedf90b`
(a C-PEDIR), de 04:51 a 12:05 UTC:

| Passo | Minutos |
|---|---|
| o job de lints | 3 |
| a suíte do x86_64 (1341 casos) | 107 |
| a suíte do aarch64 (1327 casos) | 80 |
| a `identidade` no x86_64 | 19 |
| a `identidade` no aarch64 | 63 |
| a `atualizacao` (três cenários de troca) no x86_64 | 43 |
| a `atualizacao` (os mesmos) no aarch64 | 119 |
| **total** | **434 (7h14)** |

As bancadas (`identidade` e `atualizacao`) são 244 minutos, 56% da série.
Elas rodavam em todo lote, também nos que não tocam o TPM, a identidade
nem a atualização: o C-PEDIR (o Gate) e o handoff (a malha). E as bancadas
da área desses lotes (`enlace`, `fluxo`, `sdk`) não estavam na série.

### A CI

- **Por push:** 50 jobs e 1719 minutos de máquina, uns 28,6 h (a CI 636).
  A duração é de umas 2h30, presa à `Atualização (aarch64, 3/3)`, de 120
  minutos.
- **De 30/11 a 15/12:** 77 runs, 8335 minutos de duração somada. **24
  vermelhos (31%)**.
- **Os jobs que caíram nos 12 últimos runs vermelhos:**

  | Job | Vezes |
  |---|---|
  | `Tela virtio-gpu` | 5 |
  | a suíte de depuração | 4 |
  | o `iniciador` do ARM | 2 |
  | a `Identidade` do ARM (o firmware do runner) | 2 |
  | a suíte de release | 1 |
  | a `Persistência` | 1 |
  | os lints | 1 |

  A série local não roda a `Tela virtio-gpu`, o `iniciador`, a release nem
  a `Persistência`. Das 16 falhas de job, 9 estavam em jobs que ela não roda. O
  que ela achava e a CI também acharia saiu dela 7h14 antes, ao custo de
  rodar tudo duas vezes no mesmo SHA.
- **As causas registradas** (as notas de cada CI):
  - as regressões de verdade: a ordem da CRB na I4.1; o injetor de falhas;
    a corrida da tela das CIs 623 e 624;
  - os casos que mediam tempo num hospedeiro carregado: a CI 637;
  - o ambiente do runner: o AAVMF 2025.11 da CI 628.
- **Só 5 dos 76 pushes** mudaram só texto (`.md`): agrupar o texto rende
  pouco, mas nada custa.

### O código e os commits

- **Desde 30/11:** 304 commits, dos quais 42 `feat`, 70 `fix`, 75 `test`,
  33 `hardening` e 79 `docs`.
- **O filtro da suíte, até o ML-1,** editava `kernel/src/testes.rs` na
  árvore (substituído pelo `DUKE_CASOS`, em "As medidas"):
  - a árvore fica suja durante a rodada filtrada, e nada mais se edita
    nela;
  - o filtro não pode ir para um commit (3.2).

### O consumo (`medir-consumo.py`, a sessão inteira até 15/12)

- **Por papel:** o especialista fez 13,9 mil chamadas, o adversário 9,0
  mil, os outros agentes 8,7 mil, o revisor 2,6 mil e o coordenador 1,4
  mil.
- **Os subagentes** são 95% das chamadas.
- **Depois da seção 6 (30/11)**, as chamadas por dia caíram de 3,5–6,5 mil
  para 0,3–1,7 mil.

## Os indicadores

Cada lote registra, no relatório (1.12):

| Indicador | Como se mede |
|---|---|
| o tempo por entrega validada | do primeiro commit do lote à CI verde do SHA dele |
| as rodadas completas locais | as séries do V3 e as rodadas das bancadas, com os minutos de cada uma |
| as CIs | os runs e os minutos de máquina (a API da CI), e quantos para chegar ao verde |
| as regressões | as CIs vermelhas do lote, com a causa: regressão, caso instável ou ambiente |
| o tempo para achar a causa | da CI vermelha ao commit da correção |
| o consumo | o `medir-consumo.py`, por papel e por modelo, dividido pelas entregas validadas |

**A comparação** é com a linha de base acima: 434 minutos de série por
lote, 31% das CIs vermelhas e um push por lote.

## As medidas

### ML-0 — o handoff (I-4a, HO-I1) e as correções da CI 637

O primeiro V3 no formato da seção 7, no `e08edca`, de 15:42 a 20:27 UTC:

| Passo | Minutos |
|---|---|
| o job de lints | 4 |
| a suíte do x86_64 (1346 casos) | 104 |
| a suíte do aarch64 (1332 casos) | 85 |
| a `enlace` | 15 |
| a `pareamento` | 17 |
| a `fluxo` | 34 |
| a `sdk` | 26 |
| **total** | **285 (4h45)** |

São 149 minutos menos que a linha de base (434), e as bancadas são as da
área do lote, a malha, e não mais as do TPM e da atualização, que o lote não
toca.

### ML-1 — as ferramentas

- **O filtro sem editar a árvore** (`DUKE_CASOS`, 7.4): a rodada filtrada
  compila um kernel próprio, anunciado e conferido pelo `xtask`, e a árvore
  fica livre durante ela. Ele substitui o filtro que editava
  `kernel/src/testes.rs` (acima).
- **O reequilíbrio da `Atualização (aarch64)`**, pelos tempos dos cenários
  na CI 637 (os jobs de 112,6, 112,0 e 99,7 minutos, em 3 partes): 4 partes,
  com os cenários reordenados para somarem 80, 77, 81 e 79 minutos, e o x86
  82 e 79 nas 2 dele. A soma é uma previsão, a partir dos tempos de cada
  cenário; a duração medida sai da CI do lote.
- **Medido na CI 639** (o `756705e`, 50 de 50 verdes, 2h26): as 4 partes
  do aarch64 levaram 82, 88, 85 e 83 minutos (eram até 112 em 3), e as 2 do
  x86, 80 e 88. A CI inteira não encurtou: a `Identidade (aarch64)` esperou
  uns 70 minutos por uma máquina da CI e acabou às 2h26. O gargalo passou da
  `Atualização` para a fila das máquinas, com 51 jobs.
- **O V3 do ICM** (o `6fead01`, só ferramentas e texto: as suítes, sem
  bancadas), de 04:20 a 08:40: os lints em 7 minutos, a suíte do x86_64 em
  139 e a do aarch64 em 114 — 4h20. A suíte do x86_64 levou 35 minutos mais
  que no V3 do ML-0 (104), na mesma máquina; a causa não foi medida.

## A medição do mapa de contexto

O mapa de contexto ([`docs/MAPA.md`](MAPA.md), o `CONTEXTO.md` de cada
pacote, [`docs/FALHAS.md`](FALHAS.md), o modelo de pedido em
`.claude/PEDIDO.md` e as skills de `.claude/skills/`) entrou em 15/12/2026,
e a seção 4 do `CLAUDE.md` passou para [`docs/COMPILADOR.md`](COMPILADOR.md)
(o `CLAUDE.md` foi de 37,4 kB a 31,4 kB). A parte 4 do mapa conta os bytes
que cada área pede para ler; isso não é o consumo. O consumo se mede assim,
com o `medir-consumo.py` (6.5):

- **A tarefa:** a mesma, nas duas rodadas, e de verdade — por exemplo um
  achado pequeno de uma área crítica, com o especialista, o adversário e o
  revisor —, com o mesmo modelo e o mesmo esforço por papel.
- **A rodada A, sem o mapa:** os pedidos aos agentes no formato de antes, sem
  citar `docs/MAPA.md` nem os `CONTEXTO.md`.
- **A rodada B, com o mapa:** os pedidos pelo `.claude/PEDIDO.md`.
- **O que se anota, das duas:** as chamadas e os tokens por papel (entrada,
  escrita e leitura do cache, saída); os achados do adversário e do revisor;
  as rodadas até o V3 verde; e o que um agente deixou de ler e fez falta.
- **O critério:** o mapa fica se a rodada B gasta menos por entrega validada
  **sem** perder achados nem qualidade (5.5). Um achado que só a rodada A fez
  pesa mais que a economia: a rota que faltou entra na tabela `AREAS`, e a
  medida se repete.

### A primeira medição (16/12/2026)

- **A tarefa:** o adversário do `d927f42` (a HO-RELOGIO e a HO-D1, área
  crítica: Gate e Policy), só leitura, Opus com esforço alto nas duas
  rodadas, lançadas juntas. A rodada A com o papel de antes do mapa e a
  ordem de não ler o mapa; a B com o papel de agora e o pedido pelo
  `PEDIDO.md`.
- **O consumo** (das transcrições, cada mensagem uma vez):

  | | A, sem o mapa | B, com o mapa |
  |---|---|---|
  | chamadas | 70 | 76 |
  | escrita do cache | 213.596 | 218.677 |
  | leitura do cache | 10.715.256 | 12.099.574 |
  | saída | 53.487 | 56.318 |
  | duração | 8,8 min | 9,9 min |

- **Os achados:** a A, dois baixos e três informativos; a B, um médio, dois
  baixos e um informativo. Em comum, a troca de imagem com o evento na
  fila. Só a B: a raiz antiga que perde o `system.uptime` (o médio) e o
  `icp` sem `time.read`. Só a A: o armamento aceito sem o registro da
  execução.
- **O resultado:** a B gastou mais (cerca de 9% de chamadas e 13% de
  leitura do cache) e achou mais, e o achado médio só ela fez. Nenhuma
  economia por entrega se demonstrou, e a B deixou de fazer um achado da
  A. Pelo critério, nada se economiza: as rotas que a B precisou procurar
  fora do pedido — os manifestos de `programas/src/bin`, a regra do
  manifesto do NSF e `docs/ATUALIZACAO.md` — entraram na rota do Gate
  (`AREAS`). O achado que só a A fez não foi de rota: os arquivos estavam
  na rota da B. Uma medição é uma amostra; a próxima tarefa crítica a
  repete.
