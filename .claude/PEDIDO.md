# O pedido a um agente

O modelo do pedido que o coordenador manda a um especialista, a um
adversário ou a um revisor (`CLAUDE.md`, 1.4 e 6.2). O agente começa sem o
contexto do coordenador: o pedido tem de bastar, e tem de ser delimitado —
os arquivos e as linhas, não a releitura de documentos inteiros.

```
PAPEL: especialista | adversário | revisor — modelo e esforço (6.1)

OBJETIVO: uma frase — o que existe no fim que não existia antes.

ÁREA: a área de docs/MAPA.md (parte 1) — crítica ou não (7.1).

LEIA (só isto, pelas linhas):
- <pacote>/CONTEXTO.md dos pacotes tocados;
- <arquivo>:<linhas> do código;
- <docs/X.md> l. A–B (o índice está em docs/MAPA.md, parte 2);
- as decisões que valem: <id> (docs/DECISOES.md l. N);
- as falhas já vistas na área: docs/FALHAS.md, a seção dela.
Em área crítica (7.1), a decisão que vale e o documento dela se leem
inteiros, não só pelas linhas; e o código que toca o Gate, a Policy ou a
autoridade se segue aonde ele for, além da rota.

O QUE JÁ SE APUROU: o que o coordenador ou um agente anterior achou, com as
referências — para ninguém repetir a investigação.

ESCOPO: o que muda (arquivos) e o que NÃO muda.

DECISÕES: as [A] que se usam; as [B] que o agente decide; qualquer [C]
para o trabalho naquele ponto e volta ao coordenador (1.6).

INVARIANTES: as de 1.7 que o escopo toca, nominalmente.

VALIDAÇÃO: o nível pedido (V1, V2, V4) e os casos ou bancadas (7.2, 7.3);
as mutações, quando couber (3.4).

DEVOLVA: o que mudou (os commits ou o patch), a evidência (os comandos e os
resultados, por grep, não logs inteiros), o nível de validação que cada
parte alcançou, os problemas achados, e o que ficou para depois.
```

## As regras do mapa

- **O mapa aponta; não decide.** As invariantes (1.7), as decisões fechadas
  e a validação (7.2) valem como sempre. Nenhum nível de validação muda
  porque o agente leu menos.
- **Na dúvida, leia o documento inteiro**, como na dúvida se roda a bancada
  (7.3). O mapa é o começo da leitura, não o teto dela: uma rota que faltou
  — um arquivo, uma decisão, uma falha — se corrige na tabela `AREAS` de
  `.claude/mapa-de-contexto.py`, e o mapa se gera de novo.
- **O mapa desatualizado não vale:** `python3 -I
  .claude/mapa-de-contexto.py --conferir` antes de confiar nas linhas.
- **Uma falha nova vira memória:** o `fix:` de uma regressão, de uma CI
  vermelha ou de um achado do adversário acrescenta uma linha em
  `docs/FALHAS.md`, na área dela.
