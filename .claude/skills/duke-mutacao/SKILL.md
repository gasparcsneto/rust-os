---
name: duke-mutacao
description: Como rodar as mutações do Duke OS (CLAUDE.md 3.4 e o V4 de 7.2) — uma de cada vez, sempre restauradas, com a rodada de base, e o que fazer com a que sobrevive.
---

# As mutações

A regra é a do `CLAUDE.md` (3.4, 7.2 V4); aqui está o procedimento.

1. **A base primeiro:** uma rodada sem mutação, por arquitetura, dos casos
   que vão julgar as mutações. Sem a base verde, uma mutação "morta" não
   prova nada.
2. **Uma mutação de cada vez.** Registre antes, num arquivo de trabalho fora
   da árvore: o arquivo, a linha, o que muda, e o caso que deveria matá-la.
3. **Aplique, rode, restaure.** Antes de mutar, o arquivo tem de estar
   limpo (`git diff <arquivo>` vazio: commite ou guarde o trabalho antes),
   porque a restauração descarta tudo nele. Rode os casos (V2, com o filtro
   de 7.4). Restaure com `git checkout -- <arquivo>` e confira `git status` limpo
   antes da próxima. **Uma mutação aplicada nunca entra num commit** (3.2).
4. **Vale a última rodada** de cada mutação.
5. **A que sobrevive se investiga:**
   - um teste fraco ganha reforço (um commit `test:`), e a mutação roda de
     novo até morrer;
   - um código equivalente se explica e se documenta (no relatório e, se
     for útil a quem vier depois, num comentário no código).
6. **As séries longas** vão num script desacoplado, uma mutação por vez, com
   o resultado de cada uma num arquivo; o agente espera numa chamada só
   (6.2).

O relatório traz a lista: cada mutação, o caso que a matou ou a explicação
da equivalência, e a arquitetura.
