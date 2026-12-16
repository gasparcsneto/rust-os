---
name: duke-bisseccao
description: Como achar o commit que introduziu uma regressão no Duke OS com git bisect run e o V2 do caso que reprovou (CLAUDE.md 7.4).
---

# A bissecção de uma regressão

A regra é a do `CLAUDE.md` (7.4): `git bisect run` com o V2 do caso que
reprovou. Ela só funciona porque cada commit do lote passa no V1 (7.1).

1. **Confirme a reprovação** no SHA ruim, e ache um SHA bom (a ponta do
   lote anterior com V5 verde, em geral). Antes, veja `docs/FALHAS.md`: a
   causa pode já ser conhecida.
2. **Um script de um caso só**, fora da árvore (por exemplo em
   `/tmp/bissecta.sh`), que sai com 0 quando o caso passa, 1 quando
   reprova, e 125 quando o commit não compila:
   ```sh
   #!/bin/sh
   cargo xtask build --arch <arq> || exit 125
   # o caso que reprovou, filtrado (7.4); o filtro temporário, se for ele,
   # se aplica e se desfaz aqui dentro, e nunca vai para um commit (3.2)
   cargo xtask test --arch <arq> > /tmp/bissecta.log 2>&1
   grep -q '<a linha que diz que o caso passou>' /tmp/bissecta.log
   ```
3. `git bisect start <ruim> <bom>` e `git bisect run /tmp/bissecta.sh`.
   Cada passo é uma compilação incremental e um caso só.
4. `git bisect reset` no fim, e confira que a árvore voltou limpa.
5. **Um caso que depende do tempo** (ver `docs/FALHAS.md`, "Em toda área")
   pode reprovar ao acaso: rode o caso mais de uma vez em cada ponta antes
   de bissectar, e desconfie de um resultado que muda.

A correção é um `fix:` normal (1.9), com a regressão testada, e uma linha
em `docs/FALHAS.md`.
