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
2. **A lista do caso, fora da árvore** (o `bisect` troca o checkout a cada
   passo), com o nome inteiro, como a suíte o imprime, e nunca num commit
   (3.2):
   ```sh
   printf '%s\n' '<o nome do caso que reprovou>' > /tmp/caso.txt
   ```
3. `git bisect start <ruim> <bom>` e
   `git bisect run env DUKE_CASOS=/tmp/caso.txt cargo xtask test --arch <arq>`.
   O código de saída do `cargo xtask test` é o que o `bisect run` lê: `0`
   quando passou, `1` quando reprovou — também quando o commit não compila
   ou o filtro não se lê. Cada passo é uma compilação incremental e um caso
   só. O filtro existe desde o `f941713`: o `<bom>` tem de ser posterior a
   ele e ter o caso. A receita completa está em `docs/DEPURACAO.md`, na
   bissecção.
4. `git bisect reset` no fim, e confira que a árvore voltou limpa.
5. **Um caso que depende do tempo** (ver `docs/FALHAS.md`, "Em toda área")
   pode reprovar ao acaso: rode o caso mais de uma vez em cada ponta antes
   de bissectar, e desconfie de um resultado que muda.

A correção é um `fix:` normal (1.9), com a regressão testada, e uma linha
em `docs/FALHAS.md`.
