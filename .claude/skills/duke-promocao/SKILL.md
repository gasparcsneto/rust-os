---
name: duke-promocao
description: Como promover o compilador oficial do Duke OS para um nightly novo (CLAUDE.md 4.3 e docs/COMPILADOR.md) — o canário, as medidas contra o oficial e o commit da promoção.
---

# A promoção do compilador

A regra é a do `CLAUDE.md` (4.3) e o texto integral, o de
`docs/COMPILADOR.md` (4.1 a 4.4). Leia os dois antes. É uma decisão [B]; uma
mudança de arquitetura ou de segurança que o compilador novo force é [C], e
para ali.

1. **O canário** com o candidato: `.github/workflows/canario.yml` pelo
   disparo manual (`workflow_dispatch`) com o canal pedido. Ele tem de
   passar; o relatório dele traz a versão e os tamanhos.
2. **As medidas, contra o oficial** — rodadas **não oficiais** da suíte com
   o candidato, com `DUKE_OUTRO_COMPILADOR=1`:
   - o uso de pilha da rodada da hora, nas duas arquiteturas;
   - o tamanho do kernel e dos programas (o `gestor` está perto do teto) —
     do relatório do canário;
   - a duração da suíte e o desempenho que importar.

   Os números do oficial saem da proveniência e dos logs da CI. Uma
   regressão se investiga antes: a causa entendida, e corrigida ou aceita
   por escrito.
3. **Os ajustes antes**, em commits próprios quando possível: os lints do
   Clippy, a formatação.
4. **O commit da promoção**, sozinho e revisável: troca juntos o
   `rust-toolchain.toml` da raiz, o `sdk/modelo/rust-toolchain.toml` e a
   versão escrita em `CLAUDE.md` 4.1 (o canal, o `rustc -V` e o `cargo -V`).
   O `cargo xtask invariantes` confere que o canal é o mesmo nos dois
   arquivos e que o `CLAUDE.md` o cita.
5. **A CI completa verde** no commit da promoção, confirmando as medidas.
6. **O toolchain antigo sai da máquina:** `rustup toolchain uninstall <canal
   antigo>` (3.3).

O relatório traz os dois compiladores, as medidas lado a lado e a CI.
