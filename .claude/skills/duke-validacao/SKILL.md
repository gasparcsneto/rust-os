---
name: duke-validacao
description: Os níveis de validação do Duke OS (V1 a V5, CLAUDE.md 7.2) com os comandos de cada um — use antes de cada commit (V1), durante a implementação (V2), no fim de um lote antes do push (V3) e depois do push (V5).
---

# A validação do Duke, nível a nível

A regra é a do `CLAUDE.md` (7.2, 7.3, 3.2, 4.1); aqui estão os comandos.
Esta skill não muda nenhum critério: se ela e o `CLAUDE.md` divergirem, vale
o `CLAUDE.md`, e a skill se corrige. Todo comando roda com o compilador
oficial (4.1), sem `+toolchain`; o relatório registra o `cargo xtask
compilador`.

## V1 — a cada mudança, e em cada commit do lote

Nos pacotes que mudaram:

```sh
cargo fmt --all -- --check                     # e o fmt dos workspaces tocados (abaixo)
cargo clippy -p <pacote> --all-targets -- -D warnings
cargo test   -p <pacote>
```

- O `protocolo` vai com `--features alloc` (o clippy) e os testes do
  hospedeiro com `--features protocolo/alloc,atualizacao/assinar`, como na
  CI.
- **O kernel**, nas configurações que a mudança toca, das quatro:
  `cd kernel && cargo clippy --target <alvo> -- -D warnings`, com e sem
  `--features modo-teste`, nos alvos `x86_64-unknown-none` e
  `aarch64-unknown-none-softfloat`.
- **O iniciador e a bancada-efi:** `cargo clippy --target <alvo> -- -D
  warnings` em `x86_64-unknown-uefi` e `aarch64-unknown-uefi`.
- **Os programas:** `cargo clippy --release --target <alvo> -- -D warnings`
  nos dois alvos do kernel.
- Mudou um `.md` de `docs/` ou o README: `python3 -I
  .claude/mapa-de-contexto.py --conferir` (e, se acusar, gere e commite).

## V2 — durante a implementação

Os casos da suíte dos subsistemas afetados, filtrados, na arquitetura do
código mudado (as duas, se ele é comum):

```sh
cargo xtask test --arch x86_64     # e/ou --arch aarch64
```

O filtro é o `DUKE_CASOS=<arquivo> cargo xtask test --arch <arq>`, um nome
de caso por linha (7.4). A lista mora fora da árvore e nunca entra num
commit (3.2); a CI não a usa (`cargo xtask invariantes` confere). Uma suíte
filtrada nunca conta como a inteira.

## V3 — no fim do lote, uma vez, no SHA do lote; o push só depois

1. **O job de lints inteiro**, como `.github/workflows/ci.yml` o roda: a
   formatação dos seis lugares (`cargo fmt --all -- --check` na raiz, em
   `iniciador`, `bancada-efi`, `programas` e `kernel`, e `rustfmt --edition
   2024 --check sdk/modelo/src/main.rs`); os testes do hospedeiro; o clippy
   de tudo; `cargo xtask invariantes`; e o `cargo doc --no-deps` com
   `RUSTDOCFLAGS=-D rustdoc::broken_intra_doc_links`. Copie os comandos do
   job `Formatação e lints` do `ci.yml` — ele é a fonte, não esta lista.
2. **As duas suítes inteiras:** `cargo xtask test --arch x86_64` e `cargo
   xtask test --arch aarch64`, uma de cada vez (3.3).
3. **As bancadas das áreas que o lote toca** (a tabela de 7.3, e a rota da
   área em `docs/MAPA.md`): `cargo xtask <bancada>` — `identidade`,
   `atualizacao`, `persistencia`, `copia`, `enlace`, `pareamento`, `fluxo`,
   `sdk`, `tempo`, `iniciador`, `senha`, `botao`; a tela, pela suíte com
   `--video virtio`. Na dúvida sobre a área, roda-se a bancada.

As rodadas longas vão num script desacoplado, com a saída num arquivo; leia o
resultado por `grep`, não o log inteiro (6.2).

## V4 — antes do V3

As mutações (skill `duke-mutacao`), o adversário e o revisor, na medida do
risco (1.5, 6.2).

## V5 — depois do push

A CI completa no SHA exato publicado. **Um lote só está concluído com o V5
verde.** Uma CI vermelha: a causa entendida, a correção, a CI verde de novo,
e uma linha em `docs/FALHAS.md`.

## O relatório

O nível que cada parte alcançou, o SHA, o compilador (`cargo xtask
compilador`), os comandos e os resultados (1.12, 7.5).
