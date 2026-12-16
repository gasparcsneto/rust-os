<!-- Gerado por .claude/mapa-de-contexto.py. Não edite: gere de novo. -->

# `toolkit/` — o contexto

Os widgets do Duke: desenho e árvore semântica do mesmo estado.

O toolkit do Duke: widgets que se desenham e se descrevem do mesmo estado.

A documentação do pacote, no `//!` de `toolkit/src/lib.rs` (35 linhas): A regra; O que existe; Testado no hospedeiro.

## A área

- [Tela, compositor, janelas e interface](../docs/MAPA.md#tela-compositor-janelas-e-interface).
  As bancadas do V3: a suíte com `--video virtio`.

## Os arquivos

- `toolkit/src/area.rs` — 499 linhas: A área de texto: uma grade de letras que se escreve de fora, como a tela
- `toolkit/src/arvore.rs` — 232 linhas: O trait dos widgets, e as três viagens pela árvore: desenhar, descrever e
- `toolkit/src/interface.rs` — 219 linhas: A árvore de uma janela, com o foco: onde a entrada chega aos widgets.
- `toolkit/src/lib.rs` — 55 linhas: O toolkit do Duke: widgets que se desenham e se descrevem do mesmo estado.
- `toolkit/src/tela.rs` — 66 linhas: Uma memória de pixels onde os widgets desenham.
- `toolkit/src/testes.rs` — 869 linhas: Os testes do toolkit, no hospedeiro.
- `toolkit/src/widgets.rs` — 503 linhas: Os widgets: o texto, o botão, e as duas formas de pôr um ao lado do

## Os testes

31 funções `#[test]` no pacote.

## Os documentos que o citam

`README.md` (1), `docs/DECISOES.md` (1).

## Sempre

As invariantes do CLAUDE.md (1.7) e as decisões fechadas valem aqui como em todo o Duke; este arquivo só aponta, não decide nada.
