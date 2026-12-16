<!-- Gerado por .claude/mapa-de-contexto.py. Não edite: gere de novo. -->

# `hora/` — o contexto

A hora do Duke: o Roughtime (RFC 10049, versão 1) conferido e o relógio civil disciplinado.

A hora do Duke: as contas do Roughtime e do relógio civil.

A documentação do pacote, no `//!` de `hora/src/lib.rs` (55 linhas): O protocolo, e de onde vem o que se sabe dele; O que nada aqui faz.

## A área

- [Hora, relógios e timer](../docs/MAPA.md#hora-relógios-e-timer).
  As bancadas do V3: tempo.

## Os arquivos

- `hora/src/disciplina.rs` — 408 linhas: O relógio civil: a melhor estimativa da hora UTC, com a incerteza dela
- `hora/src/encadeamento.rs` — 57 linhas: O nonce encadeado.
- `hora/src/intervalo.rs` — 115 linhas: A amostra: o intervalo em que a hora estava quando a resposta chegou.
- `hora/src/lib.rs` — 78 linhas: A hora do Duke: as contas do Roughtime e do relógio civil.
- `hora/src/mensagem.rs` — 368 linhas: Uma mensagem: o cabeçalho, as etiquetas e os valores.
- `hora/src/merkle.rs` — 166 linhas: A árvore de Merkle da resposta.
- `hora/src/moldura.rs` — 112 linhas: A moldura de um pacote: `ROUGHTIM`, o comprimento e a mensagem.
- `hora/src/pedido.rs` — 174 linhas: O pedido da versão 1.
- `hora/src/pedidos.rs` — 560 linhas: Os pedidos em aberto: cada id ligado ao principal que o pediu, à fonte,
- `hora/src/quorum.rs` — 352 linhas: O acordo k-de-n sobre os intervalos das fontes.
- `hora/src/registro.rs` — 605 linhas: O registro de fontes de hora: `/etc/duke/tempo`.
- `hora/src/resposta.rs` — 279 linhas: A conferência de uma resposta contra o pedido que a pediu.
- `hora/src/servidor_de_teste.rs` — 271 linhas: Só nos testes: um servidor de Roughtime que responde como a versão 1 —
- `hora/src/disciplina/testes.rs` — 874 linhas: Os casos da disciplina: os cinco cenários do incremento — o relógio
- `hora/src/registro/testes.rs` — 587 linhas
- `hora/src/resposta/testes.rs` — 936 linhas: Os casos da conferência: a resposta honesta, os dois vetores externos, e

## Os testes

134 funções `#[test]` no pacote.

## Os documentos que o citam

`README.md` (14), `docs/DECISOES.md` (1).

## Sempre

As invariantes do CLAUDE.md (1.7) e as decisões fechadas valem aqui como em todo o Duke; este arquivo só aponta, não decide nada.
