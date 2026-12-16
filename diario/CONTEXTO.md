<!-- Gerado por .claude/mapa-de-contexto.py. Não edite: gere de novo. -->

# `diario/` — o contexto

O journal da persistência do Duke: registros cifrados, encadeados e ancorados.

O journal da persistência do Duke.

A documentação do pacote, no `//!` de `diario/src/lib.rs` (87 linhas): O que é; O formato; Por que o nonce é sorteado; A geração; A âncora; As duas regiões, e a compactação.

## A área

- [Persistência: journal, âncora, armazém, compactação e cópia](../docs/MAPA.md#persistência-journal-âncora-armazém-compactação-e-cópia--crítica) — **crítica**: lotes pequenos (CLAUDE.md, 7.1) e o adversário (6.2).
  As bancadas do V3: persistencia, copia.

## Os arquivos

- `diario/src/estado.rs` — 331 linhas: O que os registros do estado administrativo dizem.
- `diario/src/lib.rs` — 1.111 linhas: O journal da persistência do Duke.
- `diario/src/testes.rs` — 1.400 linhas: Os casos do journal, sobre um disco em memória que se corta e se

## Os testes

37 funções `#[test]` no pacote.

## Os documentos que o citam

`README.md` (4), `docs/PERSISTENCIA.md` (4), `docs/DECISOES.md` (3), `docs/ARMAZENAMENTO.md` (2).

## Sempre

As invariantes do CLAUDE.md (1.7) e as decisões fechadas valem aqui como em todo o Duke; este arquivo só aponta, não decide nada.
