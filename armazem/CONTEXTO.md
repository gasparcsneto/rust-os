<!-- Gerado por .claude/mapa-de-contexto.py. Não edite: gere de novo. -->

# `armazem/` — o contexto

O armazém do Duke: árvore com versão, cota e lotes, e os blocos cifrados, como conta pura.

O armazém do Duke, como conta pura.

A documentação do pacote, no `//!` de `armazem/src/lib.rs` (62 linhas): O que é; Preparar e aplicar, em lote; A versão; Caminhos e diretórios; A cota; Os metadados.

## A área

- [Persistência: journal, âncora, armazém, compactação e cópia](../docs/MAPA.md#persistência-journal-âncora-armazém-compactação-e-cópia--crítica) — **crítica**: lotes pequenos (CLAUDE.md, 7.1) e o adversário (6.2).
  As bancadas do V3: persistencia, copia.

## Os arquivos

- `armazem/src/bloco.rs` — 102 linhas: Os blocos de conteúdo: como um pedaço de arquivo vai cifrado para a
- `armazem/src/copia.rs` — 770 linhas: A cópia de segurança do armazém: o formato, como conta pura.
- `armazem/src/lib.rs` — 1.149 linhas: O armazém do Duke, como conta pura.
- `armazem/src/mapa.rs` — 184 linhas: O mapa dos blocos da área de dados: quais estão em uso.
- `armazem/src/registro.rs` — 233 linhas: As entradas do journal do armazém: como cada [`Mudanca`] vai para um
- `armazem/src/testes.rs` — 999 linhas: Os testes do armazém, no hospedeiro.
- `armazem/src/testes_da_copia.rs` — 884 linhas: Os testes da cópia de segurança, no hospedeiro: a ida e a volta, e cada

## Os testes

32 funções `#[test]` no pacote.

## Os documentos que o citam

`README.md` (7), `docs/ARMAZENAMENTO.md` (1).

## Sempre

As invariantes do CLAUDE.md (1.7) e as decisões fechadas valem aqui como em todo o Duke; este arquivo só aponta, não decide nada.
