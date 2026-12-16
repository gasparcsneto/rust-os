<!-- Gerado por .claude/mapa-de-contexto.py. Não edite: gere de novo. -->

# `ancora/` — o contexto

A âncora da persistência do Duke: um contador monotônico de NV num TPM 2.0.

A âncora da persistência: um contador monotônico num TPM 2.0.

A documentação do pacote, no `//!` de `ancora/src/lib.rs` (112 linhas): Para que serve; Por que um contador de NV do TPM; O que este pacote faz e o que não faz; A autorização, e o barramento; O nascimento; O cofre; A medição; A identidade.

## A área

- [Identidade, TPM, selos e boot medido](../docs/MAPA.md#identidade-tpm-selos-e-boot-medido--crítica) — **crítica**: lotes pequenos (CLAUDE.md, 7.1) e o adversário (6.2).
  As bancadas do V3: identidade, atualizacao.
- [Persistência: journal, âncora, armazém, compactação e cópia](../docs/MAPA.md#persistência-journal-âncora-armazém-compactação-e-cópia--crítica) — **crítica**: lotes pequenos (CLAUDE.md, 7.1) e o adversário (6.2).
  As bancadas do V3: persistencia, copia.

## Os arquivos

- `ancora/src/area.rs` — 701 linhas: A área v2 do selo da identidade: os selados em dois estágios no disco, a
- `ancora/src/cofre.rs` — 1.103 linhas: O cofre: as sementes das chaves seladas no TPM, e o índice de geração
- `ancora/src/cripto.rs` — 249 linhas: As primitivas da sessão autenticada, como a especificação do TPM 2.0 as
- `ancora/src/estagios.rs` — 355 linhas: Os selos em dois estágios (R13-BOOT, a C-2 (b'), I4.2): o S1, a senha
- `ancora/src/identidade.rs` — 253 linhas: A identidade do Duke no disco: a área v1 do selo, sem medição, e o que o
- `ancora/src/lib.rs` — 1.542 linhas: A âncora da persistência: um contador monotônico num TPM 2.0.
- `ancora/src/medida.rs` — 1.290 linhas: As políticas medidas: os blocos com que um objeto selado se prende ao
- `ancora/src/testes.rs` — 92 linhas: Os casos de unidade: os bytes que a especificação fixa.
- `ancora/tests/adv_i42.rs` — 779 linhas: A revisão adversarial da I4.2 (os selos em dois estágios e a área v2):
- `ancora/tests/area.rs` — 739 linhas: A área v2 do selo da identidade, sem TPM (R13-BOOT, a C-2 (b'), I4.2):
- `ancora/tests/estagios.rs` — 1.198 linhas: Os selos em dois estágios contra um TPM de verdade (R13-BOOT, a C-2
- `ancora/tests/identidade.rs` — 364 linhas: A área do selo da identidade e a decisão do boot, sem TPM: o formato
- `ancora/tests/medida.rs` — 1.232 linhas: As políticas medidas da âncora contra um TPM de verdade (R13-BOOT, I1):
- `ancora/tests/politicas_medidas.rs` — 568 linhas: As políticas medidas contra um TPM de verdade — só a **medição** (R13-BOOT,
- `ancora/tests/swtpm.rs` — 2.105 linhas: A âncora contra um TPM de verdade: o `swtpm`, a implementação de

## Os testes

131 funções `#[test]` no pacote.

## Os documentos que o citam

`docs/PERSISTENCIA.md` (15), `docs/DECISOES.md` (11), `docs/DECISOES-PENDENTES.md` (3), `docs/OPERACAO.md` (3), `docs/PLATAFORMAS.md` (3), `README.md` (1).

## Sempre

As invariantes do CLAUDE.md (1.7) e as decisões fechadas valem aqui como em todo o Duke; este arquivo só aponta, não decide nada.
