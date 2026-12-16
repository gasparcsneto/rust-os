<!-- Gerado por .claude/mapa-de-contexto.py. Não edite: gere de novo. -->

# `atualizacao/` — o contexto

A atualização A/B do Duke: o manifesto assinado, o slot, o controle de boot e o estado.

A atualização A/B do Duke: os formatos e as regras, testados no hospedeiro.

A documentação do pacote, no `//!` de `atualizacao/src/lib.rs` (61 linhas): O que é; As peças; Quem decide; O que o iniciador confere, e o que não.

## A área

- [Atualização A/B, iniciador e medição](../docs/MAPA.md#atualização-ab-iniciador-e-medição--crítica) — **crítica**: lotes pequenos (CLAUDE.md, 7.1) e o adversário (6.2).
  As bancadas do V3: atualizacao, iniciador.

## Os arquivos

- `atualizacao/src/cabecalho.rs` — 197 linhas: O cabeçalho de um slot, e onde cada parte da imagem mora nele.
- `atualizacao/src/cadeia_tcg.rs` — 2.647 linhas: A avaliação da cadeia de medições do boot (C-4 (g), I6.0): o que é um
- `atualizacao/src/configuracao.rs` — 550 linhas: A forma canônica da configuração de confiança (R13-I4, C-1, I4.1): o
- `atualizacao/src/controle.rs` — 731 linhas: O controle de boot: o que o iniciador lê antes de o kernel existir.
- `atualizacao/src/disco.rs` — 336 linhas: Onde a atualização mora no disco: as partições, pelos tipos na GPT, e o
- `atualizacao/src/estado.rs` — 906 linhas: O estado da atualização, que o journal guarda; as transições dele; e a
- `atualizacao/src/lib.rs` — 263 linhas: A atualização A/B do Duke: os formatos e as regras, testados no
- `atualizacao/src/manifesto.rs` — 463 linhas: O manifesto de uma imagem: o que ela é, e o resumo de cada parte.
- `atualizacao/src/medicao.rs` — 675 linhas: O evento que o iniciador mede no PCR 8 (R13-BOOT, I2): a codificação,
- `atualizacao/src/pacote.rs` — 417 linhas: O pacote: os arquivos que vêm com a imagem — os programas e os dados
- `atualizacao/src/registro_tcg.rs` — 908 linhas: O leitor do registro de eventos do TCG que o kernel confere (R13-BOOT,
- `atualizacao/tests/simulacao.rs` — 929 linhas: A atualização A/B simulada, com a energia caindo em cada escrita.

## Os testes

127 funções `#[test]` no pacote.

## Os documentos que o citam

`docs/ATUALIZACAO.md` (3), `docs/EFICIENCIA.md` (3), `docs/DIAGNOSTICO-ESTRATEGICO-DUKE.md` (2), `docs/OPERACAO.md` (1).

## Sempre

As invariantes do CLAUDE.md (1.7) e as decisões fechadas valem aqui como em todo o Duke; este arquivo só aponta, não decide nada.
