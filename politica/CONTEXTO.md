<!-- Gerado por .claude/mapa-de-contexto.py. Não edite: gere de novo. -->

# `politica/` — o contexto

A política de autorização do Duke: papéis, permissões, taxa e auditoria.

A política de autorização do Duke.

A documentação do pacote, no `//!` de `politica/src/lib.rs` (40 linhas): A cadeia de decisão; O que há aqui.

## A área

- [Gate, Policy, autorização e autoridade](../docs/MAPA.md#gate-policy-autorização-e-autoridade--crítica) — **crítica**: lotes pequenos (CLAUDE.md, 7.1) e o adversário (6.2).
  As bancadas do V3: as suítes inteiras.

## Os arquivos

- `politica/src/arquivo.rs` — 3.368 linhas: A política: o arquivo, a validação, a decisão e as mudanças.
- `politica/src/arrendamento.rs` — 550 linhas: Versões e arrendamentos: quem mexe num recurso compartilhado, e quando.
- `politica/src/auditoria.rs` — 3.171 linhas: A auditoria encadeada.
- `politica/src/aviso.rs` — 759 linhas: O aviso da malha (DS-1): a conta pura de **quando** o kernel avisa um
- `politica/src/caminho.rs` — 65 linhas: Caminhos: a forma normal, e quando um está dentro de outro.
- `politica/src/codigo.rs` — 124 linhas: O desfecho de uma decisão, como a auditoria o grava.
- `politica/src/dispositivos.rs` — 833 linhas: Os dispositivos relacionados, como conta pura: quem são, a que pessoa
- `politica/src/endereco.rs` — 213 linhas: Destinos de rede: a forma normal de `tcp:<ipv4>:<porta>` e de
- `politica/src/enlace.rs` — 932 linhas: O enlace entre dois Dukes relacionados, na origem: os pedidos que
- `politica/src/explicacao.rs` — 623 linhas: A explicação de uma recusa — para um agente, estruturada; para uma
- `politica/src/fluxo.rs` — 2.981 linhas: O fluxo da malha como conta pura: um canal ordenado de bytes, nos dois
- `politica/src/lib.rs` — 2.192 linhas: A política de autorização do Duke.
- `politica/src/malha.rs` — 1.833 linhas: A malha do Duke como conta pura: as intenções que os programas oferecem,
- `politica/src/manifesto.rs` — 330 linhas: O manifesto de um programa: quem ele diz ser, e o que pretende fazer.
- `politica/src/mensagens.rs` — 1.640 linhas: As mensagens entre titulares: as caixas, os estados, as cotas e os
- `politica/src/pareamento.rs` — 1.605 linhas: A cerimônia de pareamento — o autosserviço da Pessoa (D8) —, como conta
- `politica/src/permissao.rs` — 1.504 linhas: O vocabulário fechado das permissões.
- `politica/src/procedencia.rs` — 228 linhas: A procedência do código: por que um código de fora da imagem não roda.
- `politica/src/sigiloso.rs` — 254 linhas: Texto que sai da memória zerado: o corpo de uma mensagem e o que o
- `politica/src/taxa.rs` — 292 linhas: O balde de fichas: quantos pedidos por segundo, com rajada.

## Os testes

279 funções `#[test]` no pacote.

## Os documentos que o citam

`README.md` (16), `docs/PERSISTENCIA.md` (16), `docs/DECISOES.md` (13), `docs/QUIC.md` (11), `docs/HANDOFF.md` (5), `docs/ATUALIZACAO.md` (2), `docs/OPERACAO.md` (2), `docs/MALHA.md` (1).

## Sempre

As invariantes do CLAUDE.md (1.7) e as decisões fechadas valem aqui como em todo o Duke; este arquivo só aponta, não decide nada.
