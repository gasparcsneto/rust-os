<!-- Gerado por .claude/mapa-de-contexto.py. Não edite: gere de novo. -->

# `web3/` — o contexto

Os protocolos Web3 dos programas do Duke: o Internet Computer, verificado.

Os protocolos Web3 de um programa do Duke.

A documentação do pacote, no `//!` de `web3/src/lib.rs` (21 linhas): O que nada aqui faz.

## A área

- [Rede, HTTP e protocolos externos dos programas](../docs/MAPA.md#rede-http-e-protocolos-externos-dos-programas).
  As bancadas do V3: as suítes inteiras.

## Os arquivos

- `web3/src/icp.rs` — 100 linhas: O Internet Computer, do lado de quem consulta e chama: as contas da
- `web3/src/lib.rs` — 30 linhas: Os protocolos Web3 de um programa do Duke.
- `web3/src/icp/agente.rs` — 378 linhas: O agente: a consulta verificada, ponta a ponta, sobre um transporte de
- `web3/src/icp/arvore.rs` — 282 linhas: A árvore de hash de um certificado: a leitura, a raiz e a procura —
- `web3/src/icp/assinatura.rs` — 55 linhas: A assinatura Ed25519 de um nó, pela regra ZIP215.
- `web3/src/icp/atualizacao.rs` — 518 linhas: A chamada de atualização (*update*), verificada, sobre um transporte de
- `web3/src/icp/bancada.rs` — 431 linhas: A bancada dos testes: chaves, árvores, certificados e respostas de um
- `web3/src/icp/candid.rs` — 1.178 linhas: O Candid: a tabela de tipos inteira, os valores de um subconjunto —
- `web3/src/icp/cbor.rs` — 455 linhas: O CBOR das mensagens do IC: o subconjunto estrito que elas usam.
- `web3/src/icp/certificado.rs` — 586 linhas: O certificado: a árvore, a assinatura BLS e a delegação —
- `web3/src/icp/ciclos.rs` — 464 linhas: O ledger de cycles — **especificação**: `dfinity/cycles-ledger`, a
- `web3/src/icp/cmc.rs` — 310 linhas: O CMC — o *cycles minting canister*, que converte ICP em cycles —, no
- `web3/src/icp/consulta.rs` — 319 linhas: A resposta de uma consulta e as assinaturas dos nós — **especificação**,
- `web3/src/icp/gerenciamento.rs` — 442 linhas: O canister de gerenciamento (`aaaaa-aa`) — **especificação**: a
- `web3/src/icp/gestor.rs` — 887 linhas: O gestor de canisters: o pedido de quem opera e o registro dos
- `web3/src/icp/icrc1.rs` — 297 linhas: O ICRC-1 — **especificação**: `dfinity/ICRC-1`,
- `web3/src/icp/pedido.rs` — 434 linhas: Os pedidos: a consulta (*query*), a chamada (*update*, `call`) e a
- `web3/src/icp/principal.rs` — 353 linhas: O Principal do IC: o identificador de canisters, de usuários e de nós.
- `web3/src/icp/registro.rs` — 205 linhas: As redes do IC em que um programa confia: `/dados/icp/redes`.
- `web3/src/icp/resumo.rs` — 130 linhas: O hash independente de representação — **especificação**,
- `web3/src/icp/situacao.rs` — 241 linhas: A situação de uma chamada (*update*): o corpo da chamada síncrona e o
- `web3/src/icp/agente/testes.rs` — 815 linhas: O agente ponta a ponta contra um IC de mentira — o da bancada, que lê
- `web3/src/icp/arvore/testes.rs` — 345 linhas: A árvore de hash contra o exemplo da especificação e contra o
- `web3/src/icp/assinatura/testes.rs` — 206 linhas: A ZIP215 daqui contra o `ic-ed25519`, que é a que o IC usa.
- `web3/src/icp/atualizacao/testes.rs` — 708 linhas: A chamada de atualização contra um IC de mentira que confere como o de
- `web3/src/icp/candid/testes.rs` — 1.338 linhas: O Candid contra a especificação e contra o crate `candid`.
- `web3/src/icp/cbor/testes.rs` — 543 linhas: O CBOR estrito: os casos de borda, e o `serde_cbor` como oráculo.
- `web3/src/icp/certificado/rede_principal.rs` — 379 linhas: A rede principal do IC, de verdade, no hospedeiro: corpos de
- `web3/src/icp/certificado/testes.rs` — 619 linhas: O certificado contra a bancada e contra o `ic-certificate-verification`.
- `web3/src/icp/ciclos/testes.rs` — 463 linhas: O ledger de cycles contra a interface dele (`cycles-ledger.did`),
- `web3/src/icp/cmc/testes.rs` — 323 linhas: O CMC contra a interface dele (`cmc.did`), declarada aqui com o
- `web3/src/icp/consulta/testes.rs` — 463 linhas: A resposta da consulta contra a bancada e o `ic-transport-types`.
- `web3/src/icp/gerenciamento/testes.rs` — 481 linhas: O canister de gerenciamento contra o `ic-management-canister-types`,
- `web3/src/icp/gestor/testes.rs` — 1.118 linhas: O pedido, as proteções, o registro e o plano do gestor de canisters.
- `web3/src/icp/icrc1/testes.rs` — 307 linhas: O ICRC-1 contra o `icrc-ledger-types`, nos dois sentidos.
- `web3/src/icp/pedido/testes.rs` — 519 linhas: Os pedidos contra o `ic-transport-types`: o mesmo id, e o envelope que
- `web3/src/icp/principal/testes.rs` — 291 linhas: O Principal contra a especificação e contra o `ic_principal`.
- `web3/src/icp/registro/testes.rs` — 177 linhas: O arquivo de redes.
- `web3/src/icp/resumo/testes.rs` — 202 linhas: O hash independente de representação: os exemplos da especificação e o
- `web3/src/icp/situacao/testes.rs` — 199 linhas: A situação de uma chamada: o corpo da chamada contra o que o

## Os testes

202 funções `#[test]` no pacote.

## Os documentos que o citam

`docs/ICP.md` (30), `README.md` (14), `docs/DECISOES.md` (3).

## Sempre

As invariantes do CLAUDE.md (1.7) e as decisões fechadas valem aqui como em todo o Duke; este arquivo só aponta, não decide nada.
