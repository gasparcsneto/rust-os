<!-- Gerado por .claude/mapa-de-contexto.py. Não edite: gere de novo. -->

# `http/` — o contexto

O cliente HTTP/1.1 e HTTP/2 dos programas do Duke.

O HTTP do Duke: o cliente HTTP/1.1 e HTTP/2 com que um programa conversa com um servidor.

A documentação do pacote, no `//!` de `http/src/lib.rs` (66 linhas): O que é, e o que não é; O que este pacote faz; O que fica de fora, de propósito.

## A área

- [Rede, HTTP e protocolos externos dos programas](../docs/MAPA.md#rede-http-e-protocolos-externos-dos-programas).
  As bancadas do V3: as suítes inteiras.

## Os arquivos

- `http/src/categoria.rs` — 230 linhas: De que família é o código de uma falha que chegou a quem fez o pedido.
- `http/src/cliente.rs` — 142 linhas: O cliente: um pedido de cada vez numa conexão, e a mesma conexão para o
- `http/src/codificacao.rs` — 335 linhas: A codificação de conteúdo (RFC 9110, 8.4): o corpo que o servidor
- `http/src/cookies.rs` — 942 linhas: Os cookies: o estado que um servidor pede ao cliente para guardar e
- `http/src/erro.rs` — 235 linhas: Por que uma troca HTTP não terminou com uma resposta.
- `http/src/h2.rs` — 1.389 linhas: O HTTP/2 (RFC 9113): vários pedidos ao mesmo tempo numa conexão só.
- `http/src/hpack.rs` — 390 linhas: O HPACK (RFC 7541): como os cabeçalhos do HTTP/2 vão comprimidos.
- `http/src/huffman.rs` — 420 linhas: O código de Huffman do HPACK (RFC 7541, 5.2 e Apêndice B): as cadeias de
- `http/src/inflar.rs` — 549 linhas: O DEFLATE (RFC 1951): o formato comprimido de dentro do gzip e do zlib.
- `http/src/lib.rs` — 110 linhas: O HTTP do Duke: o cliente HTTP/1.1 e HTTP/2 com que um programa conversa
- `http/src/pedido.rs` — 313 linhas: O pedido: a linha, os cabeçalhos e o corpo, escritos como o HTTP/1.1
- `http/src/quadro.rs` — 443 linhas: Os quadros do HTTP/2 (RFC 9113, 4 e 6): como a conexão se divide.
- `http/src/resposta.rs` — 574 linhas: A resposta: lida do transporte, linha a linha e depois o corpo, com os
- `http/src/testes.rs` — 879 linhas: Os testes do cliente contra um transporte de mentira, que entrega o que
- `http/src/testes_da_codificacao.rs` — 1.538 linhas: Os testes da codificação de conteúdo: o DEFLATE, o gzip, o zlib, a
- `http/src/testes_do_h2.rs` — 1.952 linhas: Os testes do HTTP/2: a conexão contra um servidor de mentira que
- `http/src/testes_do_hpack.rs` — 721 linhas: Os testes do HPACK e do código de Huffman: os exemplos da RFC 7541
- `http/src/testes_dos_cookies.rs` — 1.291 linhas: Os testes dos cookies: a leitura do `Set-Cookie` e das datas, o modelo
- `http/src/testes_dos_quadros.rs` — 481 linhas: Os testes dos quadros do HTTP/2: cada tipo lido e escrito, e cada
- `http/src/url.rs` — 339 linhas: A URL de um pedido: o esquema, o host, a porta e o alvo.
- `http/tests/nghttpd.rs` — 421 linhas: O cliente HTTP/2 contra o `nghttpd`, o servidor da nghttp2 — a mesma

## Os testes

176 funções `#[test]` no pacote.

## Os documentos que o citam

`README.md` (21), `docs/SEGURANCA.md` (3), `docs/QUIC.md` (2), `docs/DECISOES.md` (1).

## Sempre

As invariantes do CLAUDE.md (1.7) e as decisões fechadas valem aqui como em todo o Duke; este arquivo só aponta, não decide nada.
