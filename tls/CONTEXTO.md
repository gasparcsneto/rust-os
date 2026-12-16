<!-- Gerado por .claude/mapa-de-contexto.py. Não edite: gere de novo. -->

# `tls/` — o contexto

O cliente TLS 1.3 dos programas do Duke, sobre o rustls.

O TLS do Duke: o cliente TLS 1.3 com que um programa conversa com um servidor que nunca viu.

A documentação do pacote, no `//!` de `tls/src/lib.rs` (63 linhas): O que é, e o que não é; De onde vem o que o TLS precisa; O perfil; As primitivas.

## A área

- [Criptografia, canal seguro (Noise), TLS e certificados](../docs/MAPA.md#criptografia-canal-seguro-noise-tls-e-certificados--crítica) — **crítica**: lotes pequenos (CLAUDE.md, 7.1) e o adversário (6.2).
  As bancadas do V3: as suítes inteiras.

## Os arquivos

- `tls/src/acaso.rs` — 99 linhas: O aleatório do TLS: o gerador do `sigilo`, semeado por quem conecta.
- `tls/src/assinatura.rs` — 929 linhas: A verificação das assinaturas: a do servidor no `CertificateVerify` e a
- `tls/src/cifra.rs` — 157 linhas: A cifra dos registros do TLS 1.3 (RFC 8446, 5.2): AES-128-GCM,
- `tls/src/falha.rs` — 158 linhas: Por que uma conversa TLS não aconteceu, ou acabou.
- `tls/src/lib.rs` — 83 linhas: O TLS do Duke: o cliente TLS 1.3 com que um programa conversa com um
- `tls/src/provedor.rs` — 124 linhas: O provedor de criptografia do `rustls`: cada peça sobre a primitiva do
- `tls/src/resumo.rs` — 138 linhas: Os resumos e o HMAC do TLS 1.3: SHA-256 e SHA-384, do RustCrypto.
- `tls/src/sessao.rs` — 579 linhas: A sessão: o aperto, o mandar, o receber e o fecho, sobre um
- `tls/src/troca.rs` — 213 linhas: A troca de chaves do aperto (RFC 8446, 4.2.8 e 7.4): X25519, do dalek,
- `tls/tests/conversa.rs` — 1.907 linhas: A conversa do cliente TLS do Duke com o servidor do `rustls` — com o

## Os testes

59 funções `#[test]` no pacote.

## Os documentos que o citam

`README.md` (24), `docs/QUIC.md` (14), `docs/DECISOES.md` (9), `docs/ICP.md` (9), `docs/SEGURANCA.md` (5).

## Sempre

As invariantes do CLAUDE.md (1.7) e as decisões fechadas valem aqui como em todo o Duke; este arquivo só aponta, não decide nada.
