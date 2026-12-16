<!-- Gerado por .claude/mapa-de-contexto.py. Não edite: gere de novo. -->

# `sigilo/` — o contexto

O canal seguro do Duke: Noise IK, prova administrativa e gerador.

O canal seguro do Duke.

A documentação do pacote, no `//!` de `sigilo/src/lib.rs` (38 linhas): O que há aqui; A identidade é a chave; Por que o Noise, e não o TLS.

## A área

- [Criptografia, canal seguro (Noise), TLS e certificados](../docs/MAPA.md#criptografia-canal-seguro-noise-tls-e-certificados--crítica) — **crítica**: lotes pequenos (CLAUDE.md, 7.1) e o adversário (6.2).
  As bancadas do V3: as suítes inteiras.

## Os arquivos

- `sigilo/src/administracao.rs` — 247 linhas: A prova das operações administrativas: desafio e resposta.
- `sigilo/src/aperto.rs` — 420 linhas: O aperto de mão `Noise_IK_25519_ChaChaPoly_BLAKE2s`, e o transporte que
- `sigilo/src/chaves.rs` — 482 linhas: As chaves de assinatura das identidades, e o registro de domínios.
- `sigilo/src/cifra.rs` — 138 linhas: O estado de uma cifra: uma chave e um contador.
- `sigilo/src/codigo.rs` — 379 linhas: O selo do código: a assinatura de um editor sobre um executável.
- `sigilo/src/credencial.rs` — 405 linhas: A credencial de uma pessoa: o verificador de uma senha, por Argon2id.
- `sigilo/src/gerador.rs` — 134 linhas: O gerador de números aleatórios: ChaCha20 com apagamento rápido da chave.
- `sigilo/src/imagem.rs` — 194 linhas: A marca da imagem: `/etc/duke/imagem` — de onde veio o disco da máquina.
- `sigilo/src/lib.rs` — 168 linhas: O canal seguro do Duke.
- `sigilo/src/pessoas.rs` — 274 linhas: O registro de pessoas: quem existe, com que credencial, e em que estado.
- `sigilo/src/quadro.rs` — 281 linhas: Os quadros da porta: o que delimita uma mensagem do Noise no fluxo de
- `sigilo/src/quorum.rs` — 396 linhas: O quórum: M de N credenciais de administrador assinam o mesmo pedido.
- `sigilo/src/registro.rs` — 507 linhas: O formato dos arquivos de chaves autorizadas.
- `sigilo/src/resumo.rs` — 156 linhas: O resumo, o HMAC e o HKDF: as três funções de onde saem todas as chaves.
- `sigilo/tests/pareamento.rs` — 125 linhas: A cerimônia de pareamento sobre o aperto de verdade.
- `sigilo/tests/vetores.rs` — 341 linhas: O `sigilo` conferido por fora: vetores publicados e uma implementação

## Os testes

78 funções `#[test]` no pacote.

## Os documentos que o citam

`README.md` (9), `docs/QUIC.md` (3), `docs/DECISOES.md` (2), `docs/ENLACE.md` (2), `docs/PAREAMENTO.md` (2), `docs/FLUXOS.md` (1).

## Sempre

As invariantes do CLAUDE.md (1.7) e as decisões fechadas valem aqui como em todo o Duke; este arquivo só aponta, não decide nada.
