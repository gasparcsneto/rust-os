<!-- Gerado por .claude/mapa-de-contexto.py. Não edite: gere de novo. -->

# `protocolo/` — o contexto

A ABI entre o iniciador UEFI e o kernel do Duke.

O contrato entre o iniciador UEFI e o kernel.

A documentação do pacote, no `//!` de `protocolo/src/lib.rs` (31 linhas): Por que um pacote, e não duas declarações iguais; O que acontece quando o contrato muda.

## A área

- [Atualização A/B, iniciador e medição](../docs/MAPA.md#atualização-ab-iniciador-e-medição--crítica) — **crítica**: lotes pequenos (CLAUDE.md, 7.1) e o adversário (6.2).
  As bancadas do V3: atualizacao, iniciador.

## Os arquivos

- `protocolo/src/dns.rs` — 732 linhas: DNS: a pergunta pelo endereço IPv4 de um nome, e a resposta.
- `protocolo/src/handoff.rs` — 3.891 linhas: O handoff entre dois Dukes da Pessoa: as mensagens, o estado das
- `protocolo/src/json.rs` — 664 linhas: JSON sem alocação: o do canal do agente, o da interface nativa e o dos
- `protocolo/src/lib.rs` — 690 linhas: O contrato entre o iniciador UEFI e o kernel.
- `protocolo/src/mapa.rs` — 112 linhas: Onde cada coisa mora no espaço virtual do kernel.
- `protocolo/src/partes.rs` — 231 linhas: As partes de uma rodada: a suíte do kernel e as bancadas longas do
- `protocolo/src/quadro.rs` — 169 linhas: O quadro do SDK: mensagens sobre os bytes de um fluxo da malha.
- `protocolo/src/usuario.rs` — 1.970 linhas: A ABI entre o kernel e os programas de usuário.

## Os testes

80 funções `#[test]` no pacote.

## Os documentos que o citam

`README.md` (10), `docs/HANDOFF.md` (3), `docs/QUIC.md` (2), `docs/DECISOES.md` (1), `docs/DEPURACAO.md` (1), `docs/FLUXOS.md` (1), `docs/SDK.md` (1).

## Sempre

As invariantes do CLAUDE.md (1.7) e as decisões fechadas valem aqui como em todo o Duke; este arquivo só aponta, não decide nada.
