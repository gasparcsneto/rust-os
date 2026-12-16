<!-- Gerado por .claude/mapa-de-contexto.py. Não edite: gere de novo. -->

# `seguranca/` — o contexto

O tecido nativo de segurança do Duke: observação, correlação, detecção, incidente, evidência e resposta.

O tecido nativo de segurança do Duke (NSF): as contas.

A documentação do pacote, no `//!` de `seguranca/src/lib.rs` (39 linhas): O que mora aqui; O que nada aqui faz.

## A área

- [Gate, Policy, autorização e autoridade](../docs/MAPA.md#gate-policy-autorização-e-autoridade--crítica) — **crítica**: lotes pequenos (CLAUDE.md, 7.1) e o adversário (6.2).
  As bancadas do V3: as suítes inteiras.
- [Tecido de segurança (NSF): observação, incidente e evidência](../docs/MAPA.md#tecido-de-segurança-nsf-observação-incidente-e-evidência--crítica) — **crítica**: lotes pequenos (CLAUDE.md, 7.1) e o adversário (6.2).
  As bancadas do V3: as suítes inteiras.

## Os arquivos

- `seguranca/src/dns.rs` — 303 linhas: O que o NSF vê do DNS: as perguntas e as respostas trocadas com um
- `seguranca/src/evento.rs` — 1.797 linhas: O modelo de evento de segurança, e a leitura dos registros da auditoria.
- `seguranca/src/evidencia.rs` — 348 linhas: O cofre de evidências: o que prova cada detecção e cada ação, numa
- `seguranca/src/firewall.rs` — 824 linhas: As contas do firewall nativo: as regras, quem elas alcançam, e o que
- `seguranca/src/grafo.rs` — 1.014 linhas: O grafo causal: quem lançou quem, quem pediu o quê, que nome levou a que
- `seguranca/src/incidente.rs` — 483 linhas: O incidente: o que se sabe de um ataque possível, junto.
- `seguranca/src/invariantes.rs` — 187 linhas: O monitor de invariantes: a segunda camada, sobre o que as regras não
- `seguranca/src/lib.rs` — 61 linhas: O tecido nativo de segurança do Duke (NSF): as contas.
- `seguranca/src/motor.rs` — 1.164 linhas: O motor: o caminho inteiro, de uma leitura ao pedido.
- `seguranca/src/regras.rs` — 1.621 linhas: As regras de detecção.
- `seguranca/src/relatorio.rs` — 913 linhas: O que as consultas `security.*` respondem, em JSON.
- `seguranca/src/resposta.rs` — 662 linhas: O motor de resposta: o que o NSF pede, e o que recomenda.
- `seguranca/src/risco.rs` — 293 linhas: O risco de uma identidade: uma soma de fatores, cada um com o motivo.
- `seguranca/src/tempo.rs` — 576 linhas: O tempo, como a auditoria o conta: o estado do relógio civil e o que as
- `seguranca/src/ueba.rs` — 474 linhas: O perfil de comportamento de cada identidade (UEBA).
- `seguranca/src/util.rs` — 164 linhas: O que os módulos usam e não é de nenhum: hexadecimal, base64, um resumo
- `seguranca/tests/motor.rs` — 3.254 linhas: O motor de ponta a ponta, no hospedeiro: uma auditoria escrita aqui, como

## Os testes

144 funções `#[test]` no pacote.

## Os documentos que o citam

`README.md` (13), `docs/SEGURANCA.md` (7), `docs/DECISOES.md` (3), `docs/USABILIDADE.md` (2), `docs/ICP.md` (1), `docs/OPERACAO.md` (1), `docs/QUIC.md` (1).

## Sempre

As invariantes do CLAUDE.md (1.7) e as decisões fechadas valem aqui como em todo o Duke; este arquivo só aponta, não decide nada.
