<!-- Gerado por .claude/mapa-de-contexto.py. Não edite: gere de novo. -->

# `bancada-efi/` — o contexto

Programa EFI de bancada do Duke: muda o dbx no modo de configuracao e encadeia o iniciador.

Um programa **só de bancada**, no molde do iniciador (`no_std`, o alvo da UEFI, compilado pelo `xtask`): faz na máquina virtual o que o operador faz numa máquina de verdade pelo setup do firmware ou por uma ferramenta do fabricante — mudar uma variável do Secure Boot — e o que um carregador intermediário faria — encadear o iniciador —, para os cenários da C-3 (p) do PCR 7. **Nunca** se publica nem entra numa imagem de produção: o `cargo xtask publicar` e o `provisionar` levam só o `iniciador.efi`, e este programa só existe nos discos que a bancada monta e apaga (`xtask/src/bancada_efi.rs`).

A documentação do pacote, no `//!` de `bancada-efi/src/main.rs` (62 linhas): O programa EFI de bancada (a I6.4 da R13-I6); O pedido; A gravação no modo de configuração; A saída.

## A área

- [Atualização A/B, iniciador e medição](../docs/MAPA.md#atualização-ab-iniciador-e-medição--crítica) — **crítica**: lotes pequenos (CLAUDE.md, 7.1) e o adversário (6.2).
  As bancadas do V3: atualizacao, iniciador.

## Os arquivos

- `bancada-efi/src/main.rs` — 818 linhas: O programa EFI de bancada (a I6.4 da R13-I6)

## Os testes

0 funções `#[test]` no pacote.

## Os documentos que o citam

`docs/OPERACAO.md` (1).

## Sempre

As invariantes do CLAUDE.md (1.7) e as decisões fechadas valem aqui como em todo o Duke; este arquivo só aponta, não decide nada.
