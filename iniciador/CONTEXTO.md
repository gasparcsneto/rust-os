<!-- Gerado por .claude/mapa-de-contexto.py. Não edite: gere de novo. -->

# `iniciador/` — o contexto

Iniciador UEFI do Duke: a aplicação EFI que carrega o kernel.

Até aqui o x86 do Duke bootava pelo crate `bootloader`: um programa de outra pessoa fazia a transição para long mode, montava as tabelas de página iniciais e entregava ao kernel uma `BootInfo` pronta. Funcionava, e escondia exatamente a parte que um kernel escrito do zero deveria mostrar.

A documentação do pacote, no `//!` de `iniciador/src/main.rs` (47 linhas): Iniciador — a aplicação UEFI que põe o Duke de pé; O que ele faz; Por que o relatório sai pela serial, e não pelo console do firmware.

## A área

- [Atualização A/B, iniciador e medição](../docs/MAPA.md#atualização-ab-iniciador-e-medição--crítica) — **crítica**: lotes pequenos (CLAUDE.md, 7.1) e o adversário (6.2).
  As bancadas do V3: atualizacao, iniciador.

## Os arquivos

- `iniciador/src/carga.rs` — 522 linhas: Pôr o kernel onde ele quer estar, e desenhar o mapa em que ele vai rodar.
- `iniciador/src/crc32.rs` — 67 linhas: O CRC-32 que a UEFI usa nos cabeçalhos das tabelas.
- `iniciador/src/efi.rs` — 627 linhas: As tabelas e os protocolos da UEFI, declarados à mão.
- `iniciador/src/elf.rs` — 430 linhas: O pedaço do ELF64 que um carregador precisa entender.
- `iniciador/src/fdt.rs` — 187 linhas: O mínimo de device tree para conferir um endereço escrito à mão.
- `iniciador/src/main.rs` — 1.613 linhas: Iniciador — a aplicação UEFI que põe o Duke de pé
- `iniciador/src/medida.rs` — 204 linhas: A medição do kernel no PCR 8, e a entrega do registro (R13-BOOT, I2).
- `iniciador/src/paginas.rs` — 354 linhas: As tabelas de tradução que o kernel vai herdar.
- `iniciador/src/salto.rs` — 418 linhas: O último passo: sair dos serviços de boot e entregar a máquina ao kernel.
- `iniciador/src/slots.rs` — 554 linhas: O kernel pelos slots da atualização A/B.
- `iniciador/src/tcg2.rs` — 422 linhas: O que o firmware e o TPM entregam — só o relatório (R13-BOOT, I0).
- `iniciador/src/alvo/aarch64.rs` — 322 linhas: O que o Duke precisa saber sobre o aarch64 para ser iniciado.
- `iniciador/src/alvo/mod.rs` — 36 linhas: O que muda de uma arquitetura para a outra.
- `iniciador/src/alvo/x86_64.rs` — 211 linhas: O que o Duke precisa saber sobre o x86_64 para ser iniciado.

## Os testes

0 funções `#[test]` no pacote.

## Os documentos que o citam

`README.md` (6), `docs/DECISOES.md` (2), `docs/EFICIENCIA.md` (2), `docs/ATUALIZACAO.md` (1), `docs/DEPURACAO.md` (1), `docs/DIAGNOSTICO-ESTRATEGICO-DUKE.md` (1), `docs/PERSISTENCIA.md` (1), `docs/PLATAFORMAS.md` (1).

## Sempre

As invariantes do CLAUDE.md (1.7) e as decisões fechadas valem aqui como em todo o Duke; este arquivo só aponta, não decide nada.
