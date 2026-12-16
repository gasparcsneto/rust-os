<!-- Gerado por .claude/mapa-de-contexto.py. Não edite: gere de novo. -->

# `xtask/` — o contexto

Build system do projeto: compila o kernel, gera as imagens de disco e roda o QEMU.

Build system do projeto.

## A área

- [Build, xtask, CI, compilador e eficiência](../docs/MAPA.md#build-xtask-ci-compilador-e-eficiência).
  As bancadas do V3: nenhuma além das suítes.

## Os arquivos

- `xtask/build.rs` — 26 linhas: O commit do rustc que compila o `xtask`, para a conferência do
- `xtask/src/assinaturas.rs` — 565 linhas: As listas de assinaturas do Secure Boot e o acréscimo (I6.7, a
- `xtask/src/atualizar.rs` — 4.882 linhas: A bancada da atualização A/B — ver `docs/ATUALIZACAO.md`.
- `xtask/src/bancada_efi.rs` — 481 linhas: O programa EFI de bancada (`bancada-efi/`, a I6.4 da R13-I6): compilá-lo,
- `xtask/src/bancada_sdk.rs` — 839 linhas: A bancada do SDK da malha: `cargo xtask sdk`.
- `xtask/src/botao.rs` — 826 linhas: A bancada do botão de energia: `cargo xtask botao`.
- `xtask/src/canal_tcp.rs` — 109 linhas: O canal do agente por TCP, do lado do hospedeiro: a porta que o emulador
- `xtask/src/codigo.rs` — 173 linhas: O código que chega pela rede: os programas publicados, selados, e a
- `xtask/src/compilador.rs` — 10.329 linhas: O compilador oficial do Duke OS — a política de "O compilador", no
- `xtask/src/configuracao.rs` — 627 linhas: A ferramenta do operador para a configuração nova (R13-I4, I5.2: a (b1)
- `xtask/src/copia.rs` — 933 linhas: A bancada da cópia de segurança e da restauração: `cargo xtask copia`.
- `xtask/src/digitacao.rs` — 1.327 linhas: A pessoa no teclado da máquina, pelo monitor do emulador: o ritmo da
- `xtask/src/disco_hostil.rs` — 717 linhas: O disco hostil da bancada de persistência: um servidor NBD no
- `xtask/src/disponibilidade.rs` — 1.412 linhas: A bancada da disponibilidade: quanto os pedidos dos processos de um
- `xtask/src/enlace.rs` — 1.526 linhas: A bancada do enlace entre dispositivos: `cargo xtask enlace`.
- `xtask/src/firmware.rs` — 1.630 linhas: Onde parou um firmware que não entregou ao iniciador: o módulo em que
- `xtask/src/fluxo.rs` — 1.645 linhas: A bancada dos fluxos da malha: `cargo xtask fluxo`.
- `xtask/src/icp.rs` — 872 linhas: A bancada do Internet Computer: a PocketIC, fixada, o canister da
- `xtask/src/identidade.rs` — 1.675 linhas: A bancada da identidade do Duke: `cargo xtask identidade`.
- `xtask/src/incidente.rs` — 2.679 linhas: O incidente de uma máquina que parou de andar: o estado de todas as CPUs,
- `xtask/src/kernel_do_slot.rs` — 864 linhas: O kernel que vai para o slot: a cópia do ELF sem a tabela de símbolos e
- `xtask/src/main.rs` — 38.458 linhas: Build system do projeto.
- `xtask/src/medicao.rs` — 1.941 linhas: `cargo xtask medicao` — o que o firmware e o TPM entregam (R13-BOOT, I0).
- `xtask/src/medida.rs` — 1.528 linhas: `cargo xtask medicao medida` — o iniciador mede o kernel no PCR 8
- `xtask/src/pareamento.rs` — 1.644 linhas: A bancada do pareamento: `cargo xtask pareamento`.
- `xtask/src/partes.rs` — 1.186 linhas: As partes de uma rodada, do lado do hospedeiro: a variável `DUKE_PARTE`,
- `xtask/src/persistencia.rs` — 9.482 linhas: A bancada de persistência: a mesma máquina, subida várias vezes sobre o
- `xtask/src/plataforma.rs` — 2.104 linhas: `cargo xtask plataforma` — o Authenticode do iniciador e a plataforma
- `xtask/src/producao.rs` — 2.372 linhas: A máquina de verdade: a imagem de produção, as chaves de quem a opera e
- `xtask/src/proveniencia.rs` — 702 linhas: A proveniência dos artefatos compilados.
- `xtask/src/rede_principal.rs` — 1.603 linhas: A fumaça real da rede principal do IC — `cargo xtask mainnet`: à mão, e
- `xtask/src/registro_tcg.rs` — 1.110 linhas: O leitor do registro de eventos do TCG, e a conta que o reproduz nos PCR.
- `xtask/src/sdk.rs` — 1.292 linhas: O SDK da malha no `xtask` (DN-3): o contrato público da interface
- `xtask/src/senha.rs` — 909 linhas: A bancada da troca da própria senha: `cargo xtask senha`.
- `xtask/src/servidor_de_hora.rs` — 892 linhas: O servidor de Roughtime da bancada de tempo: as três fontes do registro
- `xtask/src/slots.rs` — 652 linhas: A atualização A/B do lado do hospedeiro: a imagem de um slot — o
- `xtask/src/tempo.rs` — 4.306 linhas: A bancada de tempo (desenho §15.2): o Roughtime de verdade, pela
- `xtask/src/temporario.rs` — 208 linhas: Os diretórios temporários dos testes do `xtask`.
- `xtask/src/tls.rs` — 581 linhas: A bancada TLS: o servidor com que o cliente TLS do Duke conversa na
- `xtask/src/persistencia/historia.rs` — 1.142 linhas: As medidas da P-HISTORIA: `cargo xtask historia`.

## Os testes

547 funções `#[test]` no pacote.

## Os documentos que o citam

`README.md` (249), `docs/DECISOES.md` (62), `docs/PERSISTENCIA.md` (21), `docs/ICP.md` (16), `docs/SEGURANCA.md` (13), `docs/QUIC.md` (10), `docs/SDK.md` (10), `docs/DIAGNOSTICO-ESTRATEGICO-DUKE.md` (3).

## Sempre

As invariantes do CLAUDE.md (1.7) e as decisões fechadas valem aqui como em todo o Duke; este arquivo só aponta, não decide nada.
