<!-- Gerado por .claude/mapa-de-contexto.py. Não edite: gere de novo. -->

# `kernel/` — o contexto

Duke: kernel agent-native em Rust para x86_64 e aarch64.

Um kernel escrito do zero para **x86_64 e aarch64**, projetado desde o início para ser operado por um agente além de por humanos.

A documentação do pacote, no `//!` de `kernel/src/main.rs` (35 linhas): Duke — kernel agent-native em Rust; O que "agent-native" significa aqui; Os dois atributos do topo.

## A área

- [Gate, Policy, autorização e autoridade](../docs/MAPA.md#gate-policy-autorização-e-autoridade--crítica) — **crítica**: lotes pequenos (CLAUDE.md, 7.1) e o adversário (6.2).
  As bancadas do V3: as suítes inteiras.
- [Identidade, TPM, selos e boot medido](../docs/MAPA.md#identidade-tpm-selos-e-boot-medido--crítica) — **crítica**: lotes pequenos (CLAUDE.md, 7.1) e o adversário (6.2).
  As bancadas do V3: identidade, atualizacao.
- [Persistência: journal, âncora, armazém, compactação e cópia](../docs/MAPA.md#persistência-journal-âncora-armazém-compactação-e-cópia--crítica) — **crítica**: lotes pequenos (CLAUDE.md, 7.1) e o adversário (6.2).
  As bancadas do V3: persistencia, copia.
- [Atualização A/B, iniciador e medição](../docs/MAPA.md#atualização-ab-iniciador-e-medição--crítica) — **crítica**: lotes pequenos (CLAUDE.md, 7.1) e o adversário (6.2).
  As bancadas do V3: atualizacao, iniciador.
- [Criptografia, canal seguro (Noise), TLS e certificados](../docs/MAPA.md#criptografia-canal-seguro-noise-tls-e-certificados--crítica) — **crítica**: lotes pequenos (CLAUDE.md, 7.1) e o adversário (6.2).
  As bancadas do V3: as suítes inteiras.
- [Tecido de segurança (NSF): observação, incidente e evidência](../docs/MAPA.md#tecido-de-segurança-nsf-observação-incidente-e-evidência--crítica) — **crítica**: lotes pequenos (CLAUDE.md, 7.1) e o adversário (6.2).
  As bancadas do V3: as suítes inteiras.
- [Malha, enlace, pareamento, fluxos, SDK e handoff](../docs/MAPA.md#malha-enlace-pareamento-fluxos-sdk-e-handoff).
  As bancadas do V3: enlace, pareamento, fluxo, sdk.
- [Hora, relógios e timer](../docs/MAPA.md#hora-relógios-e-timer).
  As bancadas do V3: tempo.
- [Tela, compositor, janelas e interface](../docs/MAPA.md#tela-compositor-janelas-e-interface).
  As bancadas do V3: a suíte com `--video virtio`.
- [Rede, HTTP e protocolos externos dos programas](../docs/MAPA.md#rede-http-e-protocolos-externos-dos-programas).
  As bancadas do V3: as suítes inteiras.
- [Memória, tarefas, interrupções e drivers](../docs/MAPA.md#memória-tarefas-interrupções-e-drivers).
  As bancadas do V3: as suítes inteiras, nas duas arquiteturas.
- [Programas de usuário](../docs/MAPA.md#programas-de-usuário).
  As bancadas do V3: as suítes inteiras.
- [Senha e botão de energia](../docs/MAPA.md#senha-e-botão-de-energia).
  As bancadas do V3: senha, botao.
- [Build, xtask, CI, compilador e eficiência](../docs/MAPA.md#build-xtask-ci-compilador-e-eficiência).
  As bancadas do V3: nenhuma além das suítes.

## Os arquivos

- `kernel/src/agent/` — 14.941 linhas, 8 arquivos
- `kernel/src/aleatorio.rs` — 135 linhas: Números aleatórios para o kernel.
- `kernel/src/arch/` — 18.356 linhas, 26 arquivos
- `kernel/src/armazem.rs` — 1.828 linhas: O armazém no kernel: a árvore gravável, montada em `/armazem`.
- `kernel/src/atividade.rs` — 217 linhas: Quem está agindo na máquina: os agentes conectados, e quem agiu por
- `kernel/src/autorizacao.rs` — 6.184 linhas: O ponto único de decisão.
- `kernel/src/aviso.rs` — 1.236 linhas: O aviso da malha (DS-1): o kernel avisa um processo, no canal de eventos
- `kernel/src/barra.rs` — 800 linhas: A barra superior: o nome do sistema, os botões e o tempo ligado.
- `kernel/src/bloco.rs` — 572 linhas: O disco da máquina, de qualquer driver: as janelas de escrita, a
- `kernel/src/boot_medido.rs` — 562 linhas: O gancho da C-4 (f1)+(g) no nascimento da identidade (R13-BOOT; o
- `kernel/src/botao.rs` — 466 linhas: O botão de energia: um evento do hardware, e não uma autoridade.
- `kernel/src/chaves.rs` — 868 linhas: As chaves de assinatura das identidades.
- `kernel/src/configuracao.rs` — 1.099 linhas: A configuração de confiança: a instantânea de `/etc/duke`, medida no PCR 8
- `kernel/src/configuracao_nova.rs` — 1.506 linhas: A configuração nova pelo quórum `system.update` (R13-I4, I5.2: a (b1)
- `kernel/src/contencao.rs` — 569 linhas: As contenções reversíveis: o processo isolado, o agente suspenso, a
- `kernel/src/contrapressao.rs` — 746 linhas: A contrapressão das chamadas de sistema dos processos (a AUD-INUNDA).
- `kernel/src/coordenacao.rs` — 1.014 linhas: A coordenação: versões e arrendamentos dos recursos compartilhados, no
- `kernel/src/copia.rs` — 710 linhas: A cópia de segurança do armazém, e a restauração dela: `fs.backup` e
- `kernel/src/dispositivos.rs` — 294 linhas: Os dispositivos relacionados no kernel: o registro, o que ele não sabe
- `kernel/src/e1000.rs` — 787 linhas: A placa de rede Intel 82574L: a da máquina física de referência.
- `kernel/src/energia.rs` — 405 linhas: Reiniciar e desligar a máquina: `system.reboot` e `system.poweroff`.
- `kernel/src/enlace.rs` — 1.857 linhas: O enlace entre dois Dukes relacionados: o pedido da malha que vai de um
- `kernel/src/eventos.rs` — 830 linhas: Canais de eventos: por onde o kernel fala com um processo que escuta.
- `kernel/src/fecho.rs` — 424 linhas: O fecho do PCR 8 (R13-BOOT, I3).
- `kernel/src/fios/` — 5.190 linhas, 2 arquivos
- `kernel/src/fluxo/` — 1.804 linhas, 1 arquivos
- `kernel/src/fluxo.rs` — 1.659 linhas: O fluxo da malha no kernel: um canal ordenado de bytes, nos dois
- `kernel/src/frames.rs` — 778 linhas: Alocador de frames de memória física.
- `kernel/src/grafico/` — 2.135 linhas, 6 arquivos
- `kernel/src/heap.rs` — 518 linhas: O heap do kernel: alocador de memória dinâmica.
- `kernel/src/hora/` — 2.516 linhas, 5 arquivos
- `kernel/src/identidade.rs` — 1.448 linhas: Quem é quem: a chave do Duke, os agentes autorizados e os administradores.
- `kernel/src/imagem.rs` — 115 linhas: A marca da imagem: o que o boot leu de `/etc/duke/imagem` — de onde veio o
- `kernel/src/interpretador.rs` — 4.523 linhas: O interpretador: operar o Duke digitando, num console.
- `kernel/src/irq.rs` — 153 linhas: Contabilidade de interrupções de hardware.
- `kernel/src/log.rs` — 488 linhas: Logging estruturado do kernel.
- `kernel/src/machine.rs` — 302 linhas: Descrição da máquina, independente de arquitetura.
- `kernel/src/main.rs` — 912 linhas: Duke — kernel agent-native em Rust
- `kernel/src/malha.rs` — 1.351 linhas: A malha do Duke no kernel: os programas de um titular cooperando por
- `kernel/src/mensagens.rs` — 843 linhas: As mensagens entre titulares, no kernel: um recurso do sistema, e não um
- `kernel/src/metricas.rs` — 353 linhas: O custo da segurança, medido — o que `security.metrics` diz.
- `kernel/src/mmio.rs` — 146 linhas: Como o kernel alcança a memória de um dispositivo.
- `kernel/src/nativo.rs` — 849 linhas: A interface nativa: o registro de comandos como API dos programas.
- `kernel/src/nucleos.rs` — 678 linhas: Vários núcleos: quantos a máquina tem, quais ligaram, e o pulso de cada um.
- `kernel/src/nvme.rs` — 932 linhas: O disco NVMe: o de uma máquina de verdade — e o de quase toda nuvem.
- `kernel/src/oleoduto.rs` — 532 linhas: O caminho da auditoria: a capacidade que o plano de dados respeita.
- `kernel/src/ordem_das_travas.rs` — 584 linhas: A ordem das travas, conferida enquanto a suíte roda.
- `kernel/src/paginacao.rs` — 900 linhas: Fachada de paginação, neutra de arquitetura.
- `kernel/src/pareamento.rs` — 2.386 linhas: A cerimônia de pareamento no kernel — o autosserviço da Pessoa (D8): uma
- `kernel/src/particoes.rs` — 354 linhas: A tabela de partições do disco.
- `kernel/src/pci.rs` — 697 linhas: Enumeração do barramento PCI.
- `kernel/src/persistencia.rs` — 7.591 linhas: A persistência: o journal na partição de estado, ancorado no TPM.
- `kernel/src/pessoas.rs` — 1.358 linhas: Pessoas: o registro, a autenticação e as sessões.
- `kernel/src/ponteiro.rs` — 366 linhas: O ponteiro: onde o mouse está, o cursor na tela, e o clique.
- `kernel/src/pseudoterminal.rs` — 672 linhas: Os pseudo-terminais: um console do interpretador para cada Terminal.
- `kernel/src/qemu.rs` — 30 linhas: Encerramento do emulador a partir de dentro do kernel.
- `kernel/src/quedas.rs` — 560 linhas: Quedas de energia em pontos exatos, só na compilação da bancada.
- `kernel/src/rastro.rs` — 239 linhas: O rastro da tecla nos relatórios: os contadores retidos enquanto um
- `kernel/src/rede/` — 4.857 linhas, 10 arquivos
- `kernel/src/registro_tcg.rs` — 1.258 linhas: O registro de eventos do TCG, conferido contra os PCR **depois do fecho**
- `kernel/src/relogio.rs` — 292 linhas: O relógio de parede: o RTC da máquina.
- `kernel/src/seguranca.rs` — 395 linhas: O tecido nativo de segurança no kernel: o fio do NSF, as leituras e os
- `kernel/src/selo.rs` — 1.179 linhas: O selo da identidade: a chave do Duke deste boot — da imagem (só nas
- `kernel/src/serial.rs` — 217 linhas: Portas seriais do kernel, independentes de arquitetura.
- `kernel/src/sessoes.rs` — 331 linhas: O estado das sessões cifradas do canal do agente: quem está em cada
- `kernel/src/slots.rs` — 2.282 linhas: A atualização A/B, do lado do kernel: o slot de onde ele veio, a
- `kernel/src/superficies.rs` — 1.599 linhas: As superfícies do compositor que pertencem a processos.
- `kernel/src/tarefas/` — 1.585 linhas, 5 arquivos
- `kernel/src/teclado.rs` — 864 linhas: O teclado: o que uma pessoa digita chega ao kernel.
- `kernel/src/tela/` — 1.845 linhas, 3 arquivos
- `kernel/src/tempo.rs` — 244 linhas: Contagem de tempo desde o boot.
- `kernel/src/temporizador.rs` — 466 linhas: O temporizador do processo (HO-D1, alternativa (t1), e a HO-RELOGIO):
- `kernel/src/testes/` — 65.654 linhas, 38 arquivos
- `kernel/src/testes.rs` — 87.097 linhas: Suíte de testes do kernel.
- `kernel/src/tpm.rs` — 787 linhas: O TPM da máquina, pela interface TIS ou pela CRB.
- `kernel/src/traps.rs` — 674 linhas: Contabilidade e tratamento de falhas, neutra de arquitetura.
- `kernel/src/trava.rs` — 227 linhas: A trava do kernel: exclusão mútua **justa** entre núcleos.
- `kernel/src/ui.rs` — 972 linhas: A árvore semântica: o que está na tela, e o que se pode fazer com cada
- `kernel/src/usb/` — 1.775 linhas, 3 arquivos
- `kernel/src/usuario/` — 8.217 linhas, 6 arquivos
- `kernel/src/vfs/` — 2.511 linhas, 8 arquivos
- `kernel/src/virtio/` — 5.573 linhas, 9 arquivos
- `kernel/src/volume.rs` — 994 linhas: O volume do armazém: a partição própria onde mora o conteúdo dos

## Os testes

0 funções `#[test]` no pacote. A suíte do kernel roda no QEMU: `cargo xtask test --arch x86_64|aarch64`.

## Os documentos que o citam

`docs/DECISOES.md` (81), `README.md` (43), `docs/QUIC.md` (19), `docs/DECISOES-PENDENTES.md` (14), `docs/HANDOFF.md` (14), `docs/PERSISTENCIA.md` (13), `docs/OPERACAO.md` (3), `docs/PLATAFORMAS.md` (3).

## Sempre

As invariantes do CLAUDE.md (1.7) e as decisões fechadas valem aqui como em todo o Duke; este arquivo só aponta, não decide nada.
