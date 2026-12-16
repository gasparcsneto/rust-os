<!-- Gerado por .claude/mapa-de-contexto.py. Não edite: gere de novo. -->

# O mapa de contexto do Duke

O que ler para cada tarefa, sem reler os documentos inteiros (CLAUDE.md, 6.2 e 6.4). Ache a área da tarefa, leia o `CONTEXTO.md` dos pacotes dela e só as seções citadas, pelas linhas: `sed -n 'A,Bp' arquivo`. As invariantes (CLAUDE.md, 1.7) valem sempre, em toda área. Uma área **crítica** anda em lotes pequenos (7.1) e tem o adversário (6.2).

Gerado por `python3 -I .claude/mapa-de-contexto.py`; o `--conferir` diz se está desatualizado.

## Comece por aqui

1. **Onde o projeto está:** `docs/DIAGNOSTICO-ESTRATEGICO-DUKE.md` l. 444–474 — a ponta publicada, o lote em curso, o que espera o dono. Quem fecha um lote o atualiza (5.2).
2. **O que espera o dono:** `docs/DECISOES-PENDENTES.md` e o índice de `docs/DECISOES.md` (parte 2).
3. **A rota da tarefa:** a área na parte 1, e o `CONTEXTO.md` dos pacotes dela. As falhas que valem em toda área: `docs/FALHAS.md` l. 17–34.
4. **O pedido a um agente:** `.claude/PEDIDO.md`. **Os procedimentos** (V1 a V5, mutações, bissecção, promoção): as skills de `.claude/skills/`.

## 1. As rotas por área

### Gate, Policy, autorização e autoridade — **crítica**

- **O código:** `politica/` (23.548 linhas), `kernel/src/autorizacao.rs` (6.184 linhas), `kernel/src/agent/` (14.941 linhas), `kernel/src/sessoes.rs` (331 linhas), `kernel/src/pessoas.rs` (1.358 linhas), `kernel/src/nativo.rs` (849 linhas), `kernel/src/contencao.rs` (569 linhas), `kernel/src/contrapressao.rs` (746 linhas), `kernel/src/coordenacao.rs` (1.014 linhas), `kernel/src/atividade.rs` (217 linhas), `kernel/src/mensagens.rs` (843 linhas), `kernel/src/dispositivos.rs` (294 linhas), `programas/src/bin/` (17.805 linhas), `seguranca/src/regras.rs` (1.621 linhas).
- **O contexto dos pacotes:** `kernel/CONTEXTO.md`, `politica/CONTEXTO.md`, `programas/CONTEXTO.md`, `seguranca/CONTEXTO.md`.
- **Os documentos:** `docs/SEGURANCA.md`, `docs/USABILIDADE.md`, `docs/ATUALIZACAO.md` (as seções na parte 2).
- **As bancadas do V3:** as suítes inteiras.
- **As falhas já vistas:** `docs/FALHAS.md` l. 35–66.
- **As decisões em `docs/DECISOES.md`:** COTA-SOMA (l. 769); AUD-ANEL (l. 1512); AUD-JUNTO (l. 3316); AUD-FALHA (l. 3440); AUD-CAMPO (l. 3520); POL-RAIZ (l. 3636); R13-CONSENT (l. 3691); ALC-TEMP (l. 3748); COTA-SOMA (fechada) (l. 6773); AUD-ANEL (fechada) (l. 6918); AUD-JUNTO (fechada) (l. 6947); AUD-FALHA (fechada) (l. 7089); AUD-CAMPO (fechada) (l. 7194); R13-CONSENT e ALC-TEMP (direção decidida) (l. 7933); C-ORIGEM (fechada) (l. 8039); C-PEDIR (fechada) (l. 8060); C-PEDIR-REMOTO (fechada) (l. 8274); C-PEDIR-PAPEL (fechada) (l. 8293); C-M1 (fechada) (l. 8310); C-ORIGEM-TRANSICAO (fechada) (l. 8349).

### Identidade, TPM, selos e boot medido — **crítica**

- **O código:** `kernel/src/identidade.rs` (1.448 linhas), `kernel/src/tpm.rs` (787 linhas), `kernel/src/selo.rs` (1.179 linhas), `kernel/src/boot_medido.rs` (562 linhas), `kernel/src/registro_tcg.rs` (1.258 linhas), `kernel/src/chaves.rs` (868 linhas), `kernel/src/configuracao.rs` (1.099 linhas), `kernel/src/configuracao_nova.rs` (1.506 linhas), `kernel/src/fecho.rs` (424 linhas), `ancora/` (12.570 linhas).
- **O contexto dos pacotes:** `ancora/CONTEXTO.md`, `kernel/CONTEXTO.md`.
- **Os documentos:** `docs/PLATAFORMAS.md`, `docs/OPERACAO.md` (as seções na parte 2).
- **As bancadas do V3:** identidade, atualizacao.
- **As falhas já vistas:** `docs/FALHAS.md` l. 67–78.
- **As decisões em `docs/DECISOES.md`:** R13-BOOT (l. 1065); R12-IC-TPM (l. 4164); R13-BOOT (fechada) (l. 6893); R13-BOOT: a C-1, a C-2, a C-3 e a C-4 (fechadas) (l. 7319); C-CANCEL7 (fechada) (l. 7967); C-ACEITE-CONSOLE (fechada) (l. 8327).

### Persistência: journal, âncora, armazém, compactação e cópia — **crítica**

- **O código:** `diario/` (2.842 linhas), `ancora/` (12.570 linhas), `armazem/` (4.321 linhas), `kernel/src/persistencia.rs` (7.591 linhas), `kernel/src/armazem.rs` (1.828 linhas), `kernel/src/copia.rs` (710 linhas), `kernel/src/volume.rs` (994 linhas), `kernel/src/particoes.rs` (354 linhas), `kernel/src/bloco.rs` (572 linhas), `kernel/src/imagem.rs` (115 linhas), `kernel/src/quedas.rs` (560 linhas).
- **O contexto dos pacotes:** `ancora/CONTEXTO.md`, `armazem/CONTEXTO.md`, `diario/CONTEXTO.md`, `kernel/CONTEXTO.md`.
- **Os documentos:** `docs/PERSISTENCIA.md`, `docs/ARMAZENAMENTO.md`, `docs/OPERACAO.md` (as seções na parte 2).
- **As bancadas do V3:** persistencia, copia.
- **As falhas já vistas:** `docs/FALHAS.md` l. 79–91.
- **As decisões em `docs/DECISOES.md`:** P-HISTORIA (l. 1553); R13-DESFAZER (l. 3775); B5-1 (l. 4288); B5-2 (l. 4306); B5-3 (l. 4318); B5-4 (l. 4332); C-COMPACTA-ORDEM (direção decidida) (l. 8182).

### Atualização A/B, iniciador e medição — **crítica**

- **O código:** `atualizacao/` (9.022 linhas), `iniciador/` (5.967 linhas), `protocolo/` (8.614 linhas), `bancada-efi/` (818 linhas), `kernel/src/slots.rs` (2.282 linhas).
- **O contexto dos pacotes:** `atualizacao/CONTEXTO.md`, `bancada-efi/CONTEXTO.md`, `iniciador/CONTEXTO.md`, `kernel/CONTEXTO.md`, `protocolo/CONTEXTO.md`.
- **Os documentos:** `docs/ATUALIZACAO.md` (as seções na parte 2).
- **As bancadas do V3:** atualizacao, iniciador.
- **As falhas já vistas:** `docs/FALHAS.md` l. 92–104.
- **As decisões em `docs/DECISOES.md`:** R13-BOOT (l. 1065); R13-BOOT (fechada) (l. 6893); R13-BOOT: a C-1, a C-2, a C-3 e a C-4 (fechadas) (l. 7319).

### Criptografia, canal seguro (Noise), TLS e certificados — **crítica**

- **O código:** `sigilo/` (4.647 linhas), `tls/` (4.387 linhas), `kernel/src/aleatorio.rs` (135 linhas).
- **O contexto dos pacotes:** `kernel/CONTEXTO.md`, `sigilo/CONTEXTO.md`, `tls/CONTEXTO.md`.
- **Os documentos:** `docs/SEGURANCA.md`, `docs/QUIC.md` (as seções na parte 2).
- **As bancadas do V3:** as suítes inteiras.
- **As decisões em `docs/DECISOES.md`:** R12-SIMD (l. 3800); R12-CERT (l. 3851); R12-mTLS (l. 4076); R12-QUIC (l. 4130); CERT-B (l. 5886); R12-CERT-RAIZ (fechada) (l. 7280); R12-CERT: a Root YE e a REVOGA (l. 7919).

### Tecido de segurança (NSF): observação, incidente e evidência — **crítica**

- **O código:** `seguranca/` (14.138 linhas), `kernel/src/seguranca.rs` (395 linhas), `kernel/src/rastro.rs` (239 linhas), `kernel/src/eventos.rs` (830 linhas), `kernel/src/oleoduto.rs` (532 linhas), `kernel/src/metricas.rs` (353 linhas).
- **O contexto dos pacotes:** `kernel/CONTEXTO.md`, `seguranca/CONTEXTO.md`.
- **Os documentos:** `docs/SEGURANCA.md` (as seções na parte 2).
- **As bancadas do V3:** as suítes inteiras.
- **As decisões em `docs/DECISOES.md`:** AUD-ANEL (l. 1512); AUD-JUNTO (l. 3316); AUD-FALHA (l. 3440); AUD-CAMPO (l. 3520); AUD-ANEL (fechada) (l. 6918); AUD-JUNTO (fechada) (l. 6947); AUD-FALHA (fechada) (l. 7089); AUD-CAMPO (fechada) (l. 7194).

### Malha, enlace, pareamento, fluxos, SDK e handoff

- **O código:** `kernel/src/malha.rs` (1.351 linhas), `kernel/src/enlace.rs` (1.857 linhas), `kernel/src/pareamento.rs` (2.386 linhas), `kernel/src/fluxo.rs` (1.659 linhas), `kernel/src/fluxo/` (1.804 linhas), `kernel/src/fios/` (5.190 linhas), `kernel/src/aviso.rs` (1.236 linhas), `kernel/src/temporizador.rs` (466 linhas), `sdk/modelo/` (397 linhas).
- **O contexto dos pacotes:** `kernel/CONTEXTO.md`.
- **Os documentos:** `docs/MALHA.md`, `docs/ENLACE.md`, `docs/PAREAMENTO.md`, `docs/FLUXOS.md`, `docs/SDK.md`, `docs/HANDOFF.md` (as seções na parte 2).
- **As bancadas do V3:** enlace, pareamento, fluxo, sdk.
- **As falhas já vistas:** `docs/FALHAS.md` l. 109–116.
- **As decisões em `docs/DECISOES.md`:** R15-HANDOFF (l. 939); R15-REMOTOS (l. 4218); R15-PRESENCA (l. 4234); R15-CONTINUIDADE (l. 4251); R15-PACOTES (l. 4269); DN-4 (l. 5833); SDK-CANAL (l. 5848); R15-HANDOFF (fechada) (l. 6866); R15-HANDOFF: a DH-4 e o que se decide com ela (fechadas) (l. 7372); C-PEDIR-REMOTO (fechada) (l. 8274).

### Hora, relógios e timer

- **O código:** `hora/` (5.942 linhas), `kernel/src/hora/` (2.516 linhas), `kernel/src/relogio.rs` (292 linhas), `kernel/src/tempo.rs` (244 linhas), `kernel/src/temporizador.rs` (466 linhas).
- **O contexto dos pacotes:** `hora/CONTEXTO.md`, `kernel/CONTEXTO.md`.
- **As bancadas do V3:** tempo.
- **As falhas já vistas:** `docs/FALHAS.md` l. 117–127.

### Tela, compositor, janelas e interface

- **O código:** `kernel/src/tela/` (1.845 linhas), `kernel/src/grafico/` (2.135 linhas), `kernel/src/superficies.rs` (1.599 linhas), `kernel/src/ui.rs` (972 linhas), `toolkit/` (2.443 linhas), `aparencia/` (265 linhas), `tipografia/` (272 linhas), `kernel/src/interpretador.rs` (4.523 linhas), `kernel/src/pseudoterminal.rs` (672 linhas), `kernel/src/barra.rs` (800 linhas).
- **O contexto dos pacotes:** `aparencia/CONTEXTO.md`, `kernel/CONTEXTO.md`, `tipografia/CONTEXTO.md`, `toolkit/CONTEXTO.md`.
- **Os documentos:** `docs/INTERFACE.md`, `docs/USABILIDADE.md` (as seções na parte 2).
- **As bancadas do V3:** a suíte com `--video virtio`.
- **As falhas já vistas:** `docs/FALHAS.md` l. 128–136.
- **As decisões em `docs/DECISOES.md`:** C-JANELA (fechada) (l. 7989).

### Rede, HTTP e protocolos externos dos programas

- **O código:** `kernel/src/rede/` (4.857 linhas), `kernel/src/e1000.rs` (787 linhas), `http/` (13.694 linhas), `web3/` (17.591 linhas).
- **O contexto dos pacotes:** `http/CONTEXTO.md`, `kernel/CONTEXTO.md`, `web3/CONTEXTO.md`.
- **Os documentos:** `docs/ICP.md`, `docs/QUIC.md` (as seções na parte 2).
- **As bancadas do V3:** as suítes inteiras.
- **As decisões em `docs/DECISOES.md`:** R12-PROXY (l. 4108); R12-IC-TPM (l. 4164); R12-IC-VALOR (l. 4184); R12-IC-OUTROS (l. 4205); R12-IC-NOS (l. 5867).

### Memória, tarefas, interrupções e drivers

- **O código:** `kernel/src/paginacao.rs` (900 linhas), `kernel/src/heap.rs` (518 linhas), `kernel/src/frames.rs` (778 linhas), `kernel/src/tarefas/` (1.585 linhas), `kernel/src/irq.rs` (153 linhas), `kernel/src/traps.rs` (674 linhas), `kernel/src/nucleos.rs` (678 linhas), `kernel/src/arch/` (18.356 linhas), `kernel/src/nvme.rs` (932 linhas), `kernel/src/pci.rs` (697 linhas), `kernel/src/usb/` (1.775 linhas), `kernel/src/vfs/` (2.511 linhas), `kernel/src/virtio/` (5.573 linhas), `kernel/src/mmio.rs` (146 linhas), `kernel/src/serial.rs` (217 linhas), `kernel/src/teclado.rs` (864 linhas), `kernel/src/ponteiro.rs` (366 linhas), `kernel/src/qemu.rs` (30 linhas), `kernel/src/main.rs` (912 linhas), `kernel/src/machine.rs` (302 linhas), `kernel/src/trava.rs` (227 linhas), `kernel/src/ordem_das_travas.rs` (584 linhas), `kernel/src/log.rs` (488 linhas).
- **O contexto dos pacotes:** `kernel/CONTEXTO.md`.
- **Os documentos:** `docs/DEPURACAO.md` (as seções na parte 2).
- **As bancadas do V3:** as suítes inteiras, nas duas arquiteturas.
- **As falhas já vistas:** `docs/FALHAS.md` l. 139–143.
- **As decisões em `docs/DECISOES.md`:** M-EXEC (l. 233); DT-1 (l. 376); M-EXEC (fechada) (l. 6155); DT-1 (fechada) (l. 6291); DT-1: os residuais C1 a C5 (fechados) (l. 7667).

### Programas de usuário

- **O código:** `programas/` (25.259 linhas), `kernel/src/usuario/` (8.217 linhas).
- **O contexto dos pacotes:** `kernel/CONTEXTO.md`, `programas/CONTEXTO.md`.
- **Os documentos:** `docs/SDK.md` (as seções na parte 2).
- **As bancadas do V3:** as suítes inteiras.
- **As decisões em `docs/DECISOES.md`:** A9-RESUMO (l. 5773).

### Senha e botão de energia

- **O código:** `kernel/src/botao.rs` (466 linhas), `kernel/src/energia.rs` (405 linhas).
- **O contexto dos pacotes:** `kernel/CONTEXTO.md`.
- **Os documentos:** `docs/USABILIDADE.md` (as seções na parte 2).
- **As bancadas do V3:** senha, botao.

### Build, xtask, CI, compilador e eficiência

- **O código:** `xtask/` (106.901 linhas), `kernel/src/testes/` (65.697 linhas), `kernel/src/testes.rs` (87.097 linhas), `.github/`, `rust-toolchain.toml`, `.claude/`.
- **O contexto dos pacotes:** `kernel/CONTEXTO.md`, `xtask/CONTEXTO.md`.
- **Os documentos:** `docs/EFICIENCIA.md`, `docs/DEPURACAO.md` (as seções na parte 2).
- **As bancadas do V3:** nenhuma além das suítes.
- **As falhas já vistas:** `docs/FALHAS.md` l. 148–167.

## 2. O índice dos documentos

A linha inicial e a final de cada seção. Nos maiores, até o nível 3.

### `README.md` (22.103 linhas)

- l. 1–14: Duke
  - l. 15–79: O que torna o Duke diferente
  - l. 80–214: Começando
  - l. 215–352: Comandos disponíveis
  - l. 353–1071: Arquitetura
  - l. 1072–1100: Multitarefa cooperativa
  - l. 1101–1154: Multitarefa preemptiva
  - l. 1155–2284: Vários núcleos
  - l. 2285–4064: Userspace
  - l. 4065–4177: Interface nativa
  - l. 4178–4414: Armazenamento nativo
  - l. 4415–6737: Rede nativa
  - l. 6738–9694: O tecido de segurança
  - l. 9695–11029: O tempo
  - l. 11030–11870: O código de fora da imagem
  - l. 11871–12382: O Internet Computer
  - l. 12383–16312: Vários agentes
  - l. 16313–16862: Operação
  - l. 16863–16966: A malha
  - l. 16967–17081: O enlace entre dispositivos
  - l. 17082–17207: O pareamento pela própria pessoa
  - l. 17208–17354: Os fluxos da malha
  - l. 17355–17927: O SDK da malha
  - l. 17928–17979: Barramento PCI
  - l. 17980–18061: Operar por uma pessoa
  - l. 18062–18181: A árvore semântica
  - l. 18182–18274: A tela que só mostra o que se manda
  - l. 18275–18346: O compositor
  - l. 18347–18408: A barra superior
  - l. 18409–18534: O console rola
  - l. 18535–18605: O mouse
  - l. 18606–18761: Sistema de arquivos
  - l. 18762–19225: O iniciador UEFI
  - l. 19226–21530: Testes
  - l. 21531–21575: Depuração
  - l. 21576–21600: Como o Duke é desenvolvido
  - l. 21601–21607: Idioma
  - l. 21608–22097: Roteiro
  - l. 22098–22103: Licença

### `docs/ARMAZENAMENTO.md` (426 linhas)

- l. 1–2: Armazenamento nativo
  - l. 3–19: O que é
  - l. 20–34: Os conceitos, e onde cada um mora
  - l. 35–72: A partição própria
  - l. 73–101: O ponto de commit
  - l. 102–145: A ordem de uma mutação
  - l. 146–156: Lotes
  - l. 157–168: Versão
  - l. 169–188: Diretórios e renomear
  - l. 189–212: Conteúdo binário
  - l. 213–238: Cotas
  - l. 239–249: Arrendamento
  - l. 250–282: Leitura
  - l. 283–368: A cópia de segurança e a restauração
  - l. 369–407: A política padrão
  - l. 408–426: O que não está aqui

### `docs/ATUALIZACAO.md` (886 linhas)

- l. 1–17: A atualização A/B
  - l. 18–50: O que não muda
  - l. 51–76: O disco
  - l. 77–115: A imagem de um slot
  - l. 116–151: Quem confia em quê
  - l. 152–178: O anti-rollback
  - l. 179–231: O fluxo inteiro
  - l. 232–511: A configuração nova pelo quórum
  - l. 512–549: O estado e a reconciliação
  - l. 550–568: As migrações
  - l. 569–609: Quedas de energia, passo a passo
  - l. 610–628: Concorrência
  - l. 629–677: O que o operador faz
  - l. 678–697: A auditoria
  - l. 698–841: Os testes
  - l. 842–886: O que fica de fora

### `docs/COMPILADOR.md` (170 linhas)

- l. 1–16: O compilador
  - l. 17–72: 4.1 O compilador oficial
  - l. 73–106: 4.2 A CI oficial e o canário
  - l. 107–135: 4.3 A promoção
  - l. 136–170: 4.4 A proveniência

### `docs/DECISOES-PENDENTES.md` (1.085 linhas)

- l. 1–51: As cinco decisões [C] pendentes (14/12/2026)
  - l. 52–53: A janela da configuração, comum às decisões 1 e 2
    - l. 54–76: Os estados
    - l. 77–96: O cancelamento, o firmware, os PCRs e os selos
    - l. 97–117: As quedas de energia
    - l. 118–135: As operações de emergência
  - l. 136–140: 1. C-CANCEL7 — o `cancel` sob a `C_c` que muda o PCR 7
    - l. 141–156: O problema
    - l. 157–167: As evidências
    - l. 168–182: As alternativas
    - l. 183–195: Os riscos
    - l. 196–207: O impacto arquitetural
    - l. 208–218: A recuperação segura
    - l. 219–224: A recomendação
    - l. 225–238: O plano de validação
  - l. 239–242: 2. C-JANELA — o `policy.write` e o `policy.assign` com a `C_c` armada
    - l. 243–270: O problema
    - l. 271–283: O bloqueio administrativo
    - l. 284–301: As alternativas
    - l. 302–312: Os riscos
    - l. 313–319: O impacto arquitetural
    - l. 320–328: A recuperação segura
    - l. 329–335: A recomendação
    - l. 336–351: O plano de validação
  - l. 352–355: 3. C-ORIGEM — a origem da identidade selada
    - l. 356–374: O problema
    - l. 375–387: As evidências
    - l. 388–410: As alternativas
    - l. 411–423: Os riscos
    - l. 424–431: O impacto arquitetural
    - l. 432–437: A recomendação
    - l. 438–459: O plano de validação
  - l. 460–463: 4. C-PEDIR — as recusas do pedido nativo antes da taxa
    - l. 464–489: O problema
    - l. 490–500: As evidências
    - l. 501–515: As alternativas
    - l. 516–528: Os riscos
    - l. 529–535: O impacto arquitetural
    - l. 536–539: A recomendação
    - l. 540–558: O plano de validação
  - l. 559–565: 5. C-COMPACTA-ORDEM — a ordem do `configure` na base compactada
    - l. 566–578: O problema
    - l. 579–593: As evidências
    - l. 594–605: As duas garantias a preservar
    - l. 606–658: As alternativas e como cada uma preserva as duas
    - l. 659–667: A recomendação
    - l. 668–681: O plano de validação (da (ii), se aprovada)
    - l. 682–691: O resíduo B-1 (registrado, sem proposta)
  - l. 692–707: As perguntas ao dono
  - l. 708–722: As novas pendentes, achadas na implementação de 14/12/2026
    - l. 723–776: 6. C-PEDIR-REMOTO — o dispositivo pareado sem relação válida
    - l. 777–825: 7. C-PEDIR-PAPEL — as recusas de quem tem papel antes da taxa
    - l. 826–869: 8. C-M1 — a troca de senha de quem a `C_c` muda, na janela
    - l. 870–945: 9. C-ACEITE-CONSOLE — de qual console veio a entrega do aceite
    - l. 946–1036: 10. C-ORIGEM-TRANSICAO — o que a prova de origem aceita numa transição
    - l. 1037–1057: As perguntas ao dono
  - l. 1058–1085: As previsíveis (15/12/2026)

### `docs/DECISOES.md` (8.379 linhas)

- l. 1–91: As decisões abertas
  - l. 92–120: O índice
    - l. 121–144: A tabela das decididas
  - l. 145–230: A ordem recomendada
  - l. 231–232: As propostas completas
    - l. 233–375: M-EXEC
    - l. 376–768: DT-1
    - l. 769–938: COTA-SOMA
    - l. 939–1064: R15-HANDOFF
    - l. 1065–1503: R13-BOOT
  - l. 1504–1511: As outras
    - l. 1512–1552: AUD-ANEL
    - l. 1553–3315: P-HISTORIA
    - l. 3316–3439: AUD-JUNTO
    - l. 3440–3519: AUD-FALHA
    - l. 3520–3635: AUD-CAMPO
    - l. 3636–3690: POL-RAIZ
    - l. 3691–3747: R13-CONSENT
    - l. 3748–3774: ALC-TEMP
    - l. 3775–3799: R13-DESFAZER
    - l. 3800–3850: R12-SIMD
    - l. 3851–4075: R12-CERT
    - l. 4076–4107: R12-mTLS
    - l. 4108–4129: R12-PROXY
    - l. 4130–4163: R12-QUIC
    - l. 4164–4183: R12-IC-TPM
    - l. 4184–4204: R12-IC-VALOR
    - l. 4205–4217: R12-IC-OUTROS
    - l. 4218–4233: R15-REMOTOS
    - l. 4234–4250: R15-PRESENCA
    - l. 4251–4268: R15-CONTINUIDADE
    - l. 4269–4287: R15-PACOTES
    - l. 4288–4305: B5-1
    - l. 4306–4317: B5-2
    - l. 4318–4331: B5-3
    - l. 4332–4342: B5-4
  - l. 4343–4364: As que o coordenador executa
    - l. 4365–4381: A1-4
    - l. 4382–5729: F4
    - l. 5730–5772: I7
    - l. 5773–5832: A9-RESUMO
    - l. 5833–5847: DN-4
    - l. 5848–5866: SDK-CANAL
    - l. 5867–5885: R12-IC-NOS
    - l. 5886–6060: CERT-B
  - l. 6061–6133: As fechadas que não se reabrem
    - l. 6134–7301: As decididas em 30/11/2026
    - l. 7302–7948: As decididas em 7/12/2026
    - l. 7949–8248: As decididas em 14/12/2026
    - l. 8249–8379: As decididas em 15/12/2026

### `docs/DEPURACAO.md` (437 linhas)

- l. 1–7: Depuração
  - l. 8–24: O que o Duke tem
  - l. 25–86: Depurador: `cargo xtask debug`
  - l. 87–134: Símbolos: `cargo xtask simbolo`
  - l. 135–167: Desmontagem: `cargo xtask asm`
  - l. 168–199: O que não funciona aqui, e por quê
  - l. 200–437: O ciclo

### `docs/DIAGNOSTICO-ESTRATEGICO-DUKE.md` (737 linhas)

- l. 1–38: Diagnóstico estratégico do Duke OS
  - l. 39–151: 1. O painel executivo
  - l. 152–214: 2. Os objetivos recuperados
  - l. 215–239: 3. O inventário das capacidades
  - l. 240–278: 4. A matriz de maturidade
  - l. 279–346: 5. A rastreabilidade
  - l. 347–379: 6. A visão de produto: a distância até um sistema utilizável
  - l. 380–443: 7. A proposta de roteiro
  - l. 444–474: 8. O estado de hoje (15/12/2026)
  - l. 475–717: O próximo marco depois do handoff: as D-1 e D-2
  - l. 718–737: Os macro-lotes (decididos em 15/12/2026)

### `docs/EFICIENCIA.md` (200 linhas)

- l. 1–13: A eficiência do desenvolvimento
  - l. 14–87: A linha de base (15/12/2026)
  - l. 88–103: Os indicadores
  - l. 104–145: As medidas
  - l. 146–200: A medição do mapa de contexto

### `docs/ENLACE.md` (359 linhas)

- l. 1–22: O enlace entre dispositivos
  - l. 23–65: As decisões
  - l. 66–89: A identidade e o registro
  - l. 90–113: O enlace
  - l. 114–162: A origem
  - l. 163–181: O destino
  - l. 182–191: Suspensão e revogação
  - l. 192–204: Auditoria e proveniência
  - l. 205–215: O que fica de fora
  - l. 216–257: Testes
  - l. 258–350: A pessoa no teclado das bancadas
  - l. 351–359: Medidas

### `docs/FALHAS.md` (167 linhas)

- l. 1–16: As falhas já vistas
  - l. 17–34: Em toda área
  - l. 35–66: Gate, Policy, autorização e autoridade
  - l. 67–78: Identidade, TPM, selos e boot medido
  - l. 79–91: Persistência: journal, âncora, armazém, compactação e cópia
  - l. 92–104: Atualização A/B, iniciador e medição
  - l. 105–106: Criptografia, canal seguro (Noise), TLS e certificados
  - l. 107–108: Tecido de segurança (NSF): observação, incidente e evidência
  - l. 109–116: Malha, enlace, pareamento, fluxos, SDK e handoff
  - l. 117–127: Hora, relógios e timer
  - l. 128–136: Tela, compositor, janelas e interface
  - l. 137–138: Rede, HTTP e protocolos externos dos programas
  - l. 139–143: Memória, tarefas, interrupções e drivers
  - l. 144–145: Programas de usuário
  - l. 146–147: Senha e botão de energia
  - l. 148–167: Build, xtask, CI, compilador e eficiência

### `docs/FLUXOS.md` (665 linhas)

- l. 1–36: Os fluxos da malha (DN-2)
  - l. 37–72: As decisões (DF-1 a DF-6)
  - l. 73–110: Os comandos
  - l. 111–210: Os estados
  - l. 211–298: A autoridade
  - l. 299–340: Entre dois Dukes
  - l. 341–356: Memória e cotas
  - l. 357–364: Revogação e encerramento
  - l. 365–426: Auditoria e proveniência
  - l. 427–434: O que fica de fora
  - l. 435–517: Testes
  - l. 518–642: Mutações
  - l. 643–665: Medidas

### `docs/HANDOFF.md` (1.540 linhas)

- l. 1–59: O handoff entre dois Dukes da Pessoa (R15-HANDOFF)
  - l. 60–61: O escopo do primeiro marco
    - l. 62–85: O que se transfere
    - l. 86–106: O que fica de fora, e por quê
  - l. 107–108: O protocolo
    - l. 109–127: Os papéis
    - l. 128–158: As mensagens
    - l. 159–217: A ordem
    - l. 218–239: Os prazos
    - l. 240–252: O que viaja, e o que nunca viaja
    - l. 253–278: Na dúvida, a origem não solta
    - l. 279–300: O replay e a duplicação
    - l. 301–320: A revogação concorrente
    - l. 321–335: Por que não se promete exatamente uma vez
  - l. 336–389: O destino: o acolhedor da Pessoa
  - l. 390–391: O aceite pela entrada da Pessoa
    - l. 392–409: A regra
    - l. 410–427: O que a DT-1 já garante a esse aceite
    - l. 428–445: O que falta
    - l. 446–531: A decisão que espera: a DH-4 [C]
  - l. 532–542: Para onde: o nome do pareamento, e o dispositivo fixado
    - l. 543–597: A revisão pontual da DH-3 (a I-4a)
  - l. 598–625: A autoridade
  - l. 626–637: Auditoria e proveniência
  - l. 638–642: Os incrementos
    - l. 643–662: 1. O protocolo, puro — `protocolo/src/handoff.rs`
    - l. 663–678: 2. A política
    - l. 679–727: 3. O acolhedor — `programas/src/bin/acolhedor.rs`, `programas/src/handoff.rs`
    - l. 728–772: 4. A origem e o retomado, na conversa
    - l. 773–788: 5. A bancada de duas máquinas — `cargo xtask sdk`
    - l. 789–796: 6. O formulário
    - l. 797–823: 7. O adversário e a validação
  - l. 824–873: As invariantes
  - l. 874–884: O que fica de fora
  - l. 885–926: Os riscos residuais
  - l. 927–938: O estado
    - l. 939–991: O que os incrementos 1 e 2 fizeram
    - l. 992–1076: O que o incremento 3 fez
    - l. 1077–1111: O adversário dos incrementos 1 e 2 (1/12/2026, sobre `17f8188`)
    - l. 1112–1253: O que o incremento 4 fez
    - l. 1254–1369: O que o incremento 6 fez
    - l. 1370–1438: A I-4a: o dispositivo fixado
    - l. 1439–1489: A HO-I1: o acolhedor sem `fabric.remote`
    - l. 1490–1540: Os prazos, com o temporizador (a HO-D1)

### `docs/ICP.md` (2.613 linhas)

- l. 1–36: O Internet Computer (ICP-1, ICP-3, ICP-4a, ICP-4b, ICP-4c, ICP-4d, ICP-4e e ICP-5)
  - l. 37–77: O caminho de uma consulta
  - l. 78–97: Três coisas que não se confundem
  - l. 98–119: O desfecho, numa palavra
  - l. 120–153: A declaração
  - l. 154–170: As bibliotecas
  - l. 171–212: A bancada
  - l. 213–252: Os casos
  - l. 253–280: A fumaça
  - l. 281–306: As medidas
  - l. 307–338: As mutações
  - l. 339–356: A chamada assinada (ICP-3)
    - l. 357–383: A chave é da identidade
    - l. 384–398: Os comandos
    - l. 399–422: A assinatura, passo a passo
    - l. 423–433: O domínio
    - l. 434–441: O que o kernel sabe
    - l. 442–473: A chamada de atualização
    - l. 474–489: O desfecho da chamada
    - l. 490–515: A declaração ancorada na assinatura
    - l. 516–537: O journal das chaves
    - l. 538–553: A bancada, de novo
    - l. 554–591: Os casos
    - l. 592–618: A fumaça
    - l. 619–638: As medidas
    - l. 639–673: As mutações
  - l. 674–685: O TLS público (ICP-4a)
    - l. 686–739: O que mudou
    - l. 740–759: A bancada
    - l. 760–873: Os casos
    - l. 874–900: O tamanho
    - l. 901–920: As medidas
    - l. 921–978: As mutações
  - l. 979–990: A rede principal (ICP-4b)
    - l. 991–1038: A configuração da imagem
    - l. 1039–1060: O DNS só resolve
    - l. 1061–1094: O programa `livro` e a consulta medida
    - l. 1095–1153: Os casos
    - l. 1154–1343: A fumaça real
    - l. 1344–1393: As medidas
    - l. 1394–1433: As mutações
    - l. 1434–1470: O que fica de fora
  - l. 1471–1488: A consulta assinada e a replicada (ICP-4c)
    - l. 1489–1520: A consulta assinada
    - l. 1521–1529: A consulta replicada
    - l. 1530–1547: O desfecho e a declaração
    - l. 1548–1556: A bancada
    - l. 1557–1601: Os casos
    - l. 1602–1628: O tamanho e as medidas
    - l. 1629–1655: As mutações
  - l. 1656–1674: O valor na bancada: o ICRC-1 e o CMC (ICP-4d)
    - l. 1675–1695: O valor não é recurso do Duke
    - l. 1696–1708: O Candid composto
    - l. 1709–1724: O ICRC-1 e o CMC
    - l. 1725–1743: A repetição
    - l. 1744–1771: O programa `carteira`
    - l. 1772–1783: A bancada
    - l. 1784–1848: Os casos
    - l. 1849–1891: O tamanho e as medidas
    - l. 1892–1927: As mutações
  - l. 1928–1947: A gestão de canister, na bancada (ICP-4e)
    - l. 1948–1964: O canister não é recurso do Duke
    - l. 1965–1975: A chamada ao canister de gerenciamento
    - l. 1976–1994: O gerenciamento e o ledger de cycles
    - l. 1995–2005: A repetição
    - l. 2006–2022: Os módulos e o upgrade
    - l. 2023–2053: O programa `implantacao`
    - l. 2054–2072: A bancada
    - l. 2073–2158: Os casos
    - l. 2159–2213: O tamanho e as medidas
    - l. 2214–2253: As mutações
  - l. 2254–2288: A semente selada no TPM (ICP-5)
  - l. 2289–2311: O gestor de canisters (uso real)
    - l. 2312–2320: O pedido e a resposta
    - l. 2321–2379: As proteções
    - l. 2380–2398: Os módulos grandes
    - l. 2399–2429: A corrida do arrendamento
    - l. 2430–2457: Os testes
    - l. 2458–2537: As mutações
    - l. 2538–2569: As medidas
    - l. 2570–2580: Na rede principal
  - l. 2581–2613: O que não existe ainda

### `docs/INTERFACE.md` (511 linhas)

- l. 1–12: Interface nativa — desenho da fase 7
  - l. 13–73: O que já existe, e o que falta
  - l. 74–108: Princípios
  - l. 109–472: O desenho
  - l. 473–503: O roteiro, reorganizado
  - l. 504–511: Incrementos e estado

### `docs/MALHA.md` (311 linhas)

- l. 1–11: A malha do Duke
  - l. 12–26: O princípio
  - l. 27–47: Os conceitos
  - l. 48–58: A identidade de um programa
  - l. 59–82: As permissões e a política
  - l. 83–111: O caminho de um pedido
  - l. 112–124: A descoberta e a privacidade
  - l. 125–135: Replay, duplicata e cotas
  - l. 136–183: Revogação e fim
  - l. 184–205: A espera
  - l. 206–211: Energia
  - l. 212–242: Auditoria e proveniência
  - l. 243–250: Volátil
  - l. 251–272: Como um programa usa
  - l. 273–290: O que fica de fora
  - l. 291–311: Testes

### `docs/OPERACAO.md` (1.215 linhas)

- l. 1–16: Operar um Duke
  - l. 17–112: A máquina de referência
  - l. 113–797: A imagem
  - l. 798–854: A rede
  - l. 855–980: Os comandos de todo dia
  - l. 981–1036: Quando algo dá errado
  - l. 1037–1199: O que o Duke ainda não faz (grupo B)
  - l. 1200–1215: O que fica de fora de propósito (grupo C)

### `docs/PAREAMENTO.md` (392 linhas)

- l. 1–30: O pareamento da Pessoa (D8)
  - l. 31–57: A decisão (DN-1, opção A)
  - l. 58–84: Os comandos
  - l. 85–114: O protocolo
  - l. 115–204: Os estados
  - l. 205–225: A autoridade
  - l. 226–245: A persistência
  - l. 246–257: Auditoria e proveniência
  - l. 258–269: Revogação
  - l. 270–277: O que fica de fora
  - l. 278–344: Testes
  - l. 345–375: Mutações
  - l. 376–392: Medidas

### `docs/PERSISTENCIA.md` (4.891 linhas)

- l. 1–12: Persistência — desenho do ponto 7
  - l. 13–36: O que o ponto 7 constrói
  - l. 37–44: Requisito de segurança: a revogação administrativa sobrevive ao reboot
    - l. 45–62: R1. A revogação é uma lápide permanente
    - l. 63–75: R2. Gravar antes de responder
    - l. 76–89: R3. No boot, nada administrativo antes do journal
    - l. 90–106: R4. Falhar fechado
    - l. 107–132: R5. Uma geração administrativa monotônica
    - l. 133–175: R6. Restauração de um estado anterior
    - l. 176–205: R7. Testes que o ponto 7 terá de ter
  - l. 206–207: Como ficou (7.0 a 7.3)
    - l. 208–221: As peças
    - l. 222–237: O boot
    - l. 238–254: O portão
    - l. 255–266: A geração
    - l. 267–277: O relógio
    - l. 278–315: Os testes
    - l. 316–368: As mutações
  - l. 369–370: Como ficou (7.4)
    - l. 371–398: As mensagens no journal
    - l. 399–417: O tempo e os ids
    - l. 418–437: As fronteiras entre o disco e o TPM
    - l. 438–458: As quedas, em cada ponto
  - l. 459–460: Como ficou (7.5)
    - l. 461–661: A auditoria no journal
    - l. 662–691: O que mudou por baixo
    - l. 692–714: As mutações do 7.5
  - l. 715–716: Como ficou (7.6)
    - l. 717–738: As duas regiões
    - l. 739–777: A base
    - l. 778–803: A ordem
    - l. 804–898: A região cheia
    - l. 899–906: A criação interrompida, com as regiões
    - l. 907–932: O que mudou por baixo
    - l. 933–980: As mutações do 7.6
    - l. 981–1014: O que fica para depois
  - l. 1015–1016: Como ficou (7.7)
    - l. 1017–1055: A sessão autenticada
    - l. 1056–1086: A senha nova cifrada, e autenticada
    - l. 1087–1105: A chave do TPM, fixada no journal
    - l. 1106–1145: O TPM físico
    - l. 1146–1162: O boot, passo a passo
    - l. 1163–1179: O avanço que não se sabe se aconteceu
    - l. 1180–1195: Contador, rollback e replay
    - l. 1196–1217: As quedas, em cada fronteira com o TPM
    - l. 1218–1223: Pessoa, agente e sistema
    - l. 1224–1243: O que mudou por baixo
    - l. 1244–1307: As mutações do 7.7
    - l. 1308–1348: O que fica para depois
  - l. 1349–1363: A auditoria e o contador
    - l. 1364–1390: Quem avança o contador
    - l. 1391–1406: Como ficou garantido
    - l. 1407–1423: O que o contador não protege mais
    - l. 1424–1454: A fronteira: o rabo da auditoria não traz estado
    - l. 1455–1465: Três propriedades, separadas
    - l. 1466–1484: Os testes
    - l. 1485–1505: As mutações
  - l. 1506–1526: Decisões tomadas
  - l. 1527–1575: O armazém e o journal de estado
  - l. 1576–1629: As chaves de assinatura (ICP-3)
  - l. 1630–1637: O cofre das chaves no TPM (ICP-5)
    - l. 1638–1670: O objeto selado
    - l. 1671–1696: A morte de uma chave e o índice de geração
    - l. 1697–1720: O boot
    - l. 1721–1738: O formato
    - l. 1739–1763: A migração das chaves antigas
    - l. 1764–1771: O que o cofre não é
    - l. 1772–1813: Os testes
    - l. 1814–1844: As mutações
    - l. 1845–1878: As medidas
    - l. 1879–1894: Os riscos que ficam
  - l. 1895–1912: Fases e estado
  - l. 1913–1950: A atualização A/B
    - l. 1951–1976: Os blocos medidos (R13-BOOT, I1)
    - l. 1977–2021: O fecho do PCR 8 (R13-BOOT, I3)
  - l. 2022–2087: A identidade do Duke (B2)
    - l. 2088–2142: As mutações do B2
  - l. 2143–2155: Como ficou (R13-I4): o selo medido da identidade e a geração
    - l. 2156–2185: A área v2
    - l. 2186–2231: Os dois estágios
    - l. 2232–2306: O conjunto vivo e a previsão
    - l. 2307–2321: Crescer: G1–G3
    - l. 2322–2366: Encolher, e a morte de uma chave: A1–A6
    - l. 2367–2403: O passo R
    - l. 2404–2431: As quedas, em cada ponto
    - l. 2432–2453: A compactação
    - l. 2454–2463: O que fica fora
  - l. 2464–2613: O disco hostil
  - l. 2614–2795: O firmware parado da CI 436
    - l. 2796–2904: A ordem de boot
  - l. 2905–2921: A cópia da auditoria para o journal: a trava do gate
    - l. 2922–2985: A cópia
    - l. 2986–3002: O que continua com a trava
    - l. 3003–3011: Os testes
    - l. 3012–3083: A medida, antes e depois
    - l. 3084–3129: As mutações
  - l. 3130–3160: Os leitores e o anexar: a trava do gate sem o alocador
    - l. 3161–3183: O anel compartilha os registros
    - l. 3184–3228: Cada caminho
    - l. 3229–3258: O que continua com a trava
    - l. 3259–3274: O que custa
    - l. 3275–3286: Os testes
    - l. 3287–3443: A medida, antes e depois
    - l. 3444–3550: As mutações
    - l. 3551–3610: O `audit.verify` no post-mortem de verdade
    - l. 3611–3665: Os casos do heap que passavam vazios em `release`
  - l. 3666–3681: A cópia e a compactação por ponteiros: a codificação fora da trava
    - l. 3682–3715: O que muda
    - l. 3716–3742: Por que não perde, não repete e não desordena
    - l. 3743–3756: O que continua com a trava
    - l. 3757–3775: O que custa
    - l. 3776–3782: Os testes
    - l. 3783–3814: As rodadas
    - l. 3815–3887: As medidas
    - l. 3888–3945: As mutações
  - l. 3946–3958: A reconstrução da auditoria no boot (B4)
    - l. 3959–3994: O caminho, passo a passo
    - l. 3995–4023: O que estava com as travas
    - l. 4024–4069: O que muda
    - l. 4070–4083: O que continua com a trava
    - l. 4084–4101: Por que não perde, não repete, não desordena, e o gate não vê pela metade
    - l. 4102–4114: O que custa
    - l. 4115–4162: O que o adversário achou
    - l. 4163–4178: O que fica de fora
    - l. 4179–4187: Os testes
    - l. 4188–4234: As mutações
    - l. 4235–4397: A medida, antes e depois
    - l. 4398–4418: O estado: concluído
    - l. 4419–4461: Os registros do boot antes do journal (a AUD-ANEL)
  - l. 4462–4483: O pânico que parava na primeira linha (CI 492)
    - l. 4484–4516: O incidente: o estado das CPUs com o ELF da execução
    - l. 4517–4560: As hipóteses
    - l. 4561–4604: A causa, demonstrada
    - l. 4605–4624: A correção
    - l. 4625–4681: Os testes e as mutações
    - l. 4682–4746: O que o adversário achou
    - l. 4747–4774: A reprodução natural
    - l. 4775–4829: O que fica
    - l. 4830–4891: O estado: encerrado

### `docs/PLATAFORMAS.md` (264 linhas)

- l. 1–15: As garantias por classe de máquina
  - l. 16–64: Antes de tudo: a produção só nasce com a (g)
  - l. 65–86: As classes
  - l. 87–114: O que o selo garante, em toda classe
  - l. 115–190: O que não garante
  - l. 191–212: A operação até a C-3
  - l. 213–264: A previsão de um acréscimo: o que falta antes da produção

### `docs/QUIC.md` (981 linhas)

- l. 1–34: O QUIC e o HTTP/3: a avaliação
  - l. 35–65: A resposta curta
  - l. 66–274: O que já existe e serve
  - l. 275–454: O que o QUIC pede, e o que falta
  - l. 455–575: Como encaixa no gate e na política
  - l. 576–650: A necessidade
  - l. 651–765: O tamanho e o risco
  - l. 766–958: A recomendação
  - l. 959–981: As incoerências achadas nas fontes

### `docs/SDK.md` (1.491 linhas)

- l. 1–44: O SDK da malha (DN-3)
  - l. 45–54: Por que
  - l. 55–147: O contrato v2 (DS-2)
  - l. 148–202: Escrever um programa
  - l. 203–490: O laço
  - l. 491–540: As entregas e os fluxos
  - l. 541–567: Os padrões
  - l. 568–580: As falhas e os motivos
  - l. 581–603: As cotas
  - l. 604–645: Construir fora, selar, instalar e rodar
  - l. 646–742: Testes
  - l. 743–1357: Mutações
  - l. 1358–1403: Medidas
  - l. 1404–1472: Limites conhecidos
  - l. 1473–1491: O que não existe

### `docs/SEGURANCA.md` (1.186 linhas)

- l. 1–6: Tecido nativo de segurança (NSF)
  - l. 7–24: O que é
  - l. 25–48: A regra de ouro
  - l. 49–73: O NSF como principal
  - l. 74–329: Como o NSF observa
  - l. 330–547: O caminho
  - l. 548–565: A resposta
  - l. 566–614: O firewall nativo
  - l. 615–666: O DNS (9.4)
  - l. 667–732: O TLS (9.5)
  - l. 733–770: O canal do agente por TCP (9.6)
  - l. 771–879: O HTTP (Fase 12)
  - l. 880–922: O tempo (T7.3 a T7.5)
  - l. 923–969: A declaração (ICP-1 e ICP-3)
  - l. 970–985: As consultas
  - l. 986–997: O que não se mistura
  - l. 998–1034: As decisões consolidadas
  - l. 1035–1117: Limitações deliberadas
  - l. 1118–1169: Como se confere
  - l. 1170–1186: Incrementos e estado

### `docs/USABILIDADE.md` (281 linhas)

- l. 1–16: Segurança sem fricção — o desenho
  - l. 17–37: O que a inspeção achou
  - l. 38–130: A recusa explicada
  - l. 131–160: A contenção reversível
  - l. 161–202: O NSF: confiança, impacto e saúde
  - l. 203–256: O custo da segurança
  - l. 257–270: Os casos
  - l. 271–281: Decisões novas — para quem decide

## 3. O tamanho do código

| Pacote | Linhas `.rs` |
|---|---:|
| [`ancora/`](../ancora/CONTEXTO.md) | 12.570 |
| [`aparencia/`](../aparencia/CONTEXTO.md) | 265 |
| [`armazem/`](../armazem/CONTEXTO.md) | 4.321 |
| [`atualizacao/`](../atualizacao/CONTEXTO.md) | 9.022 |
| [`bancada-efi/`](../bancada-efi/CONTEXTO.md) | 818 |
| [`diario/`](../diario/CONTEXTO.md) | 2.842 |
| [`hora/`](../hora/CONTEXTO.md) | 5.942 |
| [`http/`](../http/CONTEXTO.md) | 13.694 |
| [`iniciador/`](../iniciador/CONTEXTO.md) | 5.967 |
| [`kernel/`](../kernel/CONTEXTO.md) | 292.306 |
| [`politica/`](../politica/CONTEXTO.md) | 23.548 |
| [`programas/`](../programas/CONTEXTO.md) | 25.259 |
| [`protocolo/`](../protocolo/CONTEXTO.md) | 8.614 |
| [`seguranca/`](../seguranca/CONTEXTO.md) | 14.138 |
| [`sigilo/`](../sigilo/CONTEXTO.md) | 4.647 |
| [`tipografia/`](../tipografia/CONTEXTO.md) | 272 |
| [`tls/`](../tls/CONTEXTO.md) | 4.387 |
| [`toolkit/`](../toolkit/CONTEXTO.md) | 2.443 |
| [`web3/`](../web3/CONTEXTO.md) | 17.591 |
| [`xtask/`](../xtask/CONTEXTO.md) | 106.901 |
| `sdk/modelo/` | 397 |

## 4. A leitura por área, com e sem o mapa

Bytes de texto que um agente lê antes de começar, por área. **Sem o mapa:** o `CLAUDE.md` e os documentos da área inteiros, mais o `docs/DECISOES.md` inteiro quando a área tem decisões. **Com o mapa:** o `CLAUDE.md`, a rota da área (parte 1), o `CONTEXTO.md` dos pacotes dela, e a abertura de cada documento da área (até a primeira seção de nível 2). É uma conta da árvore, não o consumo de uma sessão (6.5): não mede tokens, nem a qualidade, nem quanto o agente lê depois. Nas áreas pequenas o mapa pode custar mais que os documentos: o `CLAUDE.md` e o `CONTEXTO.md` do kernel entram sempre, e pesam mais que dois documentos curtos. Uma decisão pode cair em duas áreas.

| Área | Sem o mapa | Com o mapa | Fração |
|---|---:|---:|---:|
| Gate, Policy, autorização e autoridade | 745.200 | 64.285 | 8% |
| Identidade, TPM, selos e boot medido | 683.272 | 49.558 | 7% |
| Persistência: journal, âncora, armazém, compactação e cópia | 1.024.756 | 52.463 | 5% |
| Atualização A/B, iniciador e medição | 646.444 | 54.131 | 8% |
| Criptografia, canal seguro (Noise), TLS e certificados | 729.553 | 51.216 | 7% |
| Tecido de segurança (NSF): observação, incidente e evidência | 667.553 | 47.889 | 7% |
| Malha, enlace, pareamento, fluxos, SDK e handoff | 922.187 | 55.061 | 5% |
| Hora, relógios e timer | 32.270 | 46.428 | 143% |
| Tela, compositor, janelas e interface | 640.421 | 49.462 | 7% |
| Rede, HTTP e protocolos externos dos programas | 826.701 | 56.942 | 6% |
| Memória, tarefas, interrupções e drivers | 612.430 | 45.367 | 7% |
| Programas de usuário | 714.410 | 56.792 | 7% |
| Senha e botão de energia | 53.065 | 44.889 | 84% |
| Build, xtask, CI, compilador e eficiência | 64.073 | 50.164 | 78% |
