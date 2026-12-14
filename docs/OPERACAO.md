# Operar um Duke

Este guia é para quem recebe uma máquina com o Duke e precisa pô-la de pé,
mantê-la e recuperá-la: a máquina de referência, a imagem e o que ela leva,
a rede, os comandos de todo dia, o que fazer quando algo dá errado — e o
que o Duke ainda não faz, com o porquê.

Nada aqui é um caminho à parte. Todo comando deste guia passa pelo mesmo
modelo de todos os outros — **identidade → autoridade → política → gate →
recurso → auditoria → proveniência → persistência** —: quem pede é uma
identidade registrada, age com um papel, a política enumera o que o papel
pode e sobre quê, o gate decide pedido a pedido e grava a decisão, e o que
muda o estado vai ao journal antes de valer. Não há conta de root nem
modo de manutenção: o papel `sistema` é a autoridade máxima, e mesmo ele
tem as permissões enumeradas, sem curinga.

## A máquina de referência

O Duke não tenta rodar em todo hardware. A máquina abaixo é a que a suíte,
a bancada de persistência e a CI exercitam a cada commit — e é a que se usa
para pôr o Duke em produção hoje: uma máquina virtual, num hipervisor com
KVM ou no QEMU, ou uma nuvem que entregue os mesmos dispositivos.

| | x86_64 | aarch64 |
|---|---|---|
| Máquina | `pc` (q35 também serve) | `virt` (GICv2) |
| Firmware | UEFI (OVMF); o iniciador do Duke em `\EFI\BOOT\BOOTX64.EFI` | UEFI (AAVMF, a variante `secboot` com as variáveis sem chaves: é a que mede — a `no-secboot` do Ubuntu 26.04 não publica o TCG2), com o device tree publicado (`acpi=off`), ou o kernel direto (`-kernel`) |
| Núcleos | 1 a 64 | 1 a 8 |
| Memória | 128 MiB ou mais; o heap do kernel é 1/16 da utilizável, entre 8 e 256 MiB | 256 MiB ou mais quando sobe pelo firmware: o kernel é ligado em `0x40080000`, no começo da RAM, e com 128 MiB o AAVMF que mede põe regiões dele ali (a tabela dos eventos finais do TCG2, em `0x400e0000`); pelo `-kernel`, como no x86 |
| Disco | **NVMe** (namespace 1, bloco de 512) **ou** virtio-blk; o firmware boota dele | NVMe ou virtio-blk, no PCIe (ECAM) |
| TPM 2.0 | TIS (`tpm-tis`) ou CRB (`tpm-crb`) — um TPM físico ou o `swtpm` | TIS por MMIO (`tpm-tis-device`) |
| Rede | virtio-net; DHCP ou o `/etc/duke/rede` | igual |
| Relógio | o CMOS | a PL031 |
| Console | a serial COM1 (o log, para pessoas), COM2 (o canal do agente), o console virtio (agentes), TCP 7070 | a única PL011 da máquina (o canal do agente; o log sai por `log.tail`), o console virtio, TCP 7070 |
| Vídeo | a VGA da máquina ou virtio-gpu | bochs-display ou virtio-gpu |
| Energia | ACPI: o registrador de reinício da FADT, 0xCF9, o 8042; o S5 pela FADT e pela DSDT | PSCI `SYSTEM_RESET` e `SYSTEM_OFF` |
| Botão de energia | o botão fixo da ACPI: o `PWRBTN` do PM1, pelo SCI numa linha do 8259 | a tecla `gpio-keys` (`KEY_POWER`) num PL061, pelo device tree |
| Teclado | PS/2, USB (xHCI) | virtio, USB (xHCI) |

Sem TPM a máquina sobe, mas nada de autoridade muda: o journal não tem
âncora contra rollback, e a persistência se declara indisponível — ver
[`PERSISTENCIA.md`](PERSISTENCIA.md). Sem disco, idem. Sem rede, tudo o que
não é rede continua.

No QEMU, o disco de onde o firmware boota leva a ordem de boot —
`bootindex=0` no `-device` dele, e em nenhum outro —, como em toda máquina
da bancada: sem ela, o OVMF e o AAVMF ligam todos os dispositivos, e com a
placa de rede a pilha de rede do firmware, que no OVMF 2025.11 pode parar o
boot para sempre — ver [A ordem de boot](PERSISTENCIA.md#a-ordem-de-boot).

O que não é suportado está em [O que fica de fora de
propósito](#o-que-fica-de-fora-de-propósito-grupo-c): placas de rede além
da virtio e da Intel 82574L, controladores de disco além do NVMe e do
virtio-blk, ACPI no ARM, USB de armazenamento.

### A máquina física

Um PC x86_64 com as peças abaixo — o menor conjunto com que o Duke boota,
guarda estado, entra na rede e é operado. Cada peça é o mesmo dispositivo
que a suíte e a bancada exercitam a cada commit, pelo modelo que o QEMU
emula dele; nenhuma foi exercitada no metal por este repositório, e a
primeira máquina diz no log o que viu de cada uma.

| Peça | O que o Duke espera | No QEMU |
|---|---|---|
| Firmware | UEFI, com o CSM desligado e o **Secure Boot desligado** — o iniciador não é assinado | OVMF |
| Disco | **NVMe** no slot M.2, com o namespace 1 em blocos de 512 bytes; um formatado em 4 KiB é recusado no boot, e se reformata (`nvme format --lbaf=`) noutra máquina | `-device nvme` |
| TPM 2.0 | o do firmware da Intel (PTT), pela interface CRB, ou um discreto pela TIS — os dois no endereço fixo do PC, `0xFED4_0000`; o fTPM da AMD põe os buffers onde a tabela ACPI `TPM2` diz e pede o início pelo ACPI, e o Duke não lê essa tabela | `tpm-crb`, `tpm-tis` e o `swtpm` |
| Rede | uma **Intel 82574L** numa porta PCIe — a placa avulsa de um gigabit (`kernel/src/e1000.rs`) —, com DHCP ou o `/etc/duke/rede` | `-device e1000e`, atrás de uma ponte PCI |
| Teclado | USB numa porta da raiz do xHCI — o driver não tem hub —, ou PS/2; o firmware solta o controlador, e o Duke o toma se ele não soltar | `qemu-xhci`, e a passagem numa memória comum na suíte |
| Vídeo | o modo que o firmware deixa (o protocolo de vídeo da UEFI) | o da VGA do OVMF |
| Energia | o registrador de reinício da FADT, 0xCF9 ou o 8042; o S5 pela FADT e pela DSDT | o mesmo ACPI |
| Botão de energia | o botão fixo da ACPI, pelo SCI — a FADT que o diz de método de controle, e a de hardware reduzido, deixam a máquina sem botão, e o `system.info` diz por quê | o mesmo ACPI |
| Relógio | o CMOS, e o TSC medido contra o canal 2 do PIT — invariante, que o `CPUID` anuncia, e igual em todos os núcleos: sem o anúncio, o boot avisa, e a sincronia não se confere | o mesmo, sem o anúncio do TSC invariante: o boot do x86 avisa |

O NVMe e a placa ficam atrás de uma porta raiz do PCIe, num barramento
que o firmware numerou: a varredura segue as pontes que ele numerou, e um
PC passa de quarenta funções — o inventário guarda 128. O `pci.list` diz
quantos barramentos a varredura percorreu (`buses`).

No firmware, antes do primeiro boot:

- UEFI só, sem CSM; Secure Boot desligado;
- o TPM ligado (o PTT da Intel, ou um discreto), e **limpo** numa
  reinstalação — ver
  [Recuperar a máquina](#recuperar-a-máquina);
- o NVMe como NVMe: sem o VMD da Intel (o modo "RAID" ou "RST" do
  armazenamento), que o esconde atrás de outro dispositivo;
- o boot pelo NVMe;
- onde existir a opção, o *8254 Clock Gating* desligado: o PIT parado
  deixa o TSC sem medida e o timer sem calibração;
- o suporte legado do USB pode ficar como está: o Duke toma o controlador
  pelo semáforo da especificação, e desliga as SMIs dele.

A placa de rede do chipset (I217, I219), as Realtek e as Broadcom não
estão aqui: cada uma é um driver, e a máquina de referência precisa de
uma placa. A 82574L se põe em qualquer slot PCIe x1.

Uma ida de 16 KiB ao disco, medida pelo caso `nvme: a medida de uma ida`
da suíte — a média de 64, no QEMU sem aceleração, num hospedeiro de 4
núcleos:

| | NVMe: leitura | NVMe: escrita | NVMe: descarga | virtio-blk: leitura |
|---|---|---|---|---|
| x86_64 | 161 µs | 1 474 µs | 1 427 µs | 146 µs |
| aarch64 | 125 µs | 1 156 µs | 1 284 µs | 132 µs |

É a conta do emulador, não a do disco: a escrita e a descarga do NVMe do
QEMU vão ao arquivo do hospedeiro, com o cache de escrita que o
controlador anuncia. Numa máquina nova, o mesmo caso diz o número dela no
log.

## A imagem

`cargo xtask build` (e `--arch aarch64`) gera o disco inteiro, 304 MiB,
GPT:

| Partição | Setores (512 B) | O que é | Quem escreve |
|---|---|---|---|
| ESP (FAT32) | 2 048 + 98 304 | o iniciador UEFI e o kernel | ninguém, depois da imagem |
| raiz (Btrfs) | 100 352 + 327 680 | os programas e o `/etc/duke` | ninguém: o VFS é só de leitura |
| estado (tipo do Duke) | 428 032 + 32 768 | o journal da persistência | o journal, pela janela de estado |
| armazém (tipo do Duke) | 460 800 + 131 072 | o volume cifrado do armazém | o volume, pela janela do armazém |

O kernel escreve **só** nas duas últimas, e cada uma só pelo nome dela: a
camada de bloco ([`kernel/src/bloco.rs`](../kernel/src/bloco.rs)) recusa
qualquer escrita fora da janela, em qualquer driver.

O que a raiz leva em `/etc/duke`, e quem o lê:

| Arquivo | O que é |
|---|---|
| `politica` | os papéis, as permissões e o alcance de cada um — [`SEGURANCA.md`](SEGURANCA.md) |
| `agentes` | as chaves públicas dos agentes que podem abrir uma porta, e o papel de cada um |
| `administradores` | as credenciais de quem prova uma operação administrativa, e o quórum |
| `privado/pessoas` | o registro das pessoas: o verificador da senha, nunca a senha |
| `privado/chave` | a chave do Duke — só nas compilações de bancada; o kernel de produção recusa o arquivo presente, e a imagem de produção não o leva — ver [A identidade do Duke](#a-identidade-do-duke) |
| `editores` | as chaves dos editores de código, para o código de fora da imagem |
| `tempo`, `dominios` | as fontes de hora e os domínios de assinatura |
| `rede` | opcional: a rede sem DHCP — ver [A rede](#a-rede) |

O `privado/` não é alcançável por caminho nenhum de dentro da máquina: nem
um processo, nem um agente com `fs.read`.

### A imagem de produção

A imagem de `cargo xtask build` é a da bancada, e a marca dela diz isso:
as chaves, a política e a pessoa `dev` são as de desenvolvimento, cujas
privadas estão no `target/` de quem compilou. Uma máquina de verdade usa a
de `cargo xtask provisionar`, montada do que o operador traz
([`xtask/src/producao.rs`](../xtask/src/producao.rs)):

```bash
# As chaves de quem opera: a privada fica no arquivo (só o dono lê), e a
# linha impressa vai para o registro do diretório do operador.
cargo xtask chave agente segredos/operador-1.chave operador-1 operador >> op/agentes
cargo xtask chave administrador segredos/adm-a.chave adm-a administrador >> op/administradores
# E a de quem publica as versões: assina o manifesto das imagens dos slots.
cargo xtask chave atualizacao segredos/publicador-1.chave publicador-1 >> op/atualizacao

# A versão, assinada: o kernel de produção, o pacote do produto e o
# manifesto, em target/atualizacao/<versão>-<arch>.slot.
cargo xtask publicar segredos/publicador-1.chave 2026.11.0 1

# O disco, para o x86 (ou --arch aarch64), em target/producao/<nome>-<arch>,
# com a versão no slot A.
cargo xtask provisionar op --imagem target/atualizacao/2026.11.0-x86_64.slot
```

O diretório do operador — um exemplo para adaptar em
[`docs/exemplos/producao/`](exemplos/producao):

| Arquivo | O que é |
|---|---|
| `nome` | o nome da máquina |
| `politica` | a política, lida pelo mesmo leitor do kernel |
| `agentes`, `administradores` | as linhas que `cargo xtask chave` imprime |
| `pessoas` | `<nome> <papel> <arquivo da senha>`, uma por linha; a senha, de 12 caracteres ou mais, vira o verificador e não entra na imagem |
| `atualizacao` | as linhas que `cargo xtask chave atualizacao` imprime: as chaves que podem assinar uma versão desta máquina — ver [`ATUALIZACAO.md`](ATUALIZACAO.md) |
| `tempo`, `editores`, `rede` | opcionais: as fontes de hora, os editores de código, a rede sem DHCP |

O provisionamento recusa a imagem inteira se uma chave da bancada aparece
em qualquer arquivo, se a política é a da bancada ou não se lê, se o
quórum não fecha com os administradores, se não há chave de atualização,
se a política não tem o quórum `system.update` com a permissão no papel de
quem assina, se a rede não se lê, se a imagem do slot não confere com o
registro de atualização do operador, ou se a saída já tem uma imagem — o
registro dela sumiria. A raiz leva só o que é da máquina: o material do
operador e a marca `/etc/duke/imagem` (`tipo producao`, o nome, um id
sorteado) — e nenhuma chave do Duke: a identidade nasce no primeiro boot,
selada no TPM da máquina pela medição do boot — no kernel de produção, só
depois da (g) da C-4; hoje ele não a faz nascer ([A identidade do
Duke](#a-identidade-do-duke)).
O código vem no slot A — o
kernel e o pacote, com as âncoras TLS públicas, a rede principal do IC e
os programas do produto: o servidor de janelas, o terminal, o `gestor` e
o `livro` —, e uma versão nova o troca sem tocar a raiz; nada da bancada:
nem os arquivos da suíte, nem a âncora TLS dela, nem as redes da PocketIC,
nem os programas que são o outro lado de um caso.

A saída tem dois arquivos: `duke.img`, a imagem, e `registro.txt`: o id da
marca, o resumo do iniciador — e o Authenticode dele, o que o firmware mede no PCR 4 —, o da imagem do slot e o do manifesto dela —
com a versão, a geração, quem a assinou e os tamanhos do kernel e do pacote
—, o de cada arquivo do pacote e o de cada arquivo da raiz — as pessoas só
pelo nome. Os do pacote saem da imagem conferida, um por linha, na ordem do
índice, que é a dos caminhos — `pacote <caminho> <sha256>`, com o caminho
como o kernel o monta: `pacote dados/tls/publicas.pem …` são as âncoras TLS
públicas da máquina, em `/dados/tls/publicas.pem` —, e o registro diz que
âncoras, que rede do IC e que programas entraram sem abrir a imagem; o
manifesto assinado os cobre pelo resumo do pacote. Cada campo do registro
fica numa linha só: o caminho da imagem que o operador dá é recusado, antes
de tudo, com uma quebra de linha ou outro controle — ele forjaria uma linha
antes das de verdade, como um `pacote dados/tls/publicas.pem …` falso — ou
com um caractere de direção do Unicode — uma marca, um embutimento, uma
sobreposição ou um isolado: ele mostraria a linha noutra ordem, o resumo
da imagem invertido —, e os nomes e a versão também se conferem. A imagem
não leva identidade nenhuma: uma cópia dela não é uma cópia de máquina
nenhuma. Ela leva os verificadores das senhas das pessoas: por isso sai só
para o dono (0600), e a montagem — a árvore da raiz — fica num diretório
só do dono, apagado ao fim, e também quando o provisionamento falha no
meio.

O `system.info` diz de onde veio o disco (`image`: `kind`, `name`, `id`),
e o boot de uma imagem de desenvolvimento avisa no log. A marca não dá nem
tira autoridade: quem pode o quê continua sendo a política.

De fora, um agente fala com a máquina pelo canal TCP, com a chave dele e
a pública do Duke — a que a máquina mostrou no console no primeiro boot,
copiada dali pelo operador:

```bash
# A pública do console (system.info, identity.key), num arquivo do operador.
echo 3a77b33617d1cb01e31c15e96805222d8cb35d9e9d10544274ac11911cbc2338 > duke.publica
cargo xtask operar 192.168.10.5:7070 system.info --chave segredos/operador-1.chave --duke $(cat duke.publica)
# uma operação administrativa: a prova do administrador sobre o desafio da sessão
cargo xtask operar 192.168.10.5:7070 agent.register '{...}' --chave segredos/operador-1.chave \
    --duke $(cat duke.publica) --admin segredos/adm-a.chave
```

### O primeiro boot

A imagem é escrita no disco da máquina — o arquivo vira o disco da VM, ou
um `dd` para o NVMe (`dd if=duke.img of=/dev/nvme0n1 bs=4M conv=fsync`,
de outro sistema, conferindo duas vezes o dispositivo). No primeiro boot o
kernel sorteia a identidade do Duke, sela-a no TPM pela medição do boot e a
mostra no console — ver abaixo; o kernel de produção só a faz nascer com a
(g) da C-4, o boot medido válido, e sem ela a máquina para aqui, sem
identidade —; depois cria a âncora no TPM, o journal na partição de estado
e o volume do armazém na dele, e sela no TPM a semente das chaves de
assinatura. Daí em diante cada boot abre a identidade do selo e confere o
journal contra a âncora: um disco devolvido a uma fotografia anterior, um
TPM trocado ou limpo, são recusados, e a máquina sobe sem autoridade nova —
ver *R6* em [`PERSISTENCIA.md`](PERSISTENCIA.md).

### A identidade do Duke

A identidade da máquina é a chave estática X25519 do canal dos agentes: a
que eles fixam no aperto de mão, e de que o kernel deriva os segredos da
persistência — a cifra do journal, a senha da âncora e a do índice de
geração do TPM, as chaves do armazém. Ela nasce no **primeiro boot**, e não
na imagem, selada no TPM **pela medição do boot** — a versão do kernel, a
configuração de `/etc/duke` e o que o firmware mediu
([`kernel/src/selo.rs`](../kernel/src/selo.rs),
[`ancora/src/area.rs`](../ancora/src/area.rs),
[`ancora/src/estagios.rs`](../ancora/src/estagios.rs); o mecanismo em
[PERSISTENCIA](PERSISTENCIA.md#como-ficou-r13-i4-o-selo-medido-da-identidade-e-a-geração)).

**O kernel de produção só a faz nascer com a (g).** O kernel do `cargo
xtask publicar` confere no nascimento a cadeia de medições — a partida
medida em hardware (`StartupLocality` 3 ou 4), os separadores, a imagem
única do PCR 4, que tem de ser o iniciador declarado em
`/etc/duke/plataforma/iniciador`, o PCR 7 sem opacos e o registro que
reproduz os PCR — e, sem ela, recusa com o motivo "o boot medido nao e
valido: a identidade nao nasce", e cada critério que falhou no detalhe da
auditoria e em `measured_boot.chain_at_birth`: a máquina sobe sem
identidade, como na tabela abaixo. Confira a máquina antes de instalar com
`cargo xtask plataforma avaliar`. A identidade nasce nas compilações de
bancada (`cargo xtask build` e as bancadas), com um mínimo que não é a (g),
que elas só relatam.
O que ela garante em cada classe de máquina está em
[`PLATAFORMAS.md`](PLATAFORMAS.md).

Onde nasce:

1. O kernel sorteia a chave, define no TPM o índice de geração, e sela dois
   objetos presos à medição deste boot — os PCR 0, 2, 4, 7 e 8: o S1, com a
   senha do índice, e o S2, com a chave, preso também ao valor do índice.
   Abre os dois de volta e confere, e grava a área do selo em duas cópias,
   cada uma descarregada e relida antes da outra, no começo da reserva do
   fim da partição de estado. A chave e a senha passam pelo barramento só
   cifradas pela sessão salgada com a EK.
2. A pública aparece no console: no log do boot (`identidade do Duke
   <pública>: nascida neste boot, selada no TPM pela medicao, em <n> ms`) e
   no `system.info`, campo
   `identity` (`origin`: `born`, `key`: a pública). O operador entra no
   console com a pessoa dele e lê `system.info` — ou lê a linha do log —, e
   dá a pública aos agentes, que a fixam. O nascimento vai à auditoria
   (`system.identity`).
3. Em cada boot seguinte a identidade é aberta do selo (`origin`:
   `sealed`), antes da persistência, e **só numa versão e numa configuração
   que o journal aprova**. A EK guardada na área é conferida antes de
   qualquer sessão com o TPM, e a chave aberta, contra a pública guardada.
   Sem journal desta identidade na partição, a abertura avisa: "aberta sem
   estado anterior: reinstalacao ou injecao" (`identity.previous_state`
   falso, `identity.notice`) — ver [A identidade injetada](PLATAFORMAS.md#a-identidade-injetada-por-quem-tem-o-dono-do-tpm-a2-d).

A atualização A/B a mantém: a instalação de uma versão sela a candidata, a
confirmação, a volta e o cancelamento revogam a versão que sai, e a
configuração nova vem pelo quórum — ver [`ATUALIZACAO.md`](ATUALIZACAO.md).
Mudar `/etc/duke` por fora do quórum, ou bootar outro kernel, deixa a
máquina sem identidade até a raiz ou a versão aprovadas voltarem. Trocar o
firmware ou o Secure Boot a tranca, e o iniciador só se troca pelo quórum:
ver [abaixo](#trocar-o-firmware-o-iniciador-ou-o-secure-boot).

**Escrever a configuração nova** (`cargo xtask configuracao escrever`, o
passo 3 de [ATUALIZACAO](ATUALIZACAO.md#a-configuração-nova-pelo-quórum)):
a ferramenta guarda a `C_a` — o `/etc/duke` de antes — em
`<diretório>.antes-<C>`, ao lado do diretório novo, e o operador a mantém
até a confirmação: toda volta antes dela pede os bytes exatos dela. Até a
decisão do dono sobre a janela entre o `configure` e a confirmação, a
operação é: confirmar logo, no primeiro boot sob a `C_c`; não gravar
política nem trocar credencial de pessoa da `C_c` — ou de uma que ela
tira — num boot da `C_a` depois do `configure` — o journal tranca a
confirmação, e a saída é o `cancel`
com a `C_a` guardada escrita de volta.

Uma queda de energia no nascimento: antes da primeira cópia descarregada,
o índice já está no TPM, e o boot seguinte recusa — reinstalar; depois
dela, abre a cópia inteira, sem estado anterior, e refaz a outra. Vale
também num disco que perde o cache de escrita no corte. Uma cópia
estragada, ou diferente da outra, a abertura não conserta: depois de a
persistência abrir, o passo R reconstrói a área inteira a partir do journal
e vai à auditoria (`system.identity`, "o passo R: a area do selo
reconstruida do journal").

O que **recusa** — a máquina sobe sem identidade, as portas dos agentes
recusam o aperto, e a persistência não abre: com journal no disco ela é
recusada — as revogações dele não se sabem —, e as credenciais das
pessoas fecham como diante de qualquer journal recusado; a serial
continua, com o papel dela. O motivo está no `system.info` (`origin`:
`none`, `error`), que a serial lê, no log do boot, e na auditoria do boot
(`system.identity`, pelo kernel) — que só a memória guarda, sem journal,
e que a serial lê se o papel dela tem `audit.read`:

| O que aconteceu | O motivo | O que fazer |
|---|---|---|
| O kernel de produção, num disco novo | a conferência do boot medido não existe nesta versão: a identidade não nasce | esperar a (g) da C-4; hoje, só as compilações de bancada nascem |
| `/etc/duke` mudado por fora do quórum, a raiz meio escrita, outro kernel | a versão ou a configuração não são as aprovadas para este selo | os bytes aprovados de volta na raiz (`cargo xtask configuracao escrever`; a `C_a` que a ferramenta guardou em `<diretório>.antes-<C>`), ou a versão aprovada |
| O firmware, um driver, as variáveis do Secure Boot, ou o iniciador fora da troca aprovada | o mesmo | os de antes de volta; senão, reinstalar — ver [abaixo](#trocar-o-firmware-o-iniciador-ou-o-secure-boot) |
| A área do formato de antes do lote (`DUKEIDT1`) | a identidade é do formato sem medição: reinstale | reinstalar — ver [abaixo](#a-instalação-de-antes-do-selo-medido-a-e2) |
| O nascimento cortado antes da primeira cópia | o TPM guarda o estado de outra instalação | reinstalar |
| As duas cópias do selo estragadas, com journal | a identidade de que o journal depende se perdeu | reinstalar |
| As duas cópias inteiras com a EK ou a pública diferentes | as duas cópias divergem | reinstalar — nenhuma sequência de escritas do kernel faz isso |
| A máquina sem TPM | sem TPM, a identidade não abre nem nasce | o TPM de volta: nada foi perdido |
| Outro TPM — o disco levado, ou clonado, para outra máquina | o TPM não é o do nascimento | o disco de volta à máquina dele; o clone não abre nunca |
| O TPM limpo depois do nascimento | o selo não abre neste TPM | reinstalar |
| Um disco novo num TPM com o estado de outra instalação | o TPM guarda o estado de outra instalação | limpar o TPM no firmware e reinstalar |

**O boot fora do conjunto vivo** não é uma recusa do journal. Quando uma
versão ou uma configuração foi revogada e o avanço que a revoga não se
completou — a energia caiu no meio —, o boot nela completa o avanço sem
abrir as chaves de assinatura e não sobe: a persistência fica indisponível
("a medicao deste boot esta fora do conjunto vivo"), e o `system.info` diz
`identity.outside_live_set`. Se o que saiu foi a versão, a máquina reinicia
na que ficou; se foi a configuração, ela **para**, e diz o `C` a escrever na
raiz (`identity.write_configuration`, no log e na auditoria): o operador
escreve a configuração aprovada (`cargo xtask configuracao escrever`) e
reinicia. Ver [`ATUALIZACAO.md`](ATUALIZACAO.md#a-configuração-nova-pelo-quórum).

Nunca nasce uma identidade por cima de estado que dependa de outra: nascer
exige nenhum selo, nenhum journal na partição de estado e nenhum índice do
Duke no TPM.

**Reinstalar** é uma imagem nova num disco novo, com o TPM **limpo** no
firmware antes: a máquina nasce com outra identidade, que os agentes
precisam fixar de novo. Não há cópia da identidade em lugar nenhum além do
selo — nem exportação, nem backup —: perder o selo, ou o TPM, é perder a
identidade e o que dependia dela.

**O que o selo protege, e o que não.** O disco sozinho — roubado,
clonado, restaurado noutra máquina, devolvido a uma cópia antiga — não leva
a identidade: o selo só abre no TPM em que nasceu, e só na versão e na
configuração aprovadas agora. O que ele não fecha — quem está ativo no
barramento do TPM, um firmware que repete as medições, a identidade
injetada por quem tem o dono do TPM, a memória sem IOMMU — está, por classe
de máquina, em [`PLATAFORMAS.md`](PLATAFORMAS.md). A chave em arquivo
(`/etc/duke/privado/chave`) só vale nas compilações de bancada; na de
produção, o arquivo presente é recusa, antes do selo. A marca da imagem não
decide nada.

### A instalação de antes do selo medido (a (e2))

Uma máquina instalada antes do lote da R13-I4 tem a identidade na área do
formato sem medição (`DUKEIDT1`). O kernel de agora não a abre nem a
migra: recusa, com "a identidade e do formato sem medicao: reinstale (o TPM
limpo e a particao zerada)" (`ancora::area::decidir`, `Recusa::SemMedicao`),
e não nasce por cima, porque há journal e índices. **Não há migração** — a
(e2), decidida em 7/12/2026: não havia instalação, identidade nem chave a
preservar. O que fazer é **reinstalar** (acima): o TPM limpo no firmware,
uma imagem nova, e a pública nova aos agentes. Os casos: "identidade: o
selo medido recusa cada coisa pelo que e: a EK, a publica, o S2 forjado (a
segunda conferencia), a v1, o ev(C), e o indice apagado interrompe", na
suíte, e `a_area_v1_e_sem_medicao` e `a_decisao_v2`, em
`ancora/tests/area.rs`.

### Trocar o firmware, o iniciador ou o Secure Boot

Os selos da identidade pedem os PCR 0, 2, 4 e 7 que o firmware mede — o
código do firmware (0), as ROMs das placas e os drivers que ele carrega
(2), o iniciador na ESP (4) e as variáveis do Secure Boot (7) —, e o
kernel, a cada selagem, os sela com os valores **de agora**, menos o PCR 4
de uma troca do iniciador aprovada pelo quórum (a C-3 (p) do PCR 4, R13-I6,
I6.3 — ver [A troca do iniciador](#a-troca-do-iniciador-a-c-3-p-do-pcr-4)) e
o PCR 7 de uma troca das variáveis do Secure Boot aprovada pelo quórum (a
C-3 (p) do PCR 7, a I6.4 — ver [As variáveis do Secure
Boot](#as-variáveis-do-secure-boot-a-c-3-p-do-pcr-7)), abaixo. Para o resto,
até o estudo da (j), só para o firmware (PCR 0) — trabalho seguinte; o PCR 2
não tem janela —:

- **Atualizar o firmware, pôr um driver ou uma placa com ROM, mudar as
  variáveis do Secure Boot ou trocar o iniciador por fora do quórum, ou
  ligar ou desligar o Secure Boot, tranca a identidade e as chaves de
  assinatura.** O boot
  seguinte diz "a versao ou a configuracao nao sao as aprovadas para este
  selo", e a máquina sobe sem identidade nem persistência.
- **Voltar ao que era** — quando o fabricante deixa voltar ao firmware de
  antes — abre de novo: o mesmo firmware, o mesmo arquivo do iniciador e as
  mesmas variáveis dão os mesmos PCR (medido no QEMU, em `cargo xtask
  medicao rodar`; numa máquina física, não verificado pelo Duke). O
  iniciador tem de ser
  **o mesmo arquivo**, e não o mesmo commit: cada ligação grava a hora e um
  identificador novo no PE, e um iniciador compilado de novo é outro PCR 4
  (ver o `CLAUDE.md`, 4.4). Trocar uma placa com ROM, ou pôr um driver na
  ESP, muda o PCR 2 da mesma forma.
- **Sem volta**, é **reinstalar** (acima): o TPM limpo, a imagem nova, e a
  pública nova aos agentes — o journal, o armazém e as chaves de
  assinatura da instalação de antes ficam perdidos, como numa máquina sem o
  TPM dela.
- Uma correção de segurança do firmware, então, se planeja como uma
  reinstalação.

A troca do kernel e da configuração não entra aqui: ela passa pela
atualização A/B e pelo quórum, que selam a versão e a configuração novas
antes de elas bootarem ([`ATUALIZACAO.md`](ATUALIZACAO.md)).

### A troca do iniciador (a C-3 (p) do PCR 4)

O iniciador se troca como a configuração: a plataforma aprovada,
`/etc/duke/plataforma/iniciador`, é um arquivo da configuração medida, e a
troca é um `configure` dele pelo quórum `system.update`. O kernel **prevê**
o PCR 4 do iniciador novo — o registro de eventos deste boot, conferido
depois do fecho, com a imagem trocada pelo Authenticode aprovado — e sela a
`C_c` para ele; a `C_a` continua selada para o de agora até a confirmação.
O kernel não grava a ESP nem variável nenhuma.

1. `cargo xtask plataforma calcular --iniciador novo.efi --saida <o
   /etc/duke novo>` grava o `plataforma/iniciador` novo. Cada assinante pode
   recalcular o Authenticode do `.efi`.
2. `configuration.stage` do arquivo (o `cargo xtask configuracao` encena o
   diretório inteiro) e o `configure` pelo quórum. O kernel recusa o que não
   prevê, antes de gravar: sem o registro de eventos conferido neste boot
   (o ARM pelo `-kernel`, o firmware sem TCG2); na compilação de produção,
   com a (g) deste boot inválida; com o PCR 4 sem exatamente uma imagem; com
   o registro que não reproduz o PCR 4; e com a imagem do PCR 4 que não é o
   `plataforma/iniciador` da `C_a` — "a plataforma de agora nao e a
   declarada". O arquivo tem de ter 64 dígitos hexadecimais minúsculos e uma
   quebra de linha, não se remove, e em `plataforma/` só entram, além dele,
   as variáveis do Secure Boot (abaixo). A configuração que não troca o iniciador não
   precisa do registro. **A declaração errada** — ausente, ilegível ou de
   outro iniciador, herdada de uma versão de antes da previsão, que aprovava
   o arquivo sem o ler, ou de um nascimento de bancada — se conserta pelo
   mesmo caminho: um `configure` que declara o iniciador **deste boot**
   passa, e o previsto é o PCR 4 de agora; só depois dele uma troca se
   prevê.
3. Com a máquina desligada: `cargo xtask configuracao escrever` (a raiz) e
   `cargo xtask plataforma escrever` (a ESP), cada um guardando o de antes.
4. Reiniciar: sob a `C_c` e o iniciador novo, a identidade abre.
5. `confirm-configuration` pelo quórum, nesse boot: além da conferência de
   sempre, a imagem do PCR 4 tem de ser o `plataforma/iniciador` da `C_c` e
   o PCR 4, o previsto; na produção, a (g) deste boot válida. Depois dela, o
   iniciador de antes não abre mais.
6. **Voltar**, antes de confirmar: a raiz de antes (o
   `<diretório>.antes-<C>`) e o `.efi` de antes (o `<nome>.antes-<…>` da
   ESP) abrem a `C_a`. O `cancel` revoga a `C_c`.

**Depois de uma troca, não se volta a uma versão do Duke de antes da
previsão**: ela não lê o campo das configurações com a plataforma e recusa
abrir — falha fechada, sem identidade, até a versão de agora voltar.

**A meio caminho**, a raiz nova com a ESP velha não abre — o PCR 4 não é o
previsto da `C_c`, e o PCR 8 não é o da `C_a` —, nem a ESP nova com a raiz
velha; termine a troca ou volte as duas. Um iniciador que o quórum não
aprovou não abre nada. **Um corte no meio da escrita da ESP** pode deixar um
`.efi` estragado: o FAT não troca de forma atômica, o firmware então não
boota, e a recuperação é por mídia externa — o `escrever` grava num nome
temporário, confere e só então renomeia, o que encurta a janela mas não a
fecha. Os cenários "a troca do iniciador prevista", "a troca do iniciador a
meio caminho", "a troca do iniciador cancelada", "a troca do iniciador
cancelada num boot sob ela" e "a troca do iniciador com um Driver####
antes" (`cargo xtask atualizacao`) a conferem, nas duas
arquiteturas (o ARM pelo AAVMF `secboot`; o driver, só no x86).

### As variáveis do Secure Boot (a C-3 (p) do PCR 7)

As variáveis `PK`, `KEK`, `db` e `dbx` se trocam pelo mesmo caminho (R13-I6,
I6.4): o operador declara os bytes **exatos** de cada uma que muda em
`/etc/duke/plataforma/variaveis/<nome>` — para o `dbx`, a lista de
assinaturas que o firmware guarda, sem o cabeçalho de autenticação do
`SetVariable` —, e o kernel prevê o PCR 7 das variáveis novas pelo registro
de eventos deste boot (os eventos do PCR 7, com o de cada variável declarada
trocado pelo dos bytes novos, na forma que o firmware usa; as autoridades
ficam como estão). A variável que não se declara fica como a de agora. **O
Duke não escreve as variáveis**: elas mudam pelo setup do firmware ou por
uma ferramenta do fabricante, fora do sistema, como a raiz.

1. Grave os bytes novos em `<o /etc/duke novo>/plataforma/variaveis/dbx` (ou
   `db`, `KEK`, `PK`).
2. `configuration.stage` e o `configure` pelo quórum. O kernel recusa, antes
   de gravar: `plataforma/variaveis/SecureBoot` — **ligar ou desligar o
   Secure Boot fica fora da previsão**: muda as autoridades, e prevê-las é
   uma decisão em aberto (a C-c) —; outra variável; sem o registro de
   eventos conferido neste boot; na produção, a (g) inválida; o PCR 7 que o
   registro não reproduz, ou com uma variável sem evento ou com um evento
   sem a forma que se detecta; uma variável declarada que fica sem trocar e
   que não é a deste boot (a linha de base: declare a de agora ou tire a
   declaração); e as recusas do PCR 4 da troca do iniciador (a linha de
   base declarada vale também aqui). O iniciador e as variáveis
   se trocam juntos num `configure` só, se for o caso.
3. Com a máquina desligada: `cargo xtask configuracao escrever` (a raiz), e
   as variáveis novas pelo firmware.
4. Reiniciar: sob a `C_c` e as variáveis novas, a identidade abre.
5. `confirm-configuration` pelo quórum, nesse boot: o PCR 7 que o registro
   reproduz tem de ser o previsto (e o PCR 4 o dele). Depois dela, as
   variáveis de antes não abrem mais.
6. **Voltar**, antes de confirmar: a raiz de antes e as variáveis de antes
   abrem a `C_a`, e o `cancel` **num boot sob ela** revoga a `C_c`. Num
   boot sob a `C_c` que muda o PCR 7, o kernel **recusa** o `cancel` (a
   C-CANCEL7, decidida pelo dono em 14/12/2026), antes de escrever qualquer
   coisa, e diz as saídas: confirmar, ou voltar as variáveis, a raiz e o
   iniciador de antes e cancelar sob a `C_a`. **Só se as variáveis de antes
   voltam** (abaixo).

**As variáveis de antes nem sempre voltam.** A volta, o `cancel` num boot
sob a `C_c` e a recusa de uma `C_c` que não abre supõem que as variáveis de
antes se gravam de novo — e o Duke não as grava. Muitas vezes ninguém as
grava: o `dbx` de um fabricante só cresce, por acréscimo assinado pela KEK
dele, e voltar ao de antes pede a chave privada da KEK ou do PK, que o dono
da máquina em geral não tem; o modo de configuração do firmware apaga o PK,
o que também muda o PCR 7. O `.efi` do iniciador volta (`cargo xtask
plataforma escrever` guarda o de antes); uma variável sem volta, não. Com
as variáveis novas gravadas e sem volta, a `C_a` não abre mais, e:

- o `cancel` num boot sob a `C_c`, o único que abre, **recusa** (a
  C-CANCEL7): sem a recusa, ele deixaria no conjunto vivo só a `C_a`, selada
  para o PCR 7 de antes, e a identidade não abriria nunca mais. Com ela, a
  `C_c` fica viva até a confirmação ou a volta das variáveis de antes;
- uma declaração que não é, byte a byte, a variável que o firmware guarda
  depois da gravação — num acréscimo, a lista inteira que ele monta, e não
  só a que se acrescenta — não abre a `C_c`; sem a `C_a`, nada abre;
- uma confirmação que não passa — o registro ausente nesse boot, na
  produção a (g) inválida, ou o que a janela entre o `configure` e a
  confirmação tranca ([ATUALIZACAO](ATUALIZACAO.md#a-configuração-nova-pelo-quórum)),
  ou uma compactação do journal na janela — deixa a `C_c` armada, sem versão
  nova e sem outro `configure`, e o `cancel` sob ela recusa: a máquina
  segue na `C_c`, com a identidade, **sem atualizar**, até as variáveis de
  antes voltarem. É o impasse que o dono mandou resolver antes da produção:
  **na produção, nenhuma troca irreversível do PCR 7** até ele ter solução
  operacional segura.

Por isso: troque uma variável só numa máquina em que a de antes volte — o
PK e a KEK do dono, com os bytes de antes guardados —, ou confira antes,
numa máquina igual, os bytes exatos que o firmware guarda depois da
gravação (num acréscimo, o `plataforma calcular --variavel` os prevê,
abaixo); e confirme no primeiro boot sob a `C_c`.

**O impasse, e a ordem segura.** Sob uma `C_c` que muda o PCR 7, com as
variáveis novas gravadas e sem volta, a confirmação que não passa deixa a
máquina sem `cancel`, sem `configure`, sem instalação — nenhuma correção de
segurança entra — e sem `policy.write` nem `policy.assign` (a C-JANELA):
a política e os papéis congelam. Os gatilhos conhecidos (o adversário do
lote JANELA, 14/12/2026):

- **G1, a compactação.** O journal compacta sozinho num ponto seguro — a
  entrada de qualquer operação com a região passada de três quartos, ou o
  boot —, também no desligamento. A base guarda a ordem do `configure`
  (a C-COMPACTA-ORDEM), e a compactação sozinha não tranca mais a
  confirmação; só a base **sem a marca** — escrita por uma versão de antes
  — recusa sempre, e continua recusando: na subida conjunta, reinicie antes
  que o coletor da versão de antes compacte.
- **G2, a citação depois do `configure`**, num boot da `C_a` ou num boot
  anterior sob a `C_c` (uma queda antes de confirmar): a troca da própria
  senha de uma pessoa que a `C_c` muda, um agente registrado de novo.
- **G3, o `admin.revoke` na janela.** O piso do quórum se confere no grupo
  de agora, e não no da `C_c`: sob ela, o quórum pode não se formar.
- **G4, o registro de eventos ausente** nesse boot, ou na produção a (g)
  inválida — passageiro, mas permanente depois de G1 ou G2.
- **G5, o registro de eventos grande demais.** O iniciador não entrega um
  registro de 64 KiB ou mais, e a previsão do `configure` não confere esse
  tamanho: um `dbx` que cresce pode armar uma `C_c` que nunca se confirma
  (do código; numa máquina real, a medir).

A ordem segura, antes de gravar a variável sem volta: confira no
`system.info` as compactações desde o `configure` (nenhuma de uma versão de
antes; as desta guardam a ordem) e que nada foi
citado na janela; não revogue administrador, não troque senha de quem a
`C_c` muda, não registre agente; e confirme no **primeiro** boot sob a
`C_c`. Um `cancel` sob a `C_a` cortado sem resposta pode ter avançado (o
boot seguinte completa): confira o estado antes de gravar as variáveis.
**Na produção, nenhuma troca irreversível do PCR 7** até o impasse ter
solução operacional segura (a condição do dono, 14/12/2026).

**A declaração de um acréscimo** (I6.7). `cargo xtask plataforma calcular
--variavel <KEK|db|dbx> --antes <a variável de agora> --acrescimo <o
pacote do fabricante> --saida <o /etc/duke novo>` grava o
`plataforma/variaveis/<nome>` com a variável que o firmware guarda depois do
acréscimo: a de agora inteira, e de cada lista do pacote só as assinaturas
que ela ainda não tem — do mesmo tipo e tamanho, o dono junto: o mesmo
resumo com outro dono entra; a lista que fica vazia some. `--antes` tem os
bytes da variável (do `efivarfs`, sem os 4 bytes dos atributos: `tail -c
+5`; um arquivo vazio se ela não existe, e então o pacote fica como veio), e
`--acrescimo`, o pacote autenticado inteiro, como o `SetVariable` o recebe.
O comando recusa a lista que a especificação deixa ambígua, e o tipo de
assinatura que ele não conhece, e diz o tamanho,
as assinaturas novas e o SHA-256 do resultado. Um pacote sem nada novo não
muda a variável nem o PCR 7 — o firmware pode até recusá-lo. A regra é a do
EDK II, e `cargo xtask medicao acrescimo --arch aarch64` a confere contra o
AAVMF da bancada do ARM, no `dbx`, com listas de SHA-256 e no modo de
configuração (a repetida, o outro dono, a lista que some, a repetida dentro
do pacote); o X.509, os outros tipos, o `KEK`, o `db` e a variável que não
existe seguem o EDK II só pelos testes do hospedeiro; um firmware de outra linhagem pode guardar de outro
jeito, e numa máquina física o cálculo é uma previsão: quem decide é o
kernel, pelo PCR 7 medido. **Não dependa dela na produção** antes dos
requisitos de validação do [PLATAFORMAS](PLATAFORMAS.md#a-previsão-de-um-acréscimo-o-que-falta-antes-da-produção)
— o `KEK`, o `db`, o x86_64, o modo de usuário, o X.509 e a máquina física
da classe.

A meio caminho — a raiz nova com as variáveis de antes, ou as novas com a
raiz de antes — nada abre. Os cenários "o dbx previsto", "o dbx trocado sem
o configure ...", "o dbx cancelado num boot sob ele", "o iniciador e o dbx
trocados juntos" e "o dbx previsto com a energia caindo" (`cargo xtask
atualizacao`) a conferem nas duas arquiteturas: no ARM, o AAVMF `secboot`
com as variáveis sem chaves está no modo de configuração, e o programa EFI
de bancada (`bancada-efi/`, nunca publicado) grava o `dbx` pelo
`SetVariable`; no x86, o OVMF da bancada não tem o Secure Boot (recusa o
`SetVariable` do `dbx`), e a bancada põe o `dbx` na loja de variáveis — o
firmware o mede igual.

**O Authenticode do iniciador e a plataforma aprovada** (R13-I6, I6.2a). O
firmware mede o iniciador no PCR 4 pelo resumo PE/COFF **Authenticode**
SHA-256 da imagem — não pelo SHA-256 do arquivo: o `CheckSum` do cabeçalho
opcional, a entrada 4 do diretório de dados e a tabela de certificados ficam
de fora do resumo, as seções entram na ordem do arquivo e o resto, depois.
O `cargo xtask` o calcula, e a bancada `cargo xtask medicao medida` prova o
cálculo contra a medição real do OVMF e do AAVMF `secboot`: a única imagem do
PCR 4 é o Authenticode do `.efi` construído.

- `cargo xtask plataforma calcular --iniciador <.efi> [--saida <diretório>]`
  diz o Authenticode do `.efi` e, com `--saida`, grava
  `plataforma/iniciador` no diretório — o `/etc/duke` novo que o
  `configuracao c` e o `configuration.stage` leem —: 64 dígitos hexadecimais
  minúsculos e uma quebra de linha, a plataforma aprovada que o quórum assina
  como parte do `C`.
- `cargo xtask plataforma escrever <imagem ou ESP montada> --iniciador <.efi>
  --authenticode <hex>` grava o `.efi` na ESP (`EFI/BOOT/BOOTX64.EFI` ou
  `BOOTAA64.EFI`, pela máquina do PE) **só se** o Authenticode dele é o
  aprovado — antes de escrever qualquer coisa —, guarda o de antes em
  `<nome>.antes-<16 dígitos do Authenticode dele>` (o que ele não consegue
  ler como PE fica com `antes-ilegivel-<16 dígitos do SHA-256>`), grava o novo
  num nome temporário, lê de volta e confere, e só então renomeia. A volta,
  antes da confirmação, é o mesmo comando com o guardado e o Authenticode
  dele. O FAT não troca de forma atômica: um corte no meio da escrita pode
  deixar um `.efi` estragado, e o firmware então não boota — a recuperação é
  por mídia externa.
- `cargo xtask plataforma avaliar --registro <binary_bios_measurements>
  --pcrs <arquivo> [--iniciador <.efi> | --authenticode <hex>]` diz,
  **antes de instalar**, se a máquina nasce na produção. Num sistema de
  diagnóstico bootado na própria máquina, pelo mesmo caminho de boot que o
  Duke vai usar, copie `/sys/kernel/security/tpm0/binary_bios_measurements`
  e a saída de `tpm2_pcrread sha256:0,1,2,3,4,5,6,7` (ou oito linhas com os
  PCR 0–7 em hexadecimal). O comando os passa pela **mesma** avaliação da
  cadeia que o kernel aplica no nascimento (`atualizacao::cadeia_tcg`): a
  partida medida em hardware (o `StartupLocality` 3 ou 4 como primeiro
  evento, e o PCR 0 que se reproduz a partir dela), um separador em cada PCR
  de 0 a 7, uma imagem só no PCR 4, nada opaco no PCR 7, e o registro que
  reproduz os PCR lidos. Com `--iniciador` ou `--authenticode`, a imagem do
  PCR 4 tem de ser a do iniciador aprovado. Ele diz a localidade, o estado do
  Secure Boot (só relatório: não decide), a imagem do PCR 4, e **cada**
  critério que falhou, e sai com falha quando a máquina não nasceria. O
  sistema de diagnóstico bootou outro iniciador: a imagem do PCR 4 do
  registro dele é a dele — às vezes mais de uma, como o shim e o grub —, e
  os critérios do PCR 4 desse registro não dizem nada do boot do Duke. Ali,
  rode sem `--iniciador` e sem `--authenticode`, e leia o veredito da
  plataforma na partida, nos separadores, no PCR 7 e na reprodução; a
  conferência do iniciador declarado só vale com o registro de um boot do
  iniciador do Duke, e o kernel a faz no nascimento. A leitura dos PCR fora do Duke
  não é autenticada: o `avaliar` é uma previsão para o operador, e quem decide
  é o kernel, com a leitura autenticada dele.

O `provisionar` grava `/etc/duke/plataforma/iniciador` na imagem de produção
com o Authenticode do iniciador que ele instala na ESP, e diz o mesmo no
`registro.txt` (`iniciador-authenticode <hex>`). O kernel de produção o lê
da configuração medida no nascimento e recusa nascer se a imagem do PCR 4
não é ele, se ele falta ou se não tem essa grafia (a I6.1). O kernel não
grava a ESP.

### Provisionar as identidades

As identidades da máquina nascem na imagem: os agentes, os administradores,
as pessoas. Depois do boot, mudar quem existe e com que papel é uma
**operação administrativa**: o administrador pede um desafio
(`admin.challenge`), assina e executa (`admin.execute`) — e a operação passa
pela política e vai ao journal como qualquer outra:

- `agent.register`, `agent.revoke`, `agent.suspend`, `agent.resume`;
- `person.register`, `person.revoke`, `credential.rotate`,
  `credential.suspend`, `credential.resume`, `session.revoke`;
- `policy.assign` (o papel de uma identidade), `policy.write` (a política);
- `admin.revoke` — a revogação de um administrador, por quórum.

A única mudança de credencial que não é administrativa é a da pessoa sobre
a **própria** senha — ver [A própria senha](#a-própria-senha).

### A própria senha

A pessoa entrada num console troca a própria senha ali mesmo, sem
administrador: `senha`, e o console pede a atual, a nova e a nova de novo,
sem eco — nada aparece na tela, na árvore semântica ou no histórico do
teclado; no console físico, nem a tecla digitada antes de ele pedir, que
entra no histórico só quando ele a consome (num Terminal, ela ainda pode
entrar — ver as [decisões pendentes](../README.md#decisões-pendentes)) —,
e um agente não edita, não esvazia nem confirma essas linhas: nem no
console físico, nem num Terminal, pelo campo da janela dele — conferido
quando a ação entra, e, num Terminal, de novo quando o console consome o
que o programa digitou pela árvore, marcado: a edição que corria com o
Enter da `senha` é descartada ali, e o arrendamento que ela tomou sai (ver
[Consoles](../README.md#consoles)). E o aviso atrasado do fim de uma
cerimônia de pareamento não muda essas linhas. Uma linha vazia, em
qualquer passo, desiste. Nada se digita junto da palavra:
`senha <algo>` é recusado, porque o que viesse junto já teria ecoado.
Sem ninguém entrado, `senha`, com algo na linha ou não, é a recusa de
antes do login — `DENY_NOT_AUTHENTICATED`, gravada como
`credential.change_self`, sem o que veio junto.

```text
duke> senha
senha atual:
senha nova:
a nova de novo:
senha trocada: a antiga nao entra mais, e as sessoes abertas continuam
```

São duas perguntas, separadas:

- **Quem é** — a autenticação: a senha atual, conferida pelo mesmo Argon2id
  do login contra o verificador, e contada na mesma janela de tentativas do
  console (cinco por minuto): a troca não é um jeito de testar palpites que
  o login limita. Estar entrado não prova nada sozinho.
- **O que pode** — a autorização: `credential.change_self` no papel da
  pessoa **agora**, decidida pelo gate como toda ação de pessoa — a sessão
  vale, o journal não foi recusado, a credencial não está suspensa, o papel
  não é o teto de um administrador. A decisão é feita antes de pedir
  qualquer senha, e de novo no ponto de gravar.

O alvo é sempre a credencial da dona da sessão: não há parâmetro que diga
de quem, e nenhum agente, processo, serial ou o `sistema` chega a ela — a
troca é do console. Trocar a senha **de outra pessoa** continua sendo
`credential.rotate`, administrativa, com a prova.

A senha nova segue a regra do provisionamento — doze caracteres no mínimo
—, não passa de 128 bytes, precisa ser igual à confirmação e diferente da
atual. Vira um verificador novo: o mesmo Argon2id, o custo das credenciais
novas e um sal sorteado pelo gerador do kernel. Vai ao journal como o de
`credential.rotate`, no registro cifrado, com a decisão que a autorizou no
mesmo registro, e a resposta só sai depois: uma troca respondida sobrevive
à queda de energia, e uma que caiu antes de gravar não aconteceu. Nunca há
duas senhas valendo. Se outra troca, um `credential.rotate`, a revogação da
pessoa ou da sessão, a suspensão ou uma política nova vierem enquanto o
Argon2id calcula, a troca é recusada — `CONFLICT` quando a credencial
mudou —, e nada muda.

As sessões abertas continuam, como numa `credential.rotate`: encerrá-las é
`session.revoke`, de propósito separado. A senha antiga deixa de abrir
sessão nova.

Na política, `credential.change_self` é sensível — cada papel que a tem a
escreve — e não tem alcance. O exemplo de produção a dá ao `observador` e
ao `operador`, e ao teto do `administrador`, que os delega; o `sistema` não
a tem: não é pessoa. Tirá-la de um papel faz da troca, para quem tem esse
papel, uma operação só do administrador.

A auditoria grava cada desfecho — `credential.change_self`, a pessoa e a
sessão, o recurso `pessoa:<id>`, o console e o motivo de uma recusa —, e
nunca uma senha, o verificador ou o sal. Uma máquina sem persistência, com
o journal recusado, numa versão nova da atualização A/B ainda não
confirmada, ou com um reinício ou desligamento a caminho, recusa a troca
antes de pedir as senhas.

## A rede

Por padrão, DHCP. Para uma máquina sem DHCP, a imagem leva
`/etc/duke/rede`:

```text
# A rede do servidor da sala 3.
endereco 192.168.10.5/24
roteador 192.168.10.1
dns 192.168.10.1
dns 9.9.9.9
```

- `endereco` é obrigatório, uma vez, com o prefixo de 1 a 30;
- `roteador` é opcional, uma vez, e tem de ser outra máquina da sub-rede;
- `dns`, até três.

Com o arquivo, a pilha não pergunta ao DHCP. Um arquivo que não se lê não
cai para o DHCP em silêncio: a máquina fica **sem endereço**, nada disca, e
o `net.info` diz por quê:

```bash
$ cargo xtask agent net.info
{… "address":null,"gateway":null,"dns":[],"mode":"static-invalid",
 "config_error":"o roteador nao e outra maquina da sub-rede do endereco", …}
```

`mode` é `dhcp`, `static` ou `static-invalid`. Os servidores de DNS — os do
DHCP ou os do arquivo — são informação para quem resolve nomes, não
alcance: falar com qualquer destino continua sendo um `net.connect`
decidido pela política, destino por destino.

### Numa rede de verdade

O `net.info` diz também a placa: `driver` (`virtio-net` ou `e1000e`),
`alive`, e, na Intel, o enlace (`link`) e o que se perdeu —
`frames_dropped` (recebidos com erro ou partidos), `frames_without_link`
(recusados sem enlace) e `resets` (transmissões que não se confirmaram e
reiniciaram a placa). Sem enlace, nada sai e nada desliga: o cabo que
volta traz a rede de volta, e uma conexão TCP aberta antes continua — a
bancada confere ([`xtask/src/persistencia.rs`](../xtask/src/persistencia.rs),
"a placa Intel como a unica da maquina").

Para pôr a máquina numa rede:

1. o endereço: o DHCP da rede, ou o `rede` do diretório do operador;
2. os destinos: cada um que um papel alcança está na política, inteiro —
   o DNS (`udp:<ip>:53`), os servidores, a rede principal do IC pelos
   endereços que o DNS dela devolve. Nada de curinga: a política de exemplo
   traz o DNS de documentação, a trocar;
3. o canal dos agentes: a porta TCP 7070 da máquina, aberta no firewall da
   rede só para de onde os agentes vêm. O canal é cifrado e autenticado
   dos dois lados — o agente fixa a pública do Duke, o Duke conhece a do
   agente —, e nenhuma outra porta escuta;
4. a hora: sem fontes de Roughtime no `tempo` do operador, o relógio civil
   fica no RTC — ver [O tempo](../README.md#o-tempo).

## Os comandos de todo dia

Todos pelo canal do agente — `cargo xtask agent <comando> [parâmetros]` na
bancada, ou um agente pela porta dele — ou pelo console, por uma pessoa.
`agent.describe` lista todos, com os parâmetros. Os de operação:

| Para | Comando | Permissão | Quem tem, na política da imagem |
|---|---|---|---|
| ver a máquina | `system.info`, `threads.stats`, `heap.stats`, `irq.stats` | `system.read` | observador, operador, sistema, administrador |
| ver os processos | `process.list` | `system.read` | os mesmos |
| conter um processo | `process.isolate`, `process.release` | `process.isolate` | sistema; segurança, só processos de observador e de operador; administrador pela prova |
| encerrar um processo | `process.terminate` | `process.terminate` | sistema; administrador pela prova |
| reiniciar, desligar | `system.reboot`, `system.poweroff` | `system.power` | sistema; administrador pela prova |
| ver o disco | `disk.info` | `system.read` | observador, operador, sistema, administrador |
| conferir o armazém | `fs.verify` | `fs.read`, no caminho | quem lê o caminho |
| copiar o armazém | `fs.backup` | `fs.read`, no caminho | quem lê o caminho |
| restaurar o armazém | `fs.restore` | `fs.restore`, no caminho | sistema, o armazém inteiro; operador, o compartilhado; administrador, o teto |
| ver a rede | `net.info` | `system.read` | observador, operador, sistema, administrador |
| ver a auditoria | `audit.tail`, `audit.verify` | `audit.read` | sistema, segurança, administrador |
| ver o log | `log.tail` | `log.read` | observador, operador, sistema, administrador |

Os papéis de serviço — `tempo`, o do serviço de hora, e `seguranca`, o do
tecido de segurança — não leem o estado da máquina: só o que o serviço
deles precisa.

O papel que encerra alcança observador, operador e sistema — **nunca** um
processo de administrador —, e a segurança só contém: encerrar é do
sistema. `process.terminate` isola o processo na hora (o pedido em curso
dele é recusado no commit, as conexões caem) e o processo morre no próximo
ponto seguro — a entrada ou a volta de uma chamada de sistema, ou a
interrupção que o pega no anel do usuário. O pai colhe um morto.

`system.reboot` e `system.poweroff` gravam o pedido na auditoria e no
journal **antes** de responder — sem ele no disco, a máquina segue ligada.
Meio segundo depois, as gravações param (a operação em curso termina,
nenhuma começa), o disco é descarregado, o NVMe recebe o aviso de
desligamento, e o firmware reinicia ou corta a energia. O `system.info`
diz como (`reboot_via`, `poweroff_via`); uma máquina cujo firmware não diz
como desligar — nem o S5 da ACPI, nem a PSCI — recusa o pedido e segue
ligada, em vez de parar as gravações e ficar parada.

### O botão de energia

Apertar o botão da máquina desliga como o `system.poweroff`, pelo mesmo
caminho — e não por outro. O aperto é um evento do hardware, não uma
autoridade: o kernel o conta, e quem pede o desligamento é o sistema — a
autoridade local, a dos fios do kernel —, pelo gate, com o papel da linha
`local` da política. Na política da imagem e na do exemplo de produção,
esse papel é o `sistema`, que tem `system.power`; uma política que tire a
permissão do papel local tira também o botão, e o aperto fica na auditoria,
recusado (`DENY_PERMISSION`), com a máquina ligada. Daí em diante é o
`system.poweroff`: o pedido no journal antes, meio segundo, as gravações
paradas, o disco descarregado, e o firmware.

- **Um desligamento, quantos apertos houver.** Os apertos que chegam juntos
  viram um pedido; os que chegam com a máquina já parando — pelo botão,
  por um comando, por uma operação administrativa — não pedem nada, e só
  contam (`ignored`). Com um reinício a caminho, o aperto não o troca por um
  desligamento.
- **A atualização espera.** Com o desligamento a caminho — pelo botão, como
  pelo comando —, nenhuma mudança da atualização começa: `update.stage` e
  `system.update` são recusados (`CONFLICT`). Uma versão já armada é a que
  o próximo boot tenta, como depois de um reinício.
- **O que a auditoria diz.** O aperto (`power.button`, pelo kernel, com o
  recurso dizendo como a máquina avisou — `acpi`, `gpio-keys`); a decisão
  do gate sobre o `system.poweroff`, pelo titular `system`, com o papel da
  linha `local`; e o pedido de desligar, no journal antes de a máquina
  parar — ou a recusa e o motivo.
- **Antes de o sistema estar de pé.** O botão só liga depois do journal e
  da reconciliação da atualização; o aperto de antes — o que ligou a
  máquina, inclusive — é limpo no hardware, e não pede nada.
- **Sem persistência**, ou sem o meio no firmware, a energia recusa, como
  recusa o comando, e a máquina segue ligada: cortar a energia continua
  seguro, e segurar o botão — o desligamento forçado do chipset — também.
- **Uma tempestade.** Um estado do botão que não se limpa nunca vira
  aperto. Uma linha que dispara seguidas vezes sem o botão — ou com o
  estado preso, no SCI em nível, como a ACPI o define — desliga o botão (a
  linha fechada, se ninguém mais a usa), e a máquina segue; o
  `system.info` e a auditoria dizem por quê. Num 8259 em borda — o do QEMU
  com o OVMF —, o estado preso dá uma interrupção só, contada em
  `without_button`.

O `system.info` diz o botão em `power_button`: `via` (`acpi`, `gpio-keys` ou
`nenhum`), `reason` (por que não há), `disabled` (por que foi desligado), e
as contas: `presses`, `requests`, `ignored`, `without_button`.

### A cópia de segurança

A cópia é do **armazém** — os arquivos e os diretórios de `/armazem`, ou de
uma subárvore dele —, e de nada mais: nem a identidade, nem as pessoas, as
credenciais, a política, as revogações, a auditoria ou as chaves de
assinatura, que moram no journal de estado e não voltam atrás. Ela sai
cifrada para **esta máquina, nesta instalação**: o hospedeiro guarda bytes
que não sabe abrir, outra máquina recusa (`a copia e de outra maquina`), e
esta mesma, reinstalada, também (`a copia e de outra instalacao`). Ver "A
cópia de segurança e a restauração" em
[`ARMAZENAMENTO.md`](ARMAZENAMENTO.md).

```bash
# A cópia do armazém compartilhado, num arquivo do operador (0600, nunca por cima).
cargo xtask operar 192.168.10.5:7070 fs.backup '{"path":"/armazem/compartilhado"}' \
    --chave segredos/operador-1.chave --duke $(cat duke.publica) --copia compartilhado.copia
# A volta: a versão de agora do caminho, e a restauração contra ela.
cargo xtask operar 192.168.10.5:7070 fs.stat '{"path":"/armazem/compartilhado"}' \
    --chave segredos/operador-1.chave --duke $(cat duke.publica)
cargo xtask operar 192.168.10.5:7070 fs.restore '{"path":"/armazem/compartilhado","expect_version":7}' \
    --chave segredos/operador-1.chave --duke $(cat duke.publica) --restaurar compartilhado.copia
```

O `operar` só leva os bytes: a cópia é feita pela máquina (`fs.backup`,
num rascunho de quem pede, baixada em pedaços e descartada lá), e a
restauração também (`fs.draft` em pedaços para o mesmo caminho, e
`fs.restore`). Quem pode cada uma é o gate, pelo papel da chave: copiar é
ler (`fs.read` no caminho); restaurar é `fs.restore` no caminho — o
`sistema` no armazém inteiro, o operador no compartilhado. A restauração
confere a cópia inteira antes de mudar qualquer coisa e troca a subárvore
num commit só: depois de um corte de energia no meio, a árvore é inteira a
de antes ou inteira a da cópia. Os arquivos restaurados ganham versões
novas e passam a ser de quem restaurou; a auditoria diz `feita a copia
<id>` e `restaurada a copia <id>`, com a decisão de cada uma.

O que pede folga: a cópia e o envio dela contam na cota de quem os faz,
como um rascunho, e até o commit o volume guarda a árvore de antes, a
cópia enviada e o conteúdo novo. Enquanto uma cópia é feita, nenhuma outra
gravação acontece — ela é uma fotografia de um instante.

## Quando algo dá errado

| Sintoma | O que dizer à máquina | O que acontece |
|---|---|---|
| Um processo em laço, ou que não responde | `process.list`, depois `process.terminate` | isolado na hora, morto no próximo tique |
| Um agente ou uma credencial que se comporta mal | `agent.suspend`, `credential.suspend` (o sistema, ou o administrador pela prova) | cada pedido seguinte é `DENY_CONTAINED` |
| Um bloco do armazém que não abre | `fs.verify {"path":"/armazem"}` | os caminhos que não abrem, um por um; a verificação só lê |
| A verificação diz blocos vivos livres no mapa (`live_blocks_free_in_map`) | nada mais de escrita; `system.reboot` | é uma conta errada do kernel, só na memória: o boot refaz o mapa a partir dos metadados do journal, e a verificação volta a conferir |
| A rede sem endereço | `net.info` | `mode` e `config_error` dizem se é o DHCP ou o arquivo |
| A rede muda | `net.info` | `link` falso é o cabo ou o switch; `frames_without_link` conta o que não saiu; `resets` que crescem são a placa — `alive` falso, ela foi desligada, e só o boot a liga de novo |
| O disco dá erro | `disk.info` | `alive` falso: o dispositivo parou de responder e foi desligado, e a persistência fica indisponível — a máquina segue, sem gravar; `errors` conta as recusas de leitura, escrita e descarga, com a última |
| A persistência indisponível | `system.info` | `persistence.state` e `persistence.reason`: o disco, o TPM, o journal recusado — ver [`PERSISTENCIA.md`](PERSISTENCIA.md) |
| Por que um pedido foi recusado | `audit.tail` | quem pediu, por que processo, o papel, o recurso, o código da decisão e o motivo |
| Quem fechou o Terminal — e acabou a sessão de quem estava nele | `audit.tail` (`person.logout`, com o recurso `terminal:N`) | o detalhe: `o terminal fechou pelo clique da pessoa` — o kernel o deduz: o Terminal fechou sem um `press` da árvore anotado —; `o terminal fechou pelo press de agente N na arvore` — o `ui.act` gravado antes diz o nome do agente — ou `de pessoa`, a pessoa pela árvore; `o terminal morreu` ou `o terminal anterior morreu`, a queda |
| A máquina não responde | corte a energia | o journal e o volume do armazém são feitos para isso: o que estava confirmado volta igual, e a cadeia da auditoria continua |
| O botão de energia não desliga | `system.info` (`power_button`), `audit.tail` | `via` e `reason` dizem se a máquina tem o botão e por que não; `disabled`, se uma tempestade o desligou; na auditoria, o aperto (`power.button`) e a decisão sobre o `system.poweroff` — recusada pela política, ou pela energia sem persistência. O comando, ou o corte de energia, seguem seguros |

Cortar a energia é seguro — é o que a bancada de persistência faz centenas
de vezes por execução, em cada fronteira de cada operação. Reiniciar pelo
comando é melhor só porque espera a operação em curso acabar.

Um arquivo do armazém com um bloco que não abre está perdido: a cifra
autenticada recusa o que o disco devolveu, e nada o devolve — apague-o
(`fs.delete`) e grave de novo de onde ele veio — ou restaure a subárvore
dele de uma [cópia de segurança](#a-cópia-de-segurança). A verificação não
para as gravações: um arquivo gravado de novo enquanto ela anda conta em
`changed`, e não como bom nem como ruim — confira-o de novo.

### Recuperar a máquina

Recuperar é o que a própria máquina faz com o que tem. Restaurar o armazém
de uma cópia é a [cópia de segurança](#a-cópia-de-segurança) — dados, nesta
máquina, nesta instalação. O que se recupera sem cópia nenhuma:

- **Um corte de energia.** O boot seguinte reabre o journal contra a
  âncora: o que foi confirmado volta, o que não foi não conta. Vale também
  para um disco que perde o cache de escrita no corte — a descarga vem
  antes de avançar o contador do TPM e de confirmar —, e a bancada o
  confere com um disco hostil que perde tudo ou parte do que não foi
  descarregado.
- **Um bloco que não abre.** `fs.verify`, e o arquivo apagado e regravado.
- **Uma conta errada do mapa.** `system.reboot`: o boot refaz o mapa.
- **Um disco que dá erro ou para de responder.** A persistência se declara
  indisponível, nada mais grava, e o resto segue; um disco que voltou
  volta no boot seguinte. Um que não volta é trocado — e o estado vai com
  ele.

O que não se recupera é reinstalar: uma imagem nova num disco novo, com o
TPM da máquina **limpo** no firmware antes. Sem limpar, os índices do TPM
lembram a instalação antiga: a identidade não nasce por cima deles, e a
máquina sobe sem identidade e sem persistência. Reinstalar é perder tudo
o que a máquina guardava: o armazém, as revogações, a auditoria, as chaves
de assinatura seladas, e a identidade — a máquina reinstalada nasce com
outra, que os agentes precisam fixar ([A identidade do
Duke](#a-identidade-do-duke)).

## O que o Duke ainda não faz (grupo B)

Cada item abaixo pediria uma decisão nova sobre identidade, autoridade,
confiança ou custódia — e por isso não foi implementado. Para cada um: o
problema, por que importa, o impacto, as alternativas, a recomendação e os
invariantes que ele toca.

### Atualizar o kernel e a imagem

**Feito no B1** — ver [`ATUALIZACAO.md`](ATUALIZACAO.md): dois slots com o
kernel e o pacote, o manifesto assinado pela chave de quem publica, a
instalação pelo quórum `system.update`, a tentativa contada pelo
iniciador, a confirmação e o piso de geração no journal ancorado no TPM, e
a volta sozinha para a versão velha. O que segue é o registro da decisão
como ela foi tomada.

- **Problema.** Não há como trocar o kernel, os programas da imagem ou a
  política da imagem numa máquina em uso, a não ser regravando o disco.
- **Por que importa.** Uma correção de segurança precisa chegar à máquina
  sem apagar o journal, o armazém e a âncora.
- **Impacto.** Hoje, atualizar é reinstalar: o estado da máquina vai junto.
- **Alternativas.** (a) Duas ESPs e duas raízes (A/B), o iniciador boota
  a marcada e volta à outra se o boot novo não confirmar; (b) uma imagem
  assinada por uma chave de atualização, conferida pelo iniciador; (c) um
  contador de versão no TPM, contra a volta a uma imagem antiga e
  vulnerável.
- **Recomendação.** (a) + (b) + (c): A/B no iniciador, a assinatura por
  uma chave de atualização fixada na imagem anterior, e o anti-rollback
  num índice do TPM, como o da âncora do journal.
- **O caminho de hoje.** Reinstalar — ver [Recuperar a
  máquina](#recuperar-a-máquina): a imagem nova, o TPM limpo, e o estado
  perdido. Contorná-lo — trocar o kernel na ESP por fora, por exemplo —
  deixaria o journal e a âncora vivos com um código que ninguém conferiu,
  que é exatamente a decisão que este item pede.
- **Invariantes.** Uma **raiz de confiança nova** (a chave de atualização)
  e uma semântica nova de confiança no boot (quem pode trocar o código que
  decide). É exatamente o que o pedido manda não decidir sozinho.

### A identidade do Duke nasce na imagem

**Feito no B2** — ver [A identidade do Duke](#a-identidade-do-duke): a
chave nasce no primeiro boot, selada no TPM sob o mesmo primário do cofre,
sem política e só deste TPM; o selo em duas cópias na reserva da partição
de estado; a pública no console e no `system.info`; o `provisionar` sem
chave nenhuma; e a recusa, sem nascer por cima, de tudo o que dependa de
uma identidade anterior. A pública vai aos agentes pelo operador, lida no
console — não por um registro levado pela rede. Desde o lote da R13-I4, o
selo é medido, em dois estágios, e o kernel de produção só a faz nascer
depois da (g) da C-4 (ver [A identidade do Duke](#a-identidade-do-duke)). O
que segue é o registro da decisão como ela foi tomada.

- **Problema.** A chave do Duke (`/etc/duke/privado/chave`) vem na imagem:
  quem tem a imagem tem a chave, e duas máquinas da mesma imagem são o
  mesmo Duke. O `provisionar` sorteia uma chave por imagem — duas imagens
  provisionadas são dois Dukes —, mas a chave continua no arquivo da
  imagem, e a cópia dele é uma cópia da identidade.
- **Por que importa.** Numa frota, cada máquina precisa ser uma identidade.
- **Alternativas.** (a) A chave gerada no primeiro boot e selada no TPM,
  como a semente das chaves de assinatura (ICP-5); (b) gerada fora e
  injetada por máquina na instalação; (c) derivada de um segredo do TPM.
- **Recomendação.** (a), com o registro público da chave nova levado aos
  agentes por um administrador.
- **Invariantes.** A identidade do Duke e a custódia da chave dele; a
  confiança dos agentes no aperto de mão (eles fixam a pública).

### O botão de energia não faz nada

**Feito no B3** — ver [O botão de energia](#o-botão-de-energia): o aperto é
um evento, contado pelo kernel e gravado na auditoria; quem pede o
desligamento é o sistema, a autoridade local, pelo gate e pela política —
o mesmo `system.poweroff`, com a mesma permissão, o mesmo handler e a
mesma energia. Nenhuma identidade nova, nenhuma autoridade nova: o botão
não tem papel, e uma política sem `system.power` no papel local o recusa.
O que segue é o registro da análise de prontidão, antes da decisão. A
recomendação (b) dela não foi a seguida: o usuário fixou, em 28/10, o
fluxo "evento físico → evento de hardware → decisão/ação de sistema →
Policy → Gate → system.power → Audit / Provenance → execução", que é o
feito acima.

- **Problema.** O botão de energia da máquina (o evento ACPI) não faz
  nada: desligar é um comando.
- **Alternativas.** (a) O botão como uma identidade de hardware com um
  papel na política (só `system.power`); (b) o botão só registra e pede a
  um administrador; (c) nada — como hoje.
- **Recomendação.** (b): o evento vai à auditoria, e o desligamento
  continua sendo de quem tem `system.power`.
- **Invariantes.** Um evento de hardware virando autoridade — uma
  identidade que não é pessoa, agente nem processo.

### A pessoa troca a própria senha

**Feito no B4** — ver [A própria senha](#a-própria-senha): a palavra
`senha` no console, a senha atual conferida pelo mesmo Argon2id e pela
mesma janela de tentativas do login, a permissão `credential.change_self`
decidida pelo gate — antes de pedir as senhas e de novo ao gravar —, o
alvo sempre a credencial da dona da sessão, e o verificador novo no journal
como o de `credential.rotate`, com a decisão no mesmo registro e a resposta
depois. Nenhuma identidade, credencial ou criptografia nova; a troca da
senha de outra pessoa continua administrativa. O que segue é o registro da
decisão como ela foi tomada.

- **Problema.** Só um administrador troca a credencial de uma pessoa
  (`credential.rotate`, pela prova).
- **Alternativas.** (a) A pessoa troca, provando a senha atual; (b) a troca
  pedida pela pessoa e confirmada por um administrador.
- **Recomendação.** (a), com o verificador novo no journal como o de
  `credential.rotate`.
- **Invariantes.** Quem custodia a credencial: hoje a mudança de uma
  credencial é sempre administrativa.

### Cópia de segurança e restauração

**Feito no B5, para os dados** — ver [A cópia de
segurança](#a-cópia-de-segurança): `fs.backup` e `fs.restore`, a cópia do
armazém cifrada por uma chave derivada da do Duke, presa a esta
instalação, conferida inteira antes de qualquer mudança, e a troca da
subárvore como uma base do volume confirmada por um registro só do journal
de estado, com a auditoria. Nenhuma identidade, credencial, criptografia
ou semântica de persistência nova; o estado de autoridade não está na
cópia. O que segue é o registro da decisão como ela foi tomada, e os
quatro casos que continuam no grupo B.

- **Problema.** Não há cópia do armazém nem do estado.
- **Por que importa.** Um disco perdido leva tudo; um bloco que não abre
  é um arquivo perdido.
- **Alternativas.** (a) Exportar o armazém cifrado para outra máquina,
  arquivo a arquivo, pelo gate; (b) uma fotografia inteira da partição,
  que a âncora recusaria ao voltar — por desenho.
- **Recomendação.** (a) para os dados, sem restaurar estado de autoridade:
  devolver o journal a uma fotografia anterior é justamente o rollback que
  a âncora existe para recusar.
- **Invariantes.** A âncora contra rollback e o que é "o estado atual" de
  uma máquina.

Continuam no grupo B — cada um pede uma decisão nova, e hoje a arquitetura
os recusa, de propósito:

- **B5-1. Restaurar num volume recusado.** Um volume cujo journal dos
  metadados não chega ao registro confirmado (estragado, trocado, de outro
  tamanho) fica indisponível; restaurar exigiria recriá-lo — sobrepor uma
  recusa da âncora — e continuar o contador de versões do armazém, que o
  volume perdido levou (o journal de estado não guarda a próxima versão).
  Alternativas: a próxima versão em `ARMAZEM_CONFIRMADO` (um formato novo
  da entrada) e a recriação por uma operação autorizada; ou aceitar
  versões que repetem números já lidos. Invariantes: a âncora, e "uma
  versão nunca se repete".
- **B5-2. Recuperar depois de perder o disco.** O selo da identidade mora
  no disco; sem ele, a máquina reinstalada nasce com outra identidade, e a
  cópia — cifrada por uma derivação da antiga — não abre. Alternativas:
  uma chave de custódia do operador para as cópias (uma confiança nova),
  ou uma cópia do selo (reabre o B2). Invariantes: a custódia da
  identidade, e o que a máquina confia.
- **B5-3. Restaurar noutra máquina, ou migrar.** Exigiria confiança entre
  máquinas — uma recifrar a cópia para a outra — e uma semântica de
  migração que hoje não existe; restaurar uma imagem não pode dar a duas
  máquinas a mesma identidade. Invariantes: identidade, confiança entre
  máquinas.
- **B5-4. Restaurar o estado de autoridade.** Pessoas, credenciais,
  política, lápides, chaves e mensagens de uma fotografia anterior
  desfariam revogações (R1, não existe desrevogar) e voltariam o journal
  atrás (R6, a âncora recusa). Exigiria uma política de replay nova.
  Invariantes: R1, R6, a âncora.

## O que fica de fora de propósito (grupo C)

- **Watchdog e reinício automático depois de um pânico.** O pânico deixa a
  máquina parada e inspecionável — o post-mortem é uma decisão fechada.
- **ACPI no ARM, placas ARM físicas, AHCI/SATA, USB de armazenamento, e
  placas de rede além da 82574L** — as do chipset (I217, I219), Realtek,
  Broadcom. As máquinas de referência são a virtual e o PC com NVMe e a
  82574L; cada driver a mais é superfície sem cliente.
- **Pontes PCI que o firmware não numerou.** O kernel segue as que ele
  numerou e não reparte o espaço da placa sozinho; no ARM que sobe sem
  firmware, a máquina `virt` não tem ponte.
- **IPv6.** A rede de referência é IPv4, com DHCP ou o arquivo.
- **A ABI do Linux.** O Duke tem a interface nativa dele — decisão fechada.
- **Do IC:** delegação, chaves de sessão, outra identidade ou Principal,
  mTLS, HTTP/3, QUIC, EVM, SDK — o IC é um protocolo de programa, e nada
  disso tem uma necessidade demonstrada.
