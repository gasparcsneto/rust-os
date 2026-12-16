# As falhas já vistas

A memória das regressões, das CIs vermelhas e dos achados do adversário: o
sintoma, a causa e onde ficou a correção, por área — as mesmas áreas de
[`docs/MAPA.md`](MAPA.md). Serve para um agente não repetir um erro já
resolvido, nem investigar de novo uma causa já entendida. Começa com os
`fix:` de 28/11 a 15/12/2026; o detalhe de cada um está na mensagem do
commit (`git show <hash>`).

**A regra:** todo `fix:` de uma regressão, de uma CI vermelha ou de um
achado do adversário acrescenta aqui uma linha, na área dele — o sintoma, a
causa em uma frase, e o commit. Uma lição que vale para mais de uma área vai
em "Em toda área". Este arquivo só registra: as decisões estão em
`docs/DECISOES.md`, e a regra de cada coisa, no código e nos documentos da
área.

## Em toda área

- **Um caso que supõe um hospedeiro rápido cai na CI.** Os casos que secavam
  um balde por pedidos, ou esperavam uma interrupção por um tempo fixo,
  reprovaram num runner lento (CIs 622 e 637). A correção é tirar o relógio
  da conta: um gancho só da suíte que deixa o balde seco
  (`contrapressao::secar_de_teste`, `secar_teto_de_teste`), ou esperar o
  evento até um prazo, e não um tempo fixo — `c0a7483`, `b404651`.
- **Um teste que passa quando a falha não aconteceu mente.** O injetor de
  falhas do TPM perdia a resposta guardada quando os códigos passaram de
  dezesseis, e o caso "o unseal que mente no barramento" viu sucesso sem a
  falha chegar (CI 621). Um injetor sem o que injetar é um erro dele, não a
  resposta boa — `f23317d`.
- **Um caso que supõe o tamanho da máquina quebra quando ela muda.** O piso
  de memória do ARM pelo firmware quebrou três conferências que supunham
  128 MiB; elas passam a conferir contra a memória que a máquina recebeu —
  `8396d9f`, `4128767`, `c83d6b8`.

## Gate, Policy, autorização e autoridade

- A conferência aplica o alcance e os tetos à política que **vai** vigorar,
  também à que vem do journal — `cb67755`.
- AUD-JUNTO: a recusa não se rebaixa, o `key.destroy` confere a
  persistência, e toda falha antes da gravação deixa a persistência
  indisponível e registra a execução — `10a0fc4`, `b308563`, `277f053`,
  `e5be18a`.
- AUD-INUNDA: as correções do adversário (A2, A3, A4, A7) — `8c5f4ed`.
- **Uma permissão que muda de comando chega a todos os manifestos.** O
  `system.uptime` foi do `system.read` para o `time.read` (HO-RELOGIO), e o
  `icp`, que mede pelo relógio por uma biblioteca, ficou sem declará-la:
  medidas zeradas, uma recusa na auditoria e um `ForaDoManifesto` no NSF a
  cada leitura — `0d5c28b`. E a política gravada na raiz, que a A/B não
  atualiza, perde a função: a nota em ATUALIZACAO, "O que fica de fora", e a
  conferência da POL-RAIZ (1) ainda por fazer.
- **O comando aceito também vai ao registro da execução**, não só a
  recusa: o `time.wake` armado ou cancelado só deixava o ALLOW do gate, sem
  dizer qual dos dois — `5eb56bf`. O detalhe passa pelo saneamento, que
  mascara parte do texto: o caso confere o que fica.
- **O que importa no detalhe da auditoria vem primeiro.** O detalhe tem
  teto (`MAIOR_DETALHE`, 96 bytes), e o corte leva o fim: o registro do
  `time.wake` punha o prazo depois do nome do canal, e com os PIDs de quatro
  algarismos da suíte inteira o prazo sumia; o V2 filtrado, de PIDs curtos,
  passava — `53f30b8`.
- **O caso que confere um detalhe com teto aceita o corte legítimo.** Com o
  prazo primeiro, o nome do canal ainda saía no V3 seguinte: as decisões de
  seis algarismos da suíte inteira passavam o detalhe do teto por um byte. O
  caso (`TM03`) aceita o detalhe inteiro, ou cortado só se o inteiro não
  coubesse, numa fronteira de palavra e com o prazo guardado — e não um
  trecho mais curto, que esconderia a perda.

## Identidade, TPM, selos e boot medido

- **A variável declarada que fica tem de ser a deste boot.** Um configure
  que trocava o `db` herdava um `dbx` declarado que o boot não tinha, e o
  quórum o lia como em vigor — `6ef2fdf`; o mesmo para o iniciador
  declarado — `a5e3833`.
- **A fórmula do PCR 8 é uma só** na conferência do registro, e o
  `EV_NO_ACTION` fica fora da conta — `31a385f`, `7b3a192`; a régua do civil
  é medida antes do evento da configuração — `b1170ec`.
- O extend do PCR se confere pela leitura autenticada — `7277349`; o GUID
  da tabela dos eventos finais do TCG2 — `7804461`.

## Persistência: journal, âncora, armazém, compactação e cópia

- **A confirmação da configuração confere contra o journal do replay**, e
  recusa quando o journal foi compactado depois do configure (achado M-1 da
  I5.2) — `8a5ccf4`, `8e38d13`.
- A confirmação recusa a pessoa que a `C_c` tira e o journal trouxe de
  volta — `649b88c`; o controle antes da área, e o registro ilegível
  recusado inteiro — `a6d2c76`.
- A raiz de `/etc/duke` que existe e não se lista é ilegível, não ausente —
  `2c3bb84`.
- A âncora tenta cada S2 uma vez, e o `Debug` da `Aberta` não mostra a
  identidade (I4.2) — `333d34b`.

## Atualização A/B, iniciador e medição

- **O iniciador guardava o arquivo do kernel em páginas que a entrega
  declara retidas**, e o kernel de teste ficou sem frames ("compressao:
  varias ao mesmo tempo", 1327 de 1328) — `f857d5a`.
- O boot medido do ARM volta a ser exercitado: as bancadas usam o AAVMF que
  mede, e o TCG2 é exigido; o cenário sem TCG2 espera a cadeia
  `not_evaluated` — `6a08ad2`, `eca3f46`, `76efdd9`.
- O relatório do TCG2 termina com uma marca própria, e a bancada reconhece o
  "tcg2: ausente" como ele é guardado — `00bf997`, `49dea2c`.
- A reconciliação do boot e o A3 de um avanço não acrescentam a tentativa
  sem a área — `b4739aa`, `9d7a3b8`, `81e13e7`.

## Criptografia, canal seguro (Noise), TLS e certificados

## Tecido de segurança (NSF): observação, incidente e evidência

## Malha, enlace, pareamento, fluxos, SDK e handoff

- **O caso que conta a lista de um contrato reprova quando o contrato
  cresce, e o V2 de quem muda o contrato leva os casos `sdk:`.** O
  `time.wake` entrou no contrato do SDK, o caso do `agent.describe` exigia
  quinze comandos, e o V2 do ML-3 não tinha os casos `sdk:`: só a suíte
  inteira o achou — `fd0ad60`.

## Hora, relógios e timer

- **O caminho que só age quando há o que tirar precisa de um caso com o
  que tirar.** A troca de imagem descarta o RELOGIO da fila, mas o caso
  trocava antes de o evento existir, e tirar o descarte sobrevivia —
  `5eb56bf`.
- **O estado intermediário conferido depois de uma ida e volta pelo
  comando corre contra o prazo que se armou.** O TM01 armava 50 ms e
  conferia o armado depois da resposta do `time.wake`; num hospedeiro lento
  o disparo vinha antes. Vale armado ou já disparado — `fda2861`.

## Tela, compositor, janelas e interface

- O tique do x86 esperado por 200 µs fixos reprovou na tela virtio-gpu (CI
  637): espera-se a interrupção, até 1 ms antes do prazo — `b404651`.
- DT-1, os achados do adversário dos residuais: o press de um agente na
  barra com uma janela protegida é recusado; a queda do Terminal contra o
  coletor marca o console antes de olhar a outra metade; o aviso do
  pareamento escreve o bit da linha junto do comando — `f65fe97`.

## Rede, HTTP e protocolos externos dos programas

## Memória, tarefas, interrupções e drivers

- O monte do processo pede ao kernel só o que falta à cauda livre —
  `5b27600`.

## Programas de usuário

## Senha e botão de energia

## Build, xtask, CI, compilador e eficiência

- O `xtask configuracao escrever` guarda o `/etc/duke` de antes e recusa um
  link em `etc` ou `etc/duke` — `eb3d134`, `db79f9c`; nada se encena abaixo
  da chave do Duke em arquivo — `21350e6`.
- Um link de documentação que só existe na suíte quebra o `cargo doc` fora
  dela — `551b220`.
- **Um filtro que roda menos do que pediu passa verde.** O kernel que
  casasse mal os nomes do `DUKE_CASOS` rodaria só uma parte, com o placar de
  acordo; o `xtask` exige agora a linha `ok` de cada nome — `5bb6a17`. E um
  comando que ignora a lista em silêncio dá um verde que não é o dela (a
  mutação X6 do ML-1 sobreviveu no `iniciador`): todo comando que não é o
  `test` recusa a lista, antes do despacho — `98757a3`.
- **A conferência que olha uma linha que ninguém guardou reprova tudo.** A
  exigência da linha `ok` de cada nome (`5bb6a17`) conferia as linhas que o
  andamento guardava, e ele só guardava o anúncio, o placar e as `FALHOU`:
  toda suíte filtrada reprovava com os casos verdes, e só o primeiro uso de
  verdade (o V2 do ML-3) o mostrou, porque o teste do hospedeiro chamava a
  conferência com as linhas prontas. O andamento guarda a linha do caso que
  passou, e um teste confere o que ele guarda — `9d6c5f2`.
