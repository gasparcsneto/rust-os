//! O vocabulário fechado das permissões.
//!
//! Uma permissão é um nome desta lista, e só. Um nome fora dela num arquivo
//! de política é um erro, e não uma permissão que ninguém confere: o dia em
//! que alguém escrever `fs.raed` num papel, a política inteira é recusada
//! dizendo a linha, em vez de o papel ficar sem a permissão que parecia ter.
//!
//! # Sensíveis e administrativas
//!
//! As **sensíveis** são as que o papel precisa listar com o próprio nome: a
//! inclusão de outro papel (`@observador`) não as traz. É o que impede um
//! papel amplo de conceder, por herança, acesso que ninguém escreveu.
//!
//! As **administrativas** só se exercem por `admin.execute`, com a prova de
//! um administrador: nenhum comando comum as usa. Estão no vocabulário para
//! que o papel do administrador as declare — e o papel diga o que ele pode.
//!
//! # As do tempo
//!
//! `time.sync` autoriza **apresentar evidência**, e não escolher a hora:
//! pedir ao kernel um pedido do Roughtime para uma fonte do registro de
//! fontes, e entregar a resposta que chegou — o kernel a confere contra o
//! que ele mesmo emitiu, e só o acordo de pelo menos duas chaves move o
//! relógio civil (ver o pacote `hora`). `time.confirm` aplica um salto que
//! o quórum já indicou e que ficou pendente; é administrativa, e não aceita
//! uma hora digitada. As duas são sensíveis — nenhuma vem pela inclusão de
//! outro papel —, e nenhuma tem alcance próprio: as fontes são destinos de
//! `net.connect`, e o alcance delas é o dessa permissão.
//!
//! `time.read` autoriza **ler o relógio** — o tempo desde o boot, o
//! `system.uptime` — e armar o temporizador do processo, o `time.wake` (a
//! HO-RELOGIO, a (r2), e a HO-D1, a (t1), decididas em 7/12/2026). É o
//! relógio dos prazos de um programa, separado de `system.read`: quem só
//! precisa medir um prazo não ganha, por isso, a lista dos processos, da
//! memória e dos dispositivos. Não sensível, como `system.read` — o papel
//! que inclui outro a traz —, sem alcance, e não muda o estado de ninguém:
//! o temporizador é do próprio processo, morre com ele e só avisa o canal
//! de eventos dele. `system.info`, de `system.read`, continua dizendo o
//! tempo desde o boot entre os outros números do sistema.
//!
//! # A declaração
//!
//! `audit.declare` autoriza um programa a **declarar** um fato dele para a
//! auditoria — um evento, o assunto e o desfecho, ancorados, se ele quiser,
//! numa conexão dele —, e nada mais. A declaração é uma alegação: o kernel
//! a grava na mesma cadeia com o que só ele sabe — quem, o papel, a sessão,
//! o processo, a proveniência e o destino real da conexão —, e nenhuma
//! decisão a lê: nem o gate, nem o firewall, nem as cotas, nem a contenção.
//! Não autoriza, não nega e não muda nada além do registro. Sem alcance: o
//! que se declara não é recurso de política. Sensível — o papel que a tem a
//! escreve —, e não administrativa: um programa a exerce pelo gate, com o
//! manifesto dele.
//!
//! # As chaves
//!
//! Uma chave de assinatura é da **identidade durável** de quem a cria — a
//! pessoa, o agente, o serviço, o sistema —, e não da sessão, do processo
//! ou da credencial; a chave privada nunca sai do kernel. `key.create`,
//! `key.read`, `key.sign` e `key.destroy` têm alcance: o recurso é
//! `chave:<nome>`, e cada papel enumera os nomes — sem curinga. O nome se
//! resolve no espaço de quem pede: `chave:x` de uma identidade não é
//! `chave:x` de outra, e saber o nome da chave de outro não dá nada. Assinar
//! é sempre num **domínio** registrado na imagem, que a linha `dominios` do
//! papel enumera (ver [`crate::arquivo`]); o kernel assina o prefixo do
//! domínio seguido de um resumo de 32 bytes, e nada mais. `key.revoke` é
//! administrativa: anula a chave de outra identidade, por `admin.execute`,
//! com prova — e não dá a ninguém o uso dela. Todas sensíveis: nenhuma vem
//! pela inclusão de outro papel.
//!
//! # A própria credencial
//!
//! `credential.change_self` autoriza uma pessoa a trocar a **própria**
//! senha, e nada mais: o alvo é sempre a credencial da dona da sessão que
//! pede — nunca um parâmetro, nunca a de outra pessoa. Autoriza; não
//! autentica: a troca exige, além dela, a prova da senha atual, conferida
//! pelo kernel contra o verificador. Sem alcance — não há recurso a
//! enumerar —, sensível — cada papel que a tem a escreve —, e não
//! administrativa: a pessoa a exerce pelo gate, sem prova de
//! administrador. Trocar a credencial **de outro** continua sendo
//! `credential.rotate`, administrativa.
//!
//! # A restauração
//!
//! `fs.restore` autoriza trocar uma subárvore do armazém, inteira e de uma
//! vez, pelo que uma cópia de segurança **desta máquina** diz dela — o que
//! não está na cópia sai, o que está volta, tudo com versões novas. Uma
//! permissão própria, e não a de escrever: `fs.write` muda um objeto de
//! cada vez, contra a versão que quem pede leu; trocar a subárvore inteira
//! sem olhar uma por uma é destrutivo de outro tamanho, e quem pode o menor
//! não ganha o maior por tabela — o mesmo motivo de `message.purge_mailbox`.
//! O recurso é o caminho, e o alcance de cada papel é enumerado, como o de
//! `fs.write`. Sensível — cada papel que a tem a escreve —, e não
//! administrativa: quem a tem a exerce pelo gate. Fazer a cópia não pede
//! permissão nova: é uma leitura, com o alcance de `fs.read`, e sai
//! cifrada para esta máquina. Ver `docs/ARMAZENAMENTO.md`.
//!
//! # A malha
//!
//! `fabric.offer` autoriza um **programa** a oferecer uma intenção — dizer
//! "eu atendo `imagem.compartilhar`" —, a receber o que outro programa do
//! mesmo titular lhe entrega por ela e a responder. `fabric.send` autoriza
//! a procurar quem oferece uma intenção, a entregar a um deles e a
//! acompanhar a entrega. O recurso das duas é a intenção, `intencao:<nome>`,
//! e o alcance de cada papel é enumerado — sem curinga: oferecer
//! `imagem.compartilhar` não é oferecer `pdf.anotar`. Nenhuma das duas dá
//! acesso a nada do outro lado: o que se entrega é o que quem manda já tem,
//! e o que quem recebe faz com isso continua decidido pelo papel dele. As
//! duas sensíveis — cada papel que as tem as escreve —, e nenhuma
//! administrativa: um programa as exerce pelo gate, com o manifesto dele.
//! Ver [`crate::malha`].
//!
//! `fabric.stream` autoriza um programa a abrir um **fluxo** — um canal
//! ordenado de bytes, nos dois sentidos — contra um endpoint que oferece a
//! intenção, a aceitar o que chega ao endpoint dele, e a escrever e ler o
//! fluxo aberto. O recurso é a intenção, enumerada como nas outras duas, e
//! a permissão é exigida **das duas pontas**: quem pode mandar uma entrega
//! de 512 bytes não ganha um tubo de volume por isso, e quem recebe
//! entregas não aceita fluxos sem a linha dela. Entre dois Dukes, o teto
//! `remoto` também precisa dela. Abrir não dá nada ao aceitante, nem
//! aceitar ao abridor: os bytes são entrada não confiável, e o que cada um
//! faz com eles é decidido pelo papel dele. Sensível, e não administrativa.
//! Ver [`crate::fluxo`].
//!
//! # Os dispositivos
//!
//! Um **dispositivo relacionado** é outro Duke — a chave dele, a mesma que
//! o identifica para os agentes — ligado a uma pessoa **desta** máquina
//! por uma relação, que um administrador cria e revoga. Ver
//! [`crate::dispositivos`].
//!
//! - `fabric.remote` autoriza um programa a levar uma entrega da malha a
//!   outro dispositivo: o recurso é o dispositivo, `dispositivo:<nome>`,
//!   com o alcance enumerado, e o nome se resolve no espaço da pessoa de
//!   quem pede — como `chave:<nome>`. Um envio a outro dispositivo é
//!   decidido duas vezes na origem: `fabric.send` pela intenção (o quê) e
//!   `fabric.remote` pelo dispositivo (para onde). Não dá nada do outro
//!   lado: lá, quem decide é o gate de lá, pelo papel da pessoa de lá.
//!   Sensível, e não administrativa. Num fluxo, é a de **iniciar**: o
//!   `stream.open` com `device`, e depois cada escrita e leitura do fluxo
//!   que o processo daqui abriu para o outro Duke.
//! - `fabric.accepted` autoriza um programa a **usar o fluxo que outro Duke
//!   abriu** e que ele aceitou: cada escrita e cada leitura do fluxo cujo
//!   par é o dispositivo que abriu, decididas sobre `dispositivo:<nome>`, com
//!   o alcance enumerado, resolvido no espaço da pessoa de quem pede, como
//!   o de `fabric.remote`. Não abre nada: o `stream.open` com `device`
//!   continua só de `fabric.remote`, e uma não traz a outra (a HO-I1, a
//!   (a)) — quem só aceita não ganha o caminho para abrir fluxos a outros
//!   Dukes da Pessoa. Não é exigida por comando nenhum: é a segunda
//!   decisão, no mesmo gate, das operações de `fabric.stream` sobre esse
//!   fluxo. Não dá nada ao par: o que chega dele é decidido pelo gate
//!   daqui como o dispositivo. Sensível, e não administrativa.
//! - `device.register` e `device.revoke` criam e revogam a relação — e
//!   revogar é o dispositivo inteiro, com lápide na chave: ela não volta,
//!   em registro nenhum. Administrativas: só por `admin.execute`, com prova.
//! - `device.suspend` é a contenção reversível e volátil de um dispositivo
//!   — a máquina perdida que pode aparecer —, com o inverso na mesma
//!   permissão. O recurso é o dispositivo, `dispositivo:<nome>`, com o
//!   alcance enumerado. Sensível, e não administrativa.
//! - `device.pair` autoriza a **própria Pessoa**, no console, pelo teclado,
//!   a abrir uma cerimônia de pareamento — a que relaciona, sem o
//!   administrador, um Duke dela a outro Duke dela, com o código de
//!   conferência digitado nos dois teclados e a senha dela. Autoriza; não
//!   autentica nem concede: a relação que nasce é só da Pessoa que pareou,
//!   com um papel que cabe no dela, e o dispositivo só pede o que Pessoa ∩
//!   relação ∩ `remoto` deixam. Sem alcance — a relação nasce para um nome
//!   que `device.forget` dela alcança, e é isso que o gate confere junto.
//!   Sensível, e não administrativa.
//! - `device.forget` desfaz uma relação **da própria Pessoa** — sem lápide:
//!   a mesma chave pode voltar por uma cerimônia nova. O recurso é o
//!   dispositivo, `dispositivo:<nome>`, com o alcance enumerado, e o nome
//!   se resolve no espaço da Pessoa de quem pede: a relação de outra
//!   responde o mesmo que a que não existe. Sensível, e não
//!   administrativa. Revogar o dispositivo inteiro continua sendo
//!   `device.revoke`.
//!
//! Sem curinga: não há `dispositivo:*`, nem `device.*`, nem `fabric.*`.
//!
//! # Os nomes do sistema
//!
//! `system.listen` autoriza um processo a **escutar um nome do sistema** —
//! `terminal` e `janelas`, os canais de eventos por onde a barra entrega o
//! `ABRIR` e o kernel a entrada das janelas e o pedido de vir para a frente.
//! Quem escuta um deles recebe o que a Pessoa pede ao Terminal ou ao
//! servidor de janelas, e pode desenhar uma janela que se passa por eles:
//! por isso o `escutar` de um desses nomes passa pelo gate, como o
//! `terminal.attach` passa para o pseudo-terminal, e a política o enumera
//! papel a papel — a DT-1, a 1(b). Os outros nomes continuam livres, do
//! primeiro que os escuta. Sem alcance: o recurso gravado é o nome, e o
//! que a política diz é quem escuta qualquer um dos dois. Sensível — o
//! papel que a tem a escreve —, e não administrativa: o Terminal e o
//! servidor a exercem pelo gate, com o manifesto que a declara.
//!
//! E o foco pedido: a janela que acaba de abrir, ou a do serviço que a
//! barra chamou pela Pessoa, só ganha o foco do teclado com ela — a DT-1, a
//! 2(f): o kernel decide `surface.focus` por esta permissão, com o motivo
//! no recurso (`abertura` ou `barra`), e a janela de outro principal só o
//! ganha pelo clique. Não autoriza mais nada: o pseudo-terminal continua
//! sendo `terminal.attach`.

/// Uma permissão.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Permissao {
    /// O próprio canal: sessão, registro, a lista de comandos.
    AgentRead,
    /// O estado do sistema: memória, tarefas, dispositivos, contadores.
    SystemRead,
    /// O log do kernel.
    LogRead,
    /// O que está na tela: a árvore e a amostra do vídeo.
    UiRead,
    /// Agir num elemento da tela.
    UiAct,
    /// Ler arquivos.
    FsRead,
    /// Escrever arquivos. Nenhuma operação a usa ainda: o disco é só leitura.
    FsWrite,
    /// Ler setores crus do disco, por baixo do sistema de arquivos.
    FsRawRead,
    /// Escrever setores crus. Nenhuma operação a usa ainda.
    FsRawWrite,
    /// Lançar um programa.
    ProcessRun,
    /// Mandar um pacote pela rede.
    NetSend,
    /// Abrir uma conexão de saída e usá-la — mandar, receber, fechar. O
    /// recurso é o destino, `tcp:<ipv4>:<porta>` ou `udp:<ipv4>:<porta>`, e
    /// o alcance de cada papel é enumerado: cada destino escrito por
    /// inteiro, com o protocolo.
    NetConnect,
    /// Ler o que a pessoa digitou.
    KeyboardRead,
    /// Provocar uma falha fatal de propósito.
    DebugTrigger,
    /// Prender-se ao pseudo-terminal: o que se escreve nele o interpretador
    /// executa como a pessoa na frente da máquina.
    TerminalAttach,
    /// Ler a auditoria.
    AuditRead,
    /// Ler a política.
    PolicyRead,
    /// Registrar um agente.
    AgentRegister,
    /// Revogar um agente.
    AgentRevoke,
    /// Mudar o papel de um agente, ou o da serial.
    PolicyAssign,
    /// Mudar a definição de um papel.
    PolicyWrite,
    /// Registrar uma pessoa.
    PersonRegister,
    /// Revogar uma pessoa: ela não entra mais, e as sessões dela acabam. O
    /// registro dela fica, para a auditoria.
    PersonRevoke,
    /// Trocar a credencial de uma pessoa, sem criar outra pessoa.
    CredentialRotate,
    /// Encerrar uma sessão de pessoa, sem tocar na pessoa.
    SessionRevoke,
    /// Revogar o arrendamento de um recurso, de quem for. A única forma de
    /// quebrar o arrendamento de outro — ninguém o toma por ter um papel
    /// maior.
    LeaseRevoke,
    /// Mandar uma mensagem a outro titular. O recurso é o papel do
    /// destinatário, e o alcance de cada papel é enumerado: `papel:<nome>`.
    MessageSend,
    /// Ler e confirmar a **própria** caixa, consultar as próprias
    /// mensagens, e cancelar as que mandou enquanto ninguém as leu. Nunca a
    /// caixa de outro: a caixa vem da sessão, e não de um parâmetro.
    MessageRead,
    /// Tirar uma mensagem viva de outro titular, pelo id — só pela
    /// operação administrativa, com prova.
    MessagePurge,
    /// Esvaziar a caixa inteira de um titular — só pela operação
    /// administrativa, com prova.
    ///
    /// Uma permissão própria, e não a de tirar uma mensagem: esvaziar uma
    /// caixa é destrutivo de outro tamanho — tudo o que alguém ia ler, de
    /// uma vez, sem olhar uma por uma —, e quem pode o menor não ganha o
    /// maior por tabela. Um papel que tem uma não tem a outra sem escrevê-la.
    MessagePurgeMailbox,
    /// Revogar a credencial de um administrador — só pela operação de
    /// quórum: M credenciais distintas provam o mesmo pedido, e o papel de
    /// cada uma precisa ter esta permissão. Uma credencial só não revoga
    /// outra.
    AdminRevoke,
    /// Ler o que o tecido de segurança observou: os eventos, os
    /// incidentes, a proveniência, o risco, a evidência e as regras do
    /// firewall. Sensível: diz o que os outros fizeram. Ver
    /// `docs/SEGURANCA.md`.
    SecurityRead,
    /// Ler o conteúdo dos datagramas trocados com um destino observado —
    /// de associações de qualquer titular. O recurso é o destino, como o
    /// de `net.connect`, e o alcance de cada papel é enumerado: só o que
    /// está escrito se observa, e só destinos que algum papel observa são
    /// guardados para isso.
    NetObserve,
    /// Barrar o tráfego para um destino, e tirar a barreira. Só restringe:
    /// nenhuma regra do firewall deixa passar o que o gate não decidiu. O
    /// recurso é o destino, e o alcance de cada papel é enumerado.
    NetBlock,
    /// Isolar um processo — todo pedido dele ao gate passa a ser
    /// `DENY_CONTAINED`, e as conexões dele caem —, e soltá-lo. Uma
    /// contenção reversível, que só restringe. O recurso é o papel de quem
    /// responde pelo processo, `papel:<nome>`, enumerado como o do
    /// `message.send`. Ver `docs/USABILIDADE.md`.
    ProcessIsolate,
    /// Suspender um agente — os pedidos dele e dos processos dele passam a
    /// ser `DENY_CONTAINED`, as conexões caem e os arrendamentos são
    /// soltos —, e retomá-lo. Reversível; não é revogação. O recurso é o
    /// papel do agente.
    AgentSuspend,
    /// Suspender uma credencial — de pessoa ou de agente: ela não
    /// autentica, e as sessões abertas com ela não agem —, e retomá-la.
    /// Reversível; não é revogação. O recurso é o papel do titular.
    CredentialSuspend,
    /// Bytes aleatórios do gerador do kernel — `random.read` —, para quem
    /// precisa de uma chave efêmera, um `random` de aperto, um nonce: o TLS
    /// de um programa (`docs/SEGURANCA.md`). Sem recurso, e não sensível: o
    /// que sai não diz nada de ninguém, e a taxa do papel limita quanto. Os
    /// bytes nunca vão para a auditoria — só a decisão.
    RandomRead,
    /// Apresentar evidência de hora: pedir ao kernel o pedido do Roughtime
    /// para uma fonte do registro de fontes (`time.request`), e entregar a
    /// resposta que chegou (`time.sync`). Não escolhe a hora — o kernel
    /// confere a resposta contra o pedido que ele emitiu, e só um acordo de
    /// pelo menos duas chaves move o relógio civil. Sensível: o papel que a
    /// tem a escreve. Sem alcance próprio: o transporte até a fonte é um
    /// `net.connect`, decidido à parte, com os destinos enumerados.
    TimeSync,
    /// Aplicar o salto pendente — o que o quórum indicou e que, acima do
    /// teto ou fora do envelope, espera uma pessoa. Administrativa: só por
    /// `admin.execute`, com prova. Não aceita uma hora digitada; sem salto
    /// pendente, não há o que confirmar.
    TimeConfirm,
    /// Declarar um fato do programa para a auditoria — `audit.declare`: uma
    /// alegação, gravada com os fatos do kernel, que nenhuma decisão lê. Ver
    /// o cabeçalho do módulo.
    AuditDeclare,
    /// Criar uma chave de assinatura da própria identidade, para um domínio
    /// que o papel enumera. O recurso é `chave:<nome>`, no espaço de quem
    /// pede; um nome que já foi usado — por uma chave viva ou destruída —
    /// não se cria de novo.
    KeyCreate,
    /// Ler o que é público de uma chave da própria identidade: a chave
    /// pública, o algoritmo, o domínio e o estado. Nunca a privada.
    KeyRead,
    /// Assinar, com uma chave da própria identidade, um resumo de 32 bytes
    /// no domínio da chave. Uma decisão por assinatura, reconfirmada no
    /// ponto de commit, e gravada na auditoria antes de a assinatura sair.
    KeySign,
    /// Destruir uma chave da própria identidade: a privada é apagada, e o
    /// nome fica marcado para sempre — não se cria outra com ele.
    KeyDestroy,
    /// Anular a chave de outra identidade — só pela operação
    /// administrativa, com prova. Não dá o uso da chave a quem anula: ela
    /// deixa de assinar para todos.
    KeyRevoke,
    /// Encerrar um processo: ele é isolado na hora — os pedidos dele
    /// passam a ser `DENY_CONTAINED`, as conexões caem — e morre no próximo
    /// ponto seguro, sem sair por `sair`. Não tem inverso: não é uma
    /// contenção, e quem a tem não ganha `process.isolate` por isso. O
    /// recurso é o papel de quem responde pelo processo, `papel:<nome>`,
    /// enumerado como o do `process.isolate`. Sensível, e não
    /// administrativa: quem a tem a exerce pelo gate; o administrador, pela
    /// prova.
    ProcessTerminate,
    /// Reiniciar ou desligar a máquina — `system.reboot` e
    /// `system.poweroff`. O registro do pedido vai ao journal antes, e sem
    /// ele a máquina não para; as gravações param com a ordem da
    /// persistência e a tranca do disco na mão. Sem recurso: a máquina é
    /// uma só. Sensível — o papel que a tem a escreve —, e não
    /// administrativa: o `sistema` a exerce pelo gate, como o
    /// `debug.trigger`, que derruba a máquina de outro jeito; o
    /// administrador, pela prova.
    SystemPower,
    /// A atualização A/B: escrever a versão nova no slot inativo —
    /// `update.stage`, pelo gate — e, no papel de **cada** credencial que
    /// assina, instalá-la ou desistir dela — a operação de quórum
    /// `system.update`, com a linha `quorum` da política. Escrever não
    /// instala nada: só o quórum arma uma versão, e só a versão que bootou
    /// e se conferiu vira a ativa. Sem recurso: o slot que se escreve é o
    /// inativo, que o journal diz qual é. Sensível, e não administrativa,
    /// como o `system.power`: o `sistema` a exerce pelo gate; a instalação
    /// é do quórum.
    SystemUpdate,
    /// Trocar a **própria** senha — a credencial da dona da sessão que
    /// pede, provando a atual. Ver o cabeçalho do módulo. Sem recurso,
    /// sensível, e não administrativa.
    CredentialChangeSelf,
    /// Restaurar uma subárvore do armazém de uma cópia de segurança desta
    /// máquina — `fs.restore`. Ver o cabeçalho do módulo. O recurso é o
    /// caminho, com o alcance enumerado; sensível, e não administrativa.
    FsRestore,
    /// Oferecer uma intenção na malha, receber o que chega por ela e
    /// responder — `fabric.offer`. Ver o cabeçalho do módulo. O recurso é
    /// a intenção, `intencao:<nome>`, com o alcance enumerado; sensível, e
    /// não administrativa.
    FabricOffer,
    /// Procurar quem oferece uma intenção, entregar a um deles e acompanhar
    /// a entrega — `fabric.send`. O recurso é a intenção, com o alcance
    /// enumerado; sensível, e não administrativa.
    FabricSend,
    /// Levar uma operação da malha a outro dispositivo — `fabric.remote`.
    /// Ver o cabeçalho do módulo. O recurso é o dispositivo,
    /// `dispositivo:<nome>`, com o alcance enumerado; sensível, e não
    /// administrativa.
    FabricRemote,
    /// Registrar a relação de um dispositivo com uma pessoa desta máquina
    /// — `device.register`. Administrativa.
    DeviceRegister,
    /// Revogar um dispositivo, com lápide na chave — `device.revoke`.
    /// Administrativa.
    DeviceRevoke,
    /// Suspender um dispositivo, e retomá-lo — `device.suspend`. A
    /// contenção reversível; o recurso é o dispositivo, com o alcance
    /// enumerado.
    DeviceSuspend,
    /// Abrir uma cerimônia de pareamento — `device.pair`: a própria Pessoa
    /// relaciona um Duke dela a outro Duke dela. Ver o cabeçalho do módulo.
    /// Sem recurso, sensível, e não administrativa.
    DevicePair,
    /// Desfazer uma relação da própria Pessoa — `device.forget`, sem
    /// lápide. O recurso é o dispositivo, com o alcance enumerado.
    DeviceForget,
    /// Abrir um fluxo contra um endpoint que oferece a intenção, aceitar o
    /// que chega a um endpoint seu, e escrever e ler o fluxo aberto —
    /// `fabric.stream`. Ver o cabeçalho do módulo. O recurso é a intenção,
    /// com o alcance enumerado; sensível, e não administrativa.
    FabricStream,
    /// `system.listen`: escutar um nome do sistema — `terminal` e `janelas`,
    /// os canais por onde a barra entrega o `ABRIR` e o kernel a entrada das
    /// janelas —, e ganhar o foco pedido na abertura de uma janela ou pela
    /// barra chamada pela Pessoa. Ver o cabeçalho do módulo. Sem alcance;
    /// sensível, e não administrativa.
    SystemListen,
    /// Usar o fluxo que outro Duke abriu e que o processo daqui aceitou —
    /// escrever e ler —, `fabric.accepted`: a segunda decisão dessas
    /// operações, sobre o dispositivo que abriu, `dispositivo:<nome>`, com
    /// o alcance enumerado. Não abre fluxo nenhum: abrir para outro Duke
    /// continua sendo `fabric.remote` (a HO-I1). Ver o cabeçalho do módulo.
    /// Sensível, e não administrativa.
    FabricAccepted,
    /// Ler o relógio dos prazos — `system.uptime` — e armar o temporizador
    /// do próprio processo — `time.wake` —, `time.read` (a HO-RELOGIO e a
    /// HO-D1). Sem alcance; não sensível; não muda o estado. Ver o
    /// cabeçalho do módulo.
    TimeRead,
}

/// Todas, na ordem do relatório. As novas entram no fim: a posição é o bit
/// do manifesto — ver [`crate::manifesto::Permissoes`].
pub const TODAS: [Permissao; 63] = [
    Permissao::AgentRead,
    Permissao::SystemRead,
    Permissao::LogRead,
    Permissao::UiRead,
    Permissao::UiAct,
    Permissao::FsRead,
    Permissao::FsWrite,
    Permissao::FsRawRead,
    Permissao::FsRawWrite,
    Permissao::ProcessRun,
    Permissao::NetSend,
    Permissao::NetConnect,
    Permissao::KeyboardRead,
    Permissao::DebugTrigger,
    Permissao::TerminalAttach,
    Permissao::AuditRead,
    Permissao::PolicyRead,
    Permissao::AgentRegister,
    Permissao::AgentRevoke,
    Permissao::PolicyAssign,
    Permissao::PolicyWrite,
    Permissao::PersonRegister,
    Permissao::PersonRevoke,
    Permissao::CredentialRotate,
    Permissao::SessionRevoke,
    Permissao::LeaseRevoke,
    Permissao::MessageSend,
    Permissao::MessageRead,
    Permissao::MessagePurge,
    Permissao::MessagePurgeMailbox,
    Permissao::AdminRevoke,
    Permissao::SecurityRead,
    Permissao::NetObserve,
    Permissao::NetBlock,
    Permissao::ProcessIsolate,
    Permissao::AgentSuspend,
    Permissao::CredentialSuspend,
    Permissao::RandomRead,
    Permissao::TimeSync,
    Permissao::TimeConfirm,
    Permissao::AuditDeclare,
    Permissao::KeyCreate,
    Permissao::KeyRead,
    Permissao::KeySign,
    Permissao::KeyDestroy,
    Permissao::KeyRevoke,
    Permissao::ProcessTerminate,
    Permissao::SystemPower,
    Permissao::SystemUpdate,
    Permissao::CredentialChangeSelf,
    Permissao::FsRestore,
    Permissao::FabricOffer,
    Permissao::FabricSend,
    Permissao::FabricRemote,
    Permissao::DeviceRegister,
    Permissao::DeviceRevoke,
    Permissao::DeviceSuspend,
    Permissao::DevicePair,
    Permissao::DeviceForget,
    Permissao::FabricStream,
    Permissao::SystemListen,
    Permissao::FabricAccepted,
    Permissao::TimeRead,
];

impl Permissao {
    /// O nome, como aparece na política, na auditoria e no relatório.
    pub const fn nome(self) -> &'static str {
        match self {
            Permissao::AgentRead => "agent.read",
            Permissao::SystemRead => "system.read",
            Permissao::LogRead => "log.read",
            Permissao::UiRead => "ui.read",
            Permissao::UiAct => "ui.act",
            Permissao::FsRead => "fs.read",
            Permissao::FsWrite => "fs.write",
            Permissao::FsRawRead => "fs.raw_read",
            Permissao::FsRawWrite => "fs.raw_write",
            Permissao::ProcessRun => "process.run",
            Permissao::NetSend => "net.send",
            Permissao::NetConnect => "net.connect",
            Permissao::KeyboardRead => "keyboard.read",
            Permissao::DebugTrigger => "debug.trigger",
            Permissao::TerminalAttach => "terminal.attach",
            Permissao::AuditRead => "audit.read",
            Permissao::PolicyRead => "policy.read",
            Permissao::AgentRegister => "agent.register",
            Permissao::AgentRevoke => "agent.revoke",
            Permissao::PolicyAssign => "policy.assign",
            Permissao::PolicyWrite => "policy.write",
            Permissao::PersonRegister => "person.register",
            Permissao::PersonRevoke => "person.revoke",
            Permissao::CredentialRotate => "credential.rotate",
            Permissao::SessionRevoke => "session.revoke",
            Permissao::LeaseRevoke => "lease.revoke",
            Permissao::MessageSend => "message.send",
            Permissao::MessageRead => "message.read",
            Permissao::MessagePurge => "message.purge",
            Permissao::MessagePurgeMailbox => "message.purge_mailbox",
            Permissao::AdminRevoke => "admin.revoke",
            Permissao::SecurityRead => "security.read",
            Permissao::NetObserve => "net.observe",
            Permissao::NetBlock => "net.block",
            Permissao::ProcessIsolate => "process.isolate",
            Permissao::AgentSuspend => "agent.suspend",
            Permissao::CredentialSuspend => "credential.suspend",
            Permissao::RandomRead => "random.read",
            Permissao::TimeSync => "time.sync",
            Permissao::TimeConfirm => "time.confirm",
            Permissao::AuditDeclare => "audit.declare",
            Permissao::KeyCreate => "key.create",
            Permissao::KeyRead => "key.read",
            Permissao::KeySign => "key.sign",
            Permissao::KeyDestroy => "key.destroy",
            Permissao::KeyRevoke => "key.revoke",
            Permissao::ProcessTerminate => "process.terminate",
            Permissao::SystemPower => "system.power",
            Permissao::SystemUpdate => "system.update",
            Permissao::CredentialChangeSelf => "credential.change_self",
            Permissao::FsRestore => "fs.restore",
            Permissao::FabricOffer => "fabric.offer",
            Permissao::FabricSend => "fabric.send",
            Permissao::FabricRemote => "fabric.remote",
            Permissao::DeviceRegister => "device.register",
            Permissao::DeviceRevoke => "device.revoke",
            Permissao::DeviceSuspend => "device.suspend",
            Permissao::DevicePair => "device.pair",
            Permissao::DeviceForget => "device.forget",
            Permissao::FabricStream => "fabric.stream",
            Permissao::SystemListen => "system.listen",
            Permissao::FabricAccepted => "fabric.accepted",
            Permissao::TimeRead => "time.read",
        }
    }

    /// A permissão com este nome.
    pub fn de_nome(nome: &str) -> Option<Permissao> {
        TODAS.iter().copied().find(|p| p.nome() == nome)
    }

    /// Precisa ser listada pelo nome: a inclusão de outro papel não a traz.
    pub const fn sensivel(self) -> bool {
        matches!(
            self,
            Permissao::FsRead
                | Permissao::FsWrite
                | Permissao::FsRawRead
                | Permissao::FsRawWrite
                | Permissao::NetConnect
                | Permissao::KeyboardRead
                | Permissao::DebugTrigger
                | Permissao::TerminalAttach
                | Permissao::PolicyRead
                | Permissao::AgentRegister
                | Permissao::AgentRevoke
                | Permissao::PolicyAssign
                | Permissao::PolicyWrite
                | Permissao::PersonRegister
                | Permissao::PersonRevoke
                | Permissao::CredentialRotate
                | Permissao::SessionRevoke
                | Permissao::LeaseRevoke
                | Permissao::MessageSend
                | Permissao::MessageRead
                | Permissao::MessagePurge
                | Permissao::MessagePurgeMailbox
                | Permissao::AdminRevoke
                | Permissao::SecurityRead
                | Permissao::NetObserve
                | Permissao::NetBlock
                | Permissao::ProcessIsolate
                | Permissao::AgentSuspend
                | Permissao::CredentialSuspend
                | Permissao::TimeSync
                | Permissao::TimeConfirm
                | Permissao::AuditDeclare
                | Permissao::KeyCreate
                | Permissao::KeyRead
                | Permissao::KeySign
                | Permissao::KeyDestroy
                | Permissao::KeyRevoke
                | Permissao::ProcessTerminate
                | Permissao::SystemPower
                | Permissao::SystemUpdate
                | Permissao::CredentialChangeSelf
                | Permissao::FsRestore
                | Permissao::FabricOffer
                | Permissao::FabricSend
                | Permissao::FabricRemote
                | Permissao::DeviceRegister
                | Permissao::DeviceRevoke
                | Permissao::DeviceSuspend
                | Permissao::DevicePair
                | Permissao::DeviceForget
                | Permissao::FabricStream
                | Permissao::SystemListen
                | Permissao::FabricAccepted
        )
    }

    /// Só se exerce por `admin.execute`, com prova.
    pub const fn administrativa(self) -> bool {
        matches!(
            self,
            Permissao::AgentRegister
                | Permissao::AgentRevoke
                | Permissao::PolicyAssign
                | Permissao::PolicyWrite
                | Permissao::PersonRegister
                | Permissao::PersonRevoke
                | Permissao::CredentialRotate
                | Permissao::SessionRevoke
                | Permissao::LeaseRevoke
                | Permissao::MessagePurge
                | Permissao::MessagePurgeMailbox
                | Permissao::AdminRevoke
                | Permissao::TimeConfirm
                | Permissao::KeyRevoke
                | Permissao::DeviceRegister
                | Permissao::DeviceRevoke
        )
    }

    /// O recurso desta permissão é uma chave da identidade de quem pede —
    /// `chave:<nome>` —, e um papel o limita a uma lista enumerada de
    /// nomes. Sem curinga: um nome que não está na lista não é alcançado. O
    /// nome se resolve no espaço da identidade de quem pede, e não diz nada
    /// das chaves de outra.
    pub const fn recurso_e_chave(self) -> bool {
        matches!(
            self,
            Permissao::KeyCreate | Permissao::KeyRead | Permissao::KeySign | Permissao::KeyDestroy
        )
    }

    /// O recurso desta permissão é um caminho, e um papel pode limitá-lo a
    /// alguns prefixos.
    pub const fn recurso_e_caminho(self) -> bool {
        matches!(
            self,
            Permissao::FsRead | Permissao::FsWrite | Permissao::ProcessRun | Permissao::FsRestore
        )
    }

    /// O recurso desta permissão é o papel de um destinatário — `papel:<nome>`
    /// —, resolvido do endereço de uma mensagem. Ver [`Self::recurso_e_papel`].
    pub const fn recurso_e_destino(self) -> bool {
        matches!(self, Permissao::MessageSend)
    }

    /// O recurso desta permissão é um papel — `papel:<nome>` —, e um papel o
    /// limita a uma lista enumerada de papéis. Sem curinga: um papel que não
    /// está na lista não é alcançado. O do destinatário de uma mensagem, e o
    /// de quem uma contenção alcança — o dono do processo, o agente, o
    /// titular da credencial.
    pub const fn recurso_e_papel(self) -> bool {
        matches!(
            self,
            Permissao::MessageSend
                | Permissao::ProcessIsolate
                | Permissao::AgentSuspend
                | Permissao::CredentialSuspend
                | Permissao::ProcessTerminate
        )
    }

    /// O recurso desta permissão é o papel de quem um **alvo** do pedido
    /// alcança — o processo, o agente, a credencial, nomeados pelos
    /// parâmetros —, e não o de um destinatário de mensagem. O gate lê o
    /// alvo do pedido, decide `papel:<papel do alvo>`, e o handler só age
    /// sobre o alvo decidido. As três contenções e o término de um
    /// processo.
    pub const fn alvo_e_papel(self) -> bool {
        self.recurso_e_papel() && !self.recurso_e_destino()
    }

    /// O recurso desta permissão é uma intenção da malha —
    /// `intencao:<nome>` —, e um papel o limita a uma lista enumerada de
    /// intenções. Sem curinga, sem prefixo: `intencao:imagem` não alcança
    /// `intencao:imagem.compartilhar`. Oferecer e mandar: as duas falam da
    /// mesma intenção, e cada papel enumera o seu alcance de cada uma. Ver
    /// [`crate::malha`].
    pub const fn recurso_e_intencao(self) -> bool {
        matches!(
            self,
            Permissao::FabricOffer | Permissao::FabricSend | Permissao::FabricStream
        )
    }

    /// O recurso desta permissão é um dispositivo relacionado —
    /// `dispositivo:<nome>` —, e um papel o limita a uma lista enumerada de
    /// nomes. Sem curinga, sem prefixo. O nome é o local, que quem registra
    /// deu ao dispositivo, e nunca o que o par diz; para `fabric.remote` e
    /// `device.forget`, ele se resolve no espaço da pessoa de quem pede.
    /// Levar uma entrega a outro dispositivo, conter um dispositivo,
    /// desfazer a própria relação com ele e usar o fluxo que ele abriu e
    /// que um processo daqui aceitou (`fabric.accepted`, também resolvido
    /// no espaço da pessoa de quem pede). Ver [`crate::dispositivos`].
    pub const fn recurso_e_dispositivo(self) -> bool {
        matches!(
            self,
            Permissao::FabricRemote
                | Permissao::DeviceSuspend
                | Permissao::DeviceForget
                | Permissao::FabricAccepted
        )
    }

    /// Uma contenção reversível: só restringe, e tem o seu inverso na mesma
    /// permissão.
    pub const fn contencao(self) -> bool {
        matches!(
            self,
            Permissao::ProcessIsolate
                | Permissao::AgentSuspend
                | Permissao::CredentialSuspend
                | Permissao::DeviceSuspend
        )
    }

    /// O recurso desta permissão é um destino de rede —
    /// `tcp:<ipv4>:<porta>` ou `udp:<ipv4>:<porta>` —, e um papel o limita a
    /// uma lista enumerada de destinos, cada um escrito por inteiro, com o
    /// protocolo. Sem curinga, sem faixa: ver [`crate::endereco`]. Conectar,
    /// observar e barrar: as três falam do mesmo destino, e cada papel
    /// enumera o seu alcance de cada uma.
    pub const fn recurso_e_endereco(self) -> bool {
        matches!(
            self,
            Permissao::NetConnect | Permissao::NetObserve | Permissao::NetBlock
        )
    }

    /// Exercê-la muda alguma coisa na máquina — o que a pessoa vê, um
    /// arquivo, um processo, o registro, a caixa de outro —, em vez de só
    /// ler. É o que a barra conta como **agir**: quem a exerceu por último é
    /// o "último" do indicador, e o momento é o "há quanto tempo" do
    /// `agent.list`.
    ///
    /// # Por que pela permissão, e não pelo comando
    ///
    /// Porque a permissão é o que a decisão vê, e a conta é feita no ponto
    /// de decisão: não há comando que mude algo sem passar por uma destas.
    /// E porque o `match` é exaustivo — uma permissão nova não compila sem
    /// alguém dizer de que lado ela fica.
    ///
    /// `message.read` é leitura, e leva junto `message.ack` e
    /// `message.cancel`: confirmar e cancelar mexem só nas mensagens do
    /// próprio titular — a caixa dele, as que ele mandou —, e não no que
    /// outro vê da máquina.
    ///
    /// `time.sync` muda: a evidência entregue pode mover o relógio civil, e
    /// o pedido emitido ocupa a tabela do kernel. `time.confirm` aplica um
    /// salto.
    ///
    /// `audit.declare` não muda: a declaração só acrescenta à auditoria o
    /// registro dela — como toda decisão acrescenta o seu —, e nada que
    /// alguém veja na máquina muda por ela.
    ///
    /// `key.read` é leitura — o que é público da chave. As outras de chave
    /// mudam: criar e destruir mexem na tabela de chaves, anular também, e
    /// assinar é um ato da identidade que sai da máquina com efeito — quem
    /// assinou por último é quem agiu.
    ///
    /// As da malha mudam: oferecer põe um endpoint na tabela, e mandar põe
    /// uma entrega na fila de outro programa — o que ele vê muda. Levar a
    /// outro dispositivo também, e as de dispositivo mexem no registro ou
    /// na contenção.
    pub const fn muda_estado(self) -> bool {
        match self {
            Permissao::AgentRead
            | Permissao::SystemRead
            | Permissao::LogRead
            | Permissao::UiRead
            | Permissao::FsRead
            | Permissao::FsRawRead
            | Permissao::KeyboardRead
            | Permissao::AuditRead
            | Permissao::PolicyRead
            | Permissao::MessageRead
            | Permissao::SecurityRead
            | Permissao::NetObserve
            | Permissao::RandomRead
            | Permissao::AuditDeclare
            | Permissao::KeyRead
            | Permissao::TimeRead => false,
            Permissao::UiAct
            | Permissao::FsWrite
            | Permissao::FsRawWrite
            | Permissao::ProcessRun
            | Permissao::NetSend
            | Permissao::NetConnect
            | Permissao::DebugTrigger
            | Permissao::TerminalAttach
            | Permissao::AgentRegister
            | Permissao::AgentRevoke
            | Permissao::PolicyAssign
            | Permissao::PolicyWrite
            | Permissao::PersonRegister
            | Permissao::PersonRevoke
            | Permissao::CredentialRotate
            | Permissao::SessionRevoke
            | Permissao::LeaseRevoke
            | Permissao::MessageSend
            | Permissao::MessagePurge
            | Permissao::MessagePurgeMailbox
            | Permissao::AdminRevoke
            | Permissao::NetBlock
            | Permissao::ProcessIsolate
            | Permissao::AgentSuspend
            | Permissao::CredentialSuspend
            | Permissao::TimeSync
            | Permissao::TimeConfirm
            | Permissao::KeyCreate
            | Permissao::KeySign
            | Permissao::KeyDestroy
            | Permissao::KeyRevoke
            | Permissao::ProcessTerminate
            | Permissao::SystemPower
            | Permissao::SystemUpdate
            | Permissao::CredentialChangeSelf
            | Permissao::FsRestore
            | Permissao::FabricOffer
            | Permissao::FabricSend
            | Permissao::FabricRemote
            | Permissao::DeviceRegister
            | Permissao::DeviceRevoke
            | Permissao::DeviceSuspend
            | Permissao::DevicePair
            | Permissao::DeviceForget
            | Permissao::FabricStream
            | Permissao::SystemListen
            | Permissao::FabricAccepted => true,
        }
    }

    /// O papel limita o recurso desta permissão por uma linha `recurso`: de
    /// caminho, de destinatário, de destino de rede, de chave, de intenção
    /// ou de dispositivo. A linha é obrigatória para quem a tem.
    pub const fn tem_alcance(self) -> bool {
        self.recurso_e_caminho()
            || self.recurso_e_papel()
            || self.recurso_e_endereco()
            || self.recurso_e_chave()
            || self.recurso_e_intencao()
            || self.recurso_e_dispositivo()
    }
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn as_que_mudam_o_estado() {
        // As de leitura, pelo nome: tudo o mais muda alguma coisa.
        let leituras = [
            "agent.read",
            "system.read",
            "log.read",
            "ui.read",
            "fs.read",
            "fs.raw_read",
            "keyboard.read",
            "audit.read",
            "policy.read",
            "message.read",
            "security.read",
            "net.observe",
            // O gerador anda, mas nada que alguém veja muda.
            "random.read",
            // Só o registro da declaração, como o de toda decisão.
            "audit.declare",
            // O que é público da chave.
            "key.read",
            // O relógio, e o temporizador do próprio processo, que só avisa
            // o canal dele.
            "time.read",
        ];
        for p in TODAS {
            assert_eq!(
                p.muda_estado(),
                !leituras.contains(&p.nome()),
                "{} do lado errado",
                p.nome()
            );
        }
        // Toda administrativa muda: a prova não é pedida para ler.
        for p in TODAS.into_iter().filter(|p| p.administrativa()) {
            assert!(p.muda_estado(), "{}", p.nome());
        }
    }

    #[test]
    fn nomes_vao_e_voltam() {
        for p in TODAS {
            assert_eq!(Permissao::de_nome(p.nome()), Some(p));
        }
        assert_eq!(Permissao::de_nome("fs.raed"), None);
        assert_eq!(Permissao::de_nome("*"), None);
    }

    /// As que o pedido nomeou como sensíveis são sensíveis.
    #[test]
    fn as_sensiveis_do_pedido() {
        for nome in [
            "fs.read",
            "fs.write",
            "fs.raw_read",
            "fs.raw_write",
            "fs.restore",
            "debug.trigger",
            "terminal.attach",
            "system.listen",
            "agent.register",
            "agent.revoke",
            "policy.read",
            "policy.write",
        ] {
            assert!(Permissao::de_nome(nome).unwrap().sensivel(), "{nome}");
        }
    }

    /// As operações sobre pessoas só se exercem com prova, e o papel que as
    /// tem as escreve pelo nome.
    #[test]
    fn as_de_pessoa_sao_administrativas() {
        for nome in [
            "person.register",
            "person.revoke",
            "credential.rotate",
            "session.revoke",
            "lease.revoke",
        ] {
            let p = Permissao::de_nome(nome).unwrap();
            assert!(p.administrativa() && p.sensivel(), "{nome}");
        }
    }

    /// As de mensagem não atravessam a inclusão: cada papel que manda ou lê
    /// as escreve pelo nome. Tirar mensagem de outro é administrativo; mandar
    /// e ler, não. E só mandar tem o papel do destinatário como recurso.
    #[test]
    fn as_de_mensagem() {
        let (manda, le, purga) = (
            Permissao::MessageSend,
            Permissao::MessageRead,
            Permissao::MessagePurge,
        );
        assert!(manda.sensivel() && le.sensivel() && purga.sensivel());
        assert!(!manda.administrativa() && !le.administrativa() && purga.administrativa());
        assert!(manda.recurso_e_destino() && !manda.recurso_e_caminho());
        assert!(!le.recurso_e_destino() && !purga.recurso_e_destino());
        assert!(TODAS.iter().filter(|p| p.recurso_e_destino()).count() == 1);
    }

    /// As contenções reversíveis: sensíveis, nenhuma administrativa — o
    /// tecido as exerce pelo gate, sem prova, quando o papel dele as tem —,
    /// todas mudam o estado. O recurso das três de antes é o papel do alvo;
    /// o da suspensão de um dispositivo, o dispositivo.
    #[test]
    fn as_contencoes() {
        let nomes: alloc::vec::Vec<_> = TODAS
            .iter()
            .filter(|p| p.contencao())
            .map(|p| p.nome())
            .collect();
        assert_eq!(
            nomes,
            [
                "process.isolate",
                "agent.suspend",
                "credential.suspend",
                "device.suspend"
            ]
        );
        for p in TODAS.into_iter().filter(|p| p.contencao()) {
            assert!(
                p.sensivel() && !p.administrativa() && p.muda_estado(),
                "{}",
                p.nome()
            );
            assert_eq!(
                p.recurso_e_papel(),
                p != Permissao::DeviceSuspend,
                "{}",
                p.nome()
            );
            assert_eq!(p.recurso_e_dispositivo(), p == Permissao::DeviceSuspend);
            assert!(p.tem_alcance() && !p.recurso_e_destino());
            assert!(!p.recurso_e_caminho() && !p.recurso_e_endereco());
        }
        // O papel como recurso: o destinatário de uma mensagem, as três e
        // o término de um processo.
        assert_eq!(TODAS.iter().filter(|p| p.recurso_e_papel()).count(), 5);
    }

    /// Encerrar um processo: sensível, não administrativa — quem a tem a
    /// exerce pelo gate —, muda o estado, e o recurso é o papel de quem
    /// responde pelo processo, como o do isolamento. Mas não é uma
    /// contenção: não tem inverso, e ter uma não dá a outra.
    #[test]
    fn encerrar_um_processo() {
        let t = Permissao::de_nome("process.terminate").unwrap();
        assert_eq!(t, Permissao::ProcessTerminate);
        assert!(t.sensivel() && !t.administrativa() && t.muda_estado());
        assert!(t.recurso_e_papel() && t.alvo_e_papel() && t.tem_alcance());
        assert!(!t.contencao() && !t.recurso_e_destino());
        assert!(!t.recurso_e_caminho() && !t.recurso_e_endereco() && !t.recurso_e_chave());
        // No fim da lista: a posição é o bit do manifesto, e as de antes
        // não mudam de lugar.
        assert_eq!(TODAS[46], t);
        // O alvo do pedido como recurso: as três contenções e esta — o
        // destinatário de uma mensagem é outra coisa.
        let alvos: alloc::vec::Vec<_> = TODAS
            .iter()
            .filter(|p| p.alvo_e_papel())
            .map(|p| p.nome())
            .collect();
        assert_eq!(
            alvos,
            [
                "process.isolate",
                "agent.suspend",
                "credential.suspend",
                "process.terminate"
            ]
        );
    }

    /// Reiniciar e desligar: sensível, não administrativa — o sistema a
    /// exerce pelo gate —, muda o estado, e sem recurso nenhum. Depois do
    /// término de um processo.
    #[test]
    fn reiniciar_e_desligar() {
        let e = Permissao::de_nome("system.power").unwrap();
        assert_eq!(e, Permissao::SystemPower);
        assert!(e.sensivel() && !e.administrativa() && e.muda_estado());
        assert!(!e.tem_alcance() && !e.alvo_e_papel() && !e.contencao());
        assert_eq!(TODAS[47], e);
    }

    /// A atualização: como o `system.power` — sensível, não
    /// administrativa, muda o estado, sem recurso —, depois dele: a
    /// posição é o bit do manifesto, e as que já existiam não se movem.
    #[test]
    fn atualizar() {
        let e = Permissao::de_nome("system.update").unwrap();
        assert_eq!(e, Permissao::SystemUpdate);
        assert!(e.sensivel() && !e.administrativa() && e.muda_estado());
        assert!(!e.tem_alcance() && !e.alvo_e_papel() && !e.contencao());
        assert_eq!(TODAS[48], e);
    }

    /// Trocar a própria senha: sensível — cada papel que a tem a escreve —,
    /// **não** administrativa — a pessoa a exerce pelo gate, sem prova de
    /// administrador —, muda o estado, e sem recurso nenhum: o alvo é a
    /// credencial da dona da sessão, e não algo que o papel enumere. Não é
    /// a de trocar a de outro, que continua administrativa. E no fim da
    /// lista: as de antes não mudam de bit.
    #[test]
    fn trocar_a_propria_senha() {
        let p = Permissao::de_nome("credential.change_self").unwrap();
        assert_eq!(p, Permissao::CredentialChangeSelf);
        assert!(p.sensivel() && !p.administrativa() && p.muda_estado());
        assert!(!p.tem_alcance() && !p.alvo_e_papel() && !p.contencao());
        assert!(!p.recurso_e_caminho() && !p.recurso_e_endereco() && !p.recurso_e_chave());
        assert!(!p.recurso_e_destino() && !p.recurso_e_papel());
        let de_outro = Permissao::CredentialRotate;
        assert_ne!(p, de_outro);
        assert!(de_outro.administrativa());
        assert_eq!(TODAS[49], p);
        assert_eq!(Permissao::CredentialChangeSelf as usize, 49);
        for (i, p) in TODAS.into_iter().enumerate() {
            assert_eq!(p as usize, i, "{}", p.nome());
        }
        assert_eq!(Permissao::de_nome("credential.*"), None);
        assert_eq!(Permissao::de_nome("credential.change"), None);
        assert_eq!(Permissao::de_nome("credential.change_other"), None);
    }

    /// Restaurar: sensível — cada papel que a tem a escreve —, **não**
    /// administrativa — quem a tem a exerce pelo gate —, muda o estado, e o
    /// caminho como recurso, com o alcance enumerado, como o de `fs.write`.
    /// Uma permissão própria, e não a de escrever: quem escreve um arquivo
    /// não troca uma subárvore inteira por uma cópia por isso. A cópia não
    /// tem permissão própria: é uma leitura. No fim da lista: as de antes não
    /// mudam de bit.
    #[test]
    fn restaurar() {
        let r = Permissao::de_nome("fs.restore").unwrap();
        assert_eq!(r, Permissao::FsRestore);
        assert_ne!(r, Permissao::FsWrite);
        assert!(r.sensivel() && !r.administrativa() && r.muda_estado());
        assert!(r.recurso_e_caminho() && r.tem_alcance());
        assert!(!r.recurso_e_endereco() && !r.recurso_e_papel() && !r.recurso_e_chave());
        assert!(!r.recurso_e_destino() && !r.contencao() && !r.alvo_e_papel());
        assert!(!r.recurso_e_intencao());
        assert_eq!(TODAS[50], r);
        assert_eq!(Permissao::FsRestore as usize, 50);
        for (i, p) in TODAS.into_iter().enumerate() {
            assert_eq!(p as usize, i, "{}", p.nome());
        }
        let de_caminho: alloc::vec::Vec<_> = TODAS
            .iter()
            .filter(|p| p.recurso_e_caminho())
            .map(|p| p.nome())
            .collect();
        assert_eq!(
            de_caminho,
            ["fs.read", "fs.write", "process.run", "fs.restore"]
        );
        assert_eq!(Permissao::de_nome("fs.backup"), None);
        assert_eq!(Permissao::de_nome("fs.*"), None);
        assert_eq!(Permissao::de_nome("fs"), None);
    }

    /// A malha: oferecer e mandar, sensíveis — cada papel que as tem as
    /// escreve —, **não** administrativas — um programa as exerce pelo
    /// gate —, mudam o estado, e a intenção como recurso, com o alcance
    /// enumerado. Só elas têm a intenção como recurso, e nenhuma tem outro
    /// tipo de alcance. No fim da lista: as de antes não mudam de bit.
    #[test]
    fn malha() {
        let oferecer = Permissao::de_nome("fabric.offer").unwrap();
        let mandar = Permissao::de_nome("fabric.send").unwrap();
        assert_eq!(oferecer, Permissao::FabricOffer);
        assert_eq!(mandar, Permissao::FabricSend);
        for p in [oferecer, mandar] {
            assert!(p.sensivel() && !p.administrativa() && p.muda_estado());
            assert!(p.recurso_e_intencao() && p.tem_alcance());
            assert!(!p.recurso_e_caminho() && !p.recurso_e_endereco() && !p.recurso_e_chave());
            assert!(!p.recurso_e_destino() && !p.recurso_e_papel() && !p.alvo_e_papel());
            assert!(!p.contencao());
        }
        assert_eq!(TODAS[51], oferecer);
        assert_eq!(TODAS[52], mandar);
        for (i, p) in TODAS.into_iter().enumerate() {
            assert_eq!(p as usize, i, "{}", p.nome());
        }
        let de_intencao: alloc::vec::Vec<_> = TODAS
            .iter()
            .filter(|p| p.recurso_e_intencao())
            .map(|p| p.nome())
            .collect();
        assert_eq!(
            de_intencao,
            ["fabric.offer", "fabric.send", "fabric.stream"]
        );
        assert_eq!(Permissao::de_nome("fabric.*"), None);
        assert_eq!(Permissao::de_nome("fabric"), None);
        assert_eq!(Permissao::de_nome("fabric.recv"), None);
    }

    /// Os dispositivos: as seis no fim da lista — as de antes não mudam de
    /// bit —, todas sensíveis e todas mudam o estado. Registrar e revogar
    /// só com prova; levar a outro dispositivo, suspender e esquecer a
    /// própria relação, pelo gate, com o dispositivo como recurso
    /// enumerado; parear, pelo gate, sem recurso. Nenhuma tem outro tipo de
    /// alcance, e nenhum nome com curinga ou prefixo existe.
    #[test]
    fn dispositivos() {
        let nomes: alloc::vec::Vec<_> = TODAS[53..59].iter().map(|p| p.nome()).collect();
        assert_eq!(
            nomes,
            [
                "fabric.remote",
                "device.register",
                "device.revoke",
                "device.suspend",
                "device.pair",
                "device.forget"
            ]
        );
        assert_eq!(TODAS[58], Permissao::DeviceForget);
        for (i, p) in TODAS.into_iter().enumerate() {
            assert_eq!(p as usize, i, "{}", p.nome());
        }
        for p in &TODAS[53..59] {
            assert!(p.sensivel() && p.muda_estado(), "{}", p.nome());
            assert!(!p.recurso_e_caminho() && !p.recurso_e_endereco() && !p.recurso_e_chave());
            assert!(
                !p.recurso_e_intencao() && !p.recurso_e_destino(),
                "{}",
                p.nome()
            );
        }
        let remoto = Permissao::FabricRemote;
        assert!(!remoto.administrativa() && remoto.recurso_e_dispositivo() && remoto.tem_alcance());
        assert!(!remoto.contencao() && !remoto.recurso_e_papel());
        for p in [Permissao::DeviceRegister, Permissao::DeviceRevoke] {
            assert!(p.administrativa() && !p.tem_alcance() && !p.contencao());
        }
        let suspender = Permissao::DeviceSuspend;
        assert!(!suspender.administrativa() && suspender.contencao());
        assert!(suspender.recurso_e_dispositivo() && !suspender.alvo_e_papel());
        // Parear: a Pessoa, pelo gate, sem prova de administrador e sem
        // recurso; não é contenção.
        let parear = Permissao::DevicePair;
        assert!(!parear.administrativa() && !parear.tem_alcance() && !parear.contencao());
        // Esquecer: a Pessoa, pelo gate, com o dispositivo como recurso;
        // não é contenção — não tem inverso — nem alcança papel.
        let esquecer = Permissao::DeviceForget;
        assert!(!esquecer.administrativa() && esquecer.recurso_e_dispositivo());
        assert!(esquecer.tem_alcance() && !esquecer.contencao() && !esquecer.recurso_e_papel());
        let de_dispositivo: alloc::vec::Vec<_> = TODAS
            .iter()
            .filter(|p| p.recurso_e_dispositivo())
            .map(|p| p.nome())
            .collect();
        assert_eq!(
            de_dispositivo,
            [
                "fabric.remote",
                "device.suspend",
                "device.forget",
                "fabric.accepted"
            ]
        );
        for curinga in [
            "device.*",
            "device",
            "remote.*",
            "fabric.*",
            "device.pairing",
            "device.unpair",
            "device.resume",
            "remote.send",
        ] {
            assert_eq!(Permissao::de_nome(curinga), None, "{curinga}");
        }
    }

    /// O fluxo: abrir, aceitar, escrever e ler, a sexagésima — as de antes
    /// não mudam de bit. Sensível, **não**
    /// administrativa, muda o estado, e a intenção como recurso, com o
    /// alcance enumerado, como as outras duas da malha. Nenhum outro tipo
    /// de alcance, e não é contenção.
    #[test]
    fn fluxo() {
        let fluxo = Permissao::de_nome("fabric.stream").unwrap();
        assert_eq!(fluxo, Permissao::FabricStream);
        assert_eq!(TODAS[59], fluxo);
        for (i, p) in TODAS.into_iter().enumerate() {
            assert_eq!(p as usize, i, "{}", p.nome());
        }
        assert!(fluxo.sensivel() && !fluxo.administrativa() && fluxo.muda_estado());
        assert!(fluxo.recurso_e_intencao() && fluxo.tem_alcance());
        assert!(!fluxo.recurso_e_caminho() && !fluxo.recurso_e_endereco());
        assert!(!fluxo.recurso_e_chave() && !fluxo.recurso_e_dispositivo());
        assert!(!fluxo.recurso_e_destino() && !fluxo.recurso_e_papel());
        assert!(!fluxo.contencao());
        assert_eq!(Permissao::de_nome("fabric.streams"), None);
        assert_eq!(Permissao::de_nome("stream.open"), None);
    }

    /// Os nomes do sistema: escutar `terminal` e `janelas`, a sexagésima
    /// primeira — as de antes não mudam de bit. Sensível,
    /// **não** administrativa, muda o estado — quem escuta recebe o que a
    /// Pessoa pede ao Terminal e ao servidor —, e sem alcance: o recurso
    /// gravado é o nome, e a política diz quem escuta os dois.
    #[test]
    fn os_nomes_do_sistema() {
        let escutar = Permissao::de_nome("system.listen").unwrap();
        assert_eq!(escutar, Permissao::SystemListen);
        assert_eq!(TODAS[60], escutar);
        assert!(escutar.sensivel() && !escutar.administrativa() && escutar.muda_estado());
        assert!(!escutar.tem_alcance() && !escutar.contencao());
        for curinga in ["system.*", "system.listen.*", "terminal.listen", "ui.serve"] {
            assert_eq!(Permissao::de_nome(curinga), None, "{curinga}");
        }
    }

    /// Usar o fluxo que outro Duke abriu e que o processo daqui aceitou (a
    /// HO-I1, a (a)): a sexagésima segunda, no fim da lista — as de antes
    /// não mudam de bit. Sensível, **não** administrativa, muda o estado, e
    /// o dispositivo como recurso, com o alcance enumerado, como o de
    /// `fabric.remote` — e é outra permissão: nenhuma das duas é a outra, e
    /// nenhum nome com curinga ou prefixo alcança as duas.
    #[test]
    fn o_fluxo_aceito() {
        let aceito = Permissao::de_nome("fabric.accepted").unwrap();
        assert_eq!(aceito, Permissao::FabricAccepted);
        assert_eq!(TODAS[61], aceito);
        for (i, p) in TODAS.into_iter().enumerate() {
            assert_eq!(p as usize, i, "{}", p.nome());
        }
        assert_ne!(aceito, Permissao::FabricRemote);
        assert!(aceito.sensivel() && !aceito.administrativa() && aceito.muda_estado());
        assert!(aceito.recurso_e_dispositivo() && aceito.tem_alcance());
        assert!(!aceito.recurso_e_caminho() && !aceito.recurso_e_endereco());
        assert!(!aceito.recurso_e_chave() && !aceito.recurso_e_intencao());
        assert!(!aceito.recurso_e_destino() && !aceito.recurso_e_papel());
        assert!(!aceito.contencao() && !aceito.alvo_e_papel());
        for curinga in [
            "fabric.*",
            "fabric.accept",
            "fabric.accepted.*",
            "fabric.remote.*",
            "fabric.remote.accepted",
            "fabric.remote_accepted",
            "stream.accept",
        ] {
            assert_eq!(Permissao::de_nome(curinga), None, "{curinga}");
        }
    }

    /// Conectar é sensível — não vem por inclusão: cada papel que disca
    /// escreve a permissão e os destinos —, não é administrativa, muda o
    /// estado, e é a única com o destino de rede como recurso.
    #[test]
    fn conectar() {
        let c = Permissao::de_nome("net.connect").unwrap();
        assert_eq!(c, Permissao::NetConnect);
        assert!(c.sensivel() && !c.administrativa() && c.muda_estado());
        assert!(c.recurso_e_endereco() && c.tem_alcance());
        assert!(!c.recurso_e_caminho() && !c.recurso_e_destino());
        // O `net.send` de antes continua o que era: sem alcance.
        assert!(!Permissao::NetSend.tem_alcance());
    }

    /// As três do destino de rede: conectar, observar e barrar. Todas
    /// sensíveis — cada papel as escreve, com os destinos —, nenhuma
    /// administrativa: o tecido de segurança as exerce pelo gate, sem
    /// prova. Só barrar muda o estado; observar é leitura, e ler o que o
    /// tecido viu também.
    #[test]
    fn as_do_destino_de_rede() {
        let destino: alloc::vec::Vec<_> = TODAS
            .iter()
            .filter(|p| p.recurso_e_endereco())
            .map(|p| p.nome())
            .collect();
        assert_eq!(destino, ["net.connect", "net.observe", "net.block"]);
        for nome in ["net.observe", "net.block", "security.read"] {
            let p = Permissao::de_nome(nome).unwrap();
            assert!(p.sensivel() && !p.administrativa(), "{nome}");
        }
        assert!(Permissao::NetBlock.muda_estado());
        assert!(!Permissao::NetObserve.muda_estado());
        assert!(!Permissao::SecurityRead.muda_estado() && !Permissao::SecurityRead.tem_alcance());
    }

    /// Esvaziar uma caixa é uma permissão própria, com nome próprio:
    /// administrativa, sensível — não vem por inclusão —, e muda o estado.
    #[test]
    fn esvaziar_a_caixa_e_outra_permissao() {
        let caixa = Permissao::de_nome("message.purge_mailbox").unwrap();
        assert_eq!(caixa, Permissao::MessagePurgeMailbox);
        assert_ne!(caixa, Permissao::MessagePurge);
        assert!(caixa.administrativa() && caixa.sensivel() && caixa.muda_estado());
        assert!(!caixa.tem_alcance());
    }

    /// Revogar um administrador é administrativo e sensível: só com quórum,
    /// e o papel que a tem a escreve.
    #[test]
    fn revogar_administrador() {
        let p = Permissao::de_nome("admin.revoke").unwrap();
        assert_eq!(p, Permissao::AdminRevoke);
        assert!(p.administrativa() && p.sensivel() && p.muda_estado() && !p.tem_alcance());
    }

    /// As do tempo. `time.sync` é sensível — não vem pela inclusão de outro
    /// papel: quem apresenta evidência de hora o escreve — e não é
    /// administrativa: o serviço de hora a exerce pelo gate, sem prova.
    /// `time.confirm` é administrativa e sensível: só com prova. As duas
    /// mudam o estado e nenhuma tem alcance próprio — as fontes são
    /// destinos de `net.connect`. E entram no fim: a posição é o bit do
    /// manifesto, e as de antes não mudam de bit.
    #[test]
    fn as_do_tempo() {
        let (sync, confirm) = (
            Permissao::de_nome("time.sync").unwrap(),
            Permissao::de_nome("time.confirm").unwrap(),
        );
        assert_eq!(
            (sync, confirm),
            (Permissao::TimeSync, Permissao::TimeConfirm)
        );
        assert!(sync.sensivel() && !sync.administrativa() && sync.muda_estado());
        assert!(confirm.sensivel() && confirm.administrativa() && confirm.muda_estado());
        for p in [sync, confirm] {
            assert!(!p.tem_alcance(), "{}", p.nome());
            assert!(!p.recurso_e_caminho() && !p.recurso_e_endereco() && !p.recurso_e_papel());
            assert!(!p.recurso_e_destino() && !p.contencao());
        }
        assert_eq!(TODAS[38], Permissao::TimeSync);
        assert_eq!(TODAS[39], Permissao::TimeConfirm);
        assert_eq!(TODAS[37], Permissao::RandomRead);
        assert_eq!(Permissao::de_nome("time.*"), None);
        assert_eq!(Permissao::de_nome("time"), None);
    }

    /// Declarar é sensível — o papel que declara a escreve —, não é
    /// administrativa — um programa a exerce pelo gate, com o manifesto —,
    /// não muda o estado e não tem alcance: o que se declara não é recurso
    /// de política. E entra no fim: as de antes não mudam de bit.
    #[test]
    fn declarar() {
        let p = Permissao::de_nome("audit.declare").unwrap();
        assert_eq!(p, Permissao::AuditDeclare);
        assert!(p.sensivel() && !p.administrativa() && !p.muda_estado());
        assert!(!p.tem_alcance() && !p.contencao());
        assert!(!p.recurso_e_caminho() && !p.recurso_e_endereco() && !p.recurso_e_papel());
        assert!(!p.recurso_e_destino());
        assert_eq!(TODAS[40], Permissao::AuditDeclare);
        assert_eq!(TODAS[39], Permissao::TimeConfirm);
        assert_eq!(Permissao::AuditDeclare as usize, 40);
        // A posição na lista é o número da variante: o bit do manifesto.
        for (i, p) in TODAS.into_iter().enumerate() {
            assert_eq!(p as usize, i, "{}", p.nome());
        }
        assert_eq!(Permissao::de_nome("audit.*"), None);
        assert_eq!(Permissao::de_nome("audit"), None);
    }

    /// As de chave: todas sensíveis — nenhuma vem pela inclusão de outro
    /// papel —; só anular é administrativa; criar, ler, assinar e destruir
    /// têm a chave como recurso, com alcance obrigatório; só ler não muda
    /// o estado. E entram no fim, nas posições 41 a 45: as de antes não
    /// mudam de bit.
    #[test]
    fn as_de_chave() {
        let nomes: alloc::vec::Vec<_> = TODAS
            .iter()
            .filter(|p| p.nome().starts_with("key."))
            .map(|p| p.nome())
            .collect();
        assert_eq!(
            nomes,
            [
                "key.create",
                "key.read",
                "key.sign",
                "key.destroy",
                "key.revoke"
            ]
        );
        for p in TODAS.into_iter().filter(|p| p.nome().starts_with("key.")) {
            assert!(p.sensivel(), "{}", p.nome());
            assert_eq!(
                p.administrativa(),
                p == Permissao::KeyRevoke,
                "{}",
                p.nome()
            );
            assert_eq!(
                p.recurso_e_chave(),
                p != Permissao::KeyRevoke,
                "{}",
                p.nome()
            );
            assert_eq!(p.tem_alcance(), p.recurso_e_chave(), "{}", p.nome());
            assert_eq!(p.muda_estado(), p != Permissao::KeyRead, "{}", p.nome());
            assert!(!p.recurso_e_caminho() && !p.recurso_e_endereco() && !p.recurso_e_papel());
            assert!(!p.recurso_e_destino() && !p.contencao());
        }
        // Só as quatro têm a chave como recurso.
        assert_eq!(TODAS.iter().filter(|p| p.recurso_e_chave()).count(), 4);
        assert_eq!(TODAS[40], Permissao::AuditDeclare);
        assert_eq!(TODAS[41], Permissao::KeyCreate);
        assert_eq!(TODAS[45], Permissao::KeyRevoke);
        assert_eq!(Permissao::KeyRevoke as usize, 45);
        for (i, p) in TODAS.into_iter().enumerate() {
            assert_eq!(p as usize, i, "{}", p.nome());
        }
        assert_eq!(Permissao::de_nome("key.*"), None);
        assert_eq!(Permissao::de_nome("key"), None);
        assert_eq!(Permissao::de_nome("key.export"), None);
        assert_eq!(Permissao::de_nome("key.import"), None);
    }

    /// O relógio dos prazos (a HO-RELOGIO, a (r2), e a HO-D1, a (t1)): a
    /// sexagésima terceira, no fim da lista — as de antes não mudam de bit.
    /// Não sensível, como `system.read`, não administrativa, não muda o
    /// estado e sem alcance; e é outra permissão: nenhuma das duas é a
    /// outra, e nenhum nome com curinga ou prefixo a alcança.
    #[test]
    fn o_relogio_dos_prazos() {
        let relogio = Permissao::de_nome("time.read").unwrap();
        assert_eq!(relogio, Permissao::TimeRead);
        assert_eq!(TODAS.len(), 63);
        assert_eq!(TODAS[62], relogio);
        assert_eq!(TODAS.last(), Some(&relogio));
        for (i, p) in TODAS.into_iter().enumerate() {
            assert_eq!(p as usize, i, "{}", p.nome());
        }
        assert_ne!(relogio, Permissao::SystemRead);
        assert!(!relogio.sensivel() && !relogio.administrativa() && !relogio.muda_estado());
        assert!(!relogio.tem_alcance() && !relogio.contencao() && !relogio.alvo_e_papel());
        for curinga in [
            "time.*",
            "time",
            "time.read.*",
            "time.wake",
            "system.uptime",
            "system.read.time",
            "clock.read",
        ] {
            assert_eq!(Permissao::de_nome(curinga), None, "{curinga}");
        }
    }
}
