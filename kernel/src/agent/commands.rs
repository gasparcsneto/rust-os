//! Os comandos que o kernel expõe ao agente.
//!
//! A superfície do sistema, para o agente e para quem digita no console — o
//! interpretador despacha por esta mesma tabela. Cada entrada de
//! [`COMANDOS`] é simultaneamente a implementação e a documentação formal do
//! comando — ver [`super::registry`].
//!
//! Nenhum comando aqui sabe em que arquitetura está rodando: todos consultam
//! [`crate::machine`] e [`crate::arch`], que os backends preencheram no boot.
//! É isso que faz a mesma resposta JSON sair de um x86 e de um ARM.
//!
//! Convenção de nomes: `<subsistema>.<ação>`. O agrupamento por prefixo deixa
//! a listagem de `agent.describe` legível, e um agente que descobre `fs.list`
//! já sabe onde procurar `fs.read`.

use core::fmt;

use super::json::{Json, JsonWriter};
use super::registry::{Acesso, Command, Formato, Mais, ParamSpec, Plano, TipoParam};
use politica::Permissao;

/// A tabela de comandos do kernel.
pub static COMANDOS: &[Command] = &[
    Command {
        nome: "agent.ping",
        resumo: "Verifica se o canal do agente esta vivo e responsivo.",
        params: &[],
        acesso: Acesso::Exige(Permissao::AgentRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: ping,
    },
    Command {
        nome: "agent.session",
        resumo: "A sessao deste pedido: o numero que o kernel deu ao canal por onde ele \
                 chegou, e o transporte. E o numero que o log registra como quem agiu.",
        params: &[],
        acesso: Acesso::Exige(Permissao::AgentRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: agent_session,
    },
    Command {
        nome: "agent.sessions",
        resumo: "As sessoes do canal do agente: a serial, cada porta do console virtio e \
                 cada vaga do canal por TCP, com o nome ou o par, se ha um agente \
                 conectado, quantas conexoes ja houve e os bytes perdidos na entrada e na \
                 saida.",
        params: &[],
        acesso: Acesso::Exige(Permissao::AgentRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: agent_sessions,
    },
    Command {
        nome: "agent.list",
        resumo: "Os agentes conectados agora, para os agentes se verem: a sessao, o nome, \
                 o papel, ha quanto tempo esta conectado, quantos arrendamentos tem, o \
                 ultimo comando que passou pela decisao e a ultima acao (um comando que \
                 muda o estado), cada um com ha quanto tempo. E quem agiu por ultimo na \
                 maquina, e o texto que a barra mostra. Nunca os parametros de ninguem.",
        params: &[],
        acesso: Acesso::Exige(Permissao::AgentRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: agent_list,
    },
    Command {
        nome: "agent.registry",
        resumo: "Quem pode entrar pelas portas: a chave publica do Duke e cada agente \
                 registrado, com o nome, a chave e de onde veio (a imagem, ou um registro \
                 administrativo, gravado no journal).",
        params: &[],
        acesso: Acesso::Exige(Permissao::AgentRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: agent_registry,
    },
    Command {
        nome: "device.registry",
        resumo: "Os dispositivos relacionados: cada outro Duke, pela chave dele, com o nome local, se esta suspenso, e as relacoes dele com as pessoas desta maquina (o identificador, a pessoa, o papel e o endereco). E as chaves com lapide, pela impressao. Nenhuma relacao da nada sozinha: o que chega de um dispositivo e decidido pelo papel da pessoa, pelo da relacao e pelo teto `remoto`.",
        params: &[],
        acesso: Acesso::Exige(Permissao::AgentRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: device_registry,
    },
    Command {
        nome: "person.registry",
        resumo: "Quem pode entrar pelos consoles: cada pessoa registrada, com o \
                 identificador, o nome, o papel, o estado (ativa ou revogada, que fica no \
                 registro) e as sessoes abertas, com o console de cada uma. Sem credencial.",
        params: &[],
        acesso: Acesso::Exige(Permissao::AgentRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: person_registry,
    },
    Command {
        nome: "admin.challenge",
        resumo: "Um desafio para uma operacao administrativa nesta sessao: numero, nonce e \
                 chave efemera. Vale uma tentativa, por pouco tempo; pedir outro descarta \
                 o anterior. Com `for`, um desafio de quorum para aquela operacao, com a \
                 versao da politica, M e N.",
        params: &[ParamSpec {
            nome: "for",
            tipo: TipoParam::Texto,
            obrigatorio: false,
            descricao: "A operacao de quorum para que o desafio e pedido: admin.revoke",
        }],
        acesso: Acesso::PorProva,
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: admin_challenge,
    },
    Command {
        nome: "admin.execute",
        resumo: "Executa uma operacao administrativa com a prova de um administrador sobre \
                 o desafio, a sessao, o comando e o texto exato dos parametros, ate 1024 \
                 bytes. As operacoes e o limite estao em agent.registry.",
        params: &[
            ParamSpec {
                nome: "challenge",
                tipo: TipoParam::Inteiro,
                obrigatorio: true,
                descricao: "O numero do desafio, de admin.challenge",
            },
            ParamSpec {
                nome: "command",
                tipo: TipoParam::Texto,
                obrigatorio: true,
                descricao: "A operacao administrativa",
            },
            ParamSpec {
                nome: "params",
                tipo: TipoParam::Texto,
                obrigatorio: true,
                descricao: "Os parametros da operacao, como texto JSON: o texto exato coberto pela prova",
            },
            ParamSpec {
                nome: "admin",
                tipo: TipoParam::Texto,
                obrigatorio: false,
                descricao: "A chave publica do administrador, em hex",
            },
            ParamSpec {
                nome: "proof",
                tipo: TipoParam::Texto,
                obrigatorio: false,
                descricao: "A prova, em hex",
            },
            ParamSpec {
                nome: "signatures",
                tipo: TipoParam::Texto,
                obrigatorio: false,
                descricao: "Numa operacao de quorum, no lugar de admin e proof: \
                            `chave:prova,chave:prova`, em hex, uma por credencial",
            },
        ],
        acesso: Acesso::PorProva,
        recurso: Some("command"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: admin_execute,
    },
    Command {
        nome: "agent.describe",
        resumo: "Lista todos os comandos disponiveis com seus parametros. \
                 Chame isto primeiro para descobrir a superficie do sistema.",
        params: &[],
        acesso: Acesso::Exige(Permissao::AgentRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: describe,
    },
    Command {
        nome: "system.info",
        resumo: "Identificacao do kernel, arquitetura, CPU e video, e a identidade do Duke: a chave publica, de onde veio (image, sealed, born) ou por que nao ha uma.",
        params: &[],
        acesso: Acesso::Exige(Permissao::SystemRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: system_info,
    },
    Command {
        nome: "memory.stats",
        resumo: "Totais agregados de memoria fisica e de MMIO mapeado.",
        params: &[],
        acesso: Acesso::Exige(Permissao::SystemRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: memory_stats,
    },
    Command {
        nome: "memory.regions",
        resumo: "Lista as regioes do mapa de memoria fisica da maquina.",
        params: &[
            ParamSpec {
                nome: "limit",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "Numero maximo de regioes a retornar (padrao: todas).",
            },
            ParamSpec {
                nome: "usable_only",
                tipo: TipoParam::Booleano,
                obrigatorio: false,
                descricao: "Se verdadeiro, retorna apenas regioes utilizaveis.",
            },
        ],
        acesso: Acesso::Exige(Permissao::SystemRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: memory_regions,
    },
    Command {
        nome: "memory.frames",
        resumo: "Estado do alocador de frames de memoria fisica.",
        params: &[],
        acesso: Acesso::Exige(Permissao::SystemRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: memory_frames,
    },
    Command {
        nome: "heap.stats",
        resumo: "Estado do heap do kernel, incluindo fragmentacao e o pico desde o boot (`peak_bytes`).",
        params: &[],
        acesso: Acesso::Exige(Permissao::SystemRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: heap_stats,
    },
    Command {
        nome: "paging.translate",
        resumo: "Resolve um endereco virtual para fisico usando as tabelas de pagina ativas.",
        params: &[ParamSpec {
            nome: "address",
            tipo: TipoParam::Inteiro,
            obrigatorio: true,
            descricao: "Endereco virtual a traduzir, em decimal.",
        }],
        acesso: Acesso::Exige(Permissao::SystemRead),
        recurso: Some("address"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: paging_translate,
    },
    Command {
        nome: "system.reboot",
        resumo: "Reinicia a maquina. O pedido vai a auditoria e ao journal antes; sem ele no disco, nada acontece. A resposta sai, e meio segundo depois as gravacoes param (a operacao em curso termina, nenhuma comeca), o disco descarrega e o firmware reinicia. Um segundo pedido, com o primeiro a caminho, e recusado.",
        params: &[],
        acesso: Acesso::Exige(Permissao::SystemPower),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: system_reboot,
    },
    Command {
        nome: "system.poweroff",
        resumo: "Desliga a maquina, pela mesma ordem do system.reboot: o pedido no journal antes, as gravacoes paradas e o disco descarregado, e o firmware corta a energia.",
        params: &[],
        acesso: Acesso::Exige(Permissao::SystemPower),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: system_poweroff,
    },
    Command {
        nome: "update.status",
        resumo: "A atualizacao A/B: de que slot e em que modo o kernel bootou, a imagem conferida (geracao, versao, quem assinou), o estado do journal (a ativa, o piso, a versao nova armada), o controle de boot (o slot bom, a tentativa, as que restam) e se o slot inativo pode ser escrito.",
        params: &[],
        acesso: Acesso::Exige(Permissao::SystemRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: update_status,
    },
    Command {
        nome: "update.stage",
        resumo: "Escreve um pedaco da versao nova no slot inativo da atualizacao A/B, a partir de `offset` (multiplo de 512; o ultimo pedaco pode ser curto, e e completado com zeros). O conteudo vem do anexo do pedido (binario, ate 60 KiB). Nada no journal: escrever nao instala — so a operacao de quorum system.update arma a versao, e ela confere o slot inteiro de novo. Recusado com uma versao nova armada, sem persistencia, ou com outro pedido no slot.",
        params: &[
            ParamSpec {
                nome: "offset",
                tipo: TipoParam::Inteiro,
                obrigatorio: true,
                descricao: "Onde o pedaco comeca, em bytes desde o comeco do slot; multiplo de 512.",
            },
            ParamSpec {
                nome: "attachment",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "Numa sessao cifrada de agente: quantos bytes de anexo vieram nos quadros de anexo antes deste pedido.",
            },
        ],
        acesso: Acesso::Exige(Permissao::SystemUpdate),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: update_stage,
    },
    Command {
        nome: "configuration.stage",
        resumo: "Encena um arquivo da configuracao nova, so em memoria: os bytes do anexo em `path`, ou `absent` para tira-lo; `clear` descarta tudo o que esta encenado. Nada no journal: encenar nao aprova — a operacao de quorum system.update `configure` aprova o C da configuracao encenada, pelo resumo. Recusado com uma versao ou uma configuracao novas armadas, sem persistencia, num caminho de excecao da medida (rede, imagem) e em privado/chave.",
        params: &[
            ParamSpec {
                nome: "path",
                tipo: TipoParam::Texto,
                obrigatorio: false,
                descricao: "O caminho relativo ao diretorio da configuracao medida, como `politica` ou `privado/pessoas`.",
            },
            ParamSpec {
                nome: "attachment",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "Numa sessao cifrada de agente: quantos bytes de anexo vieram nos quadros de anexo antes deste pedido.",
            },
            ParamSpec {
                nome: "absent",
                tipo: TipoParam::Booleano,
                obrigatorio: false,
                descricao: "Se verdadeiro, o arquivo em `path` fica ausente na configuracao nova.",
            },
            ParamSpec {
                nome: "clear",
                tipo: TipoParam::Booleano,
                obrigatorio: false,
                descricao: "Se verdadeiro, descarta tudo o que esta encenado.",
            },
        ],
        acesso: Acesso::Exige(Permissao::SystemUpdate),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: configuration_stage,
    },
    Command {
        nome: "system.uptime",
        resumo: "Tempo desde o boot, em ticks do timer e em milissegundos.",
        params: &[],
        acesso: Acesso::Exige(Permissao::TimeRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: system_uptime,
    },
    Command {
        nome: "random.read",
        resumo: "Bytes do gerador do kernel - ChaCha20 semeado pelo virtio-rng -, em hexadecimal: para uma chave efemera, o random de um aperto TLS, um nonce. A decisao vai para a auditoria; os bytes, nunca. Sem fonte de entropia, falha com ENTROPY_UNAVAILABLE - um erro tecnico, e nao uma recusa - em vez de inventar bytes.",
        params: &[ParamSpec {
            nome: "bytes",
            tipo: TipoParam::Inteiro,
            obrigatorio: false,
            descricao: "Quantos bytes, de 1 a 256 (padrao: 32).",
        }],
        acesso: Acesso::Exige(Permissao::RandomRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: random_read,
    },
    Command {
        nome: "time.request",
        resumo: "Pede ao kernel o pedido do Roughtime (versao 1, 1024 bytes, em base64 em `request`) para uma fonte do registro de fontes de hora (o arquivo `tempo` da configuracao da maquina), e um `id`. O kernel escolhe o nonce - o primeiro do gerador, os seguintes encadeados a ultima resposta aceita da rodada - e liga o pedido a quem pediu (a autoridade decidida, nao o fio), a fonte e a chave fixada dela. Nao escolhe a hora. A rodada comeca pela primeira fonte do registro e segue a ordem dele: a fonte seguinte so depois da entrega da anterior, e pedir de novo a fonte em curso substitui o pedido dela. O transporte ate a fonte e uma associacao UDP de net.connect, decidida a parte. Fonte fora do registro, ou fora da ordem: INVALID_REQUEST.",
        params: &[ParamSpec {
            nome: "source",
            tipo: TipoParam::Texto,
            obrigatorio: true,
            descricao: "O nome da fonte no registro de fontes de hora.",
        }],
        acesso: Acesso::Exige(Permissao::TimeSync),
        recurso: Some("source"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: time_request,
    },
    Command {
        nome: "time.sync",
        resumo: "Entrega ao kernel a resposta que chegou de uma fonte de hora para o pedido `id` de time.request: a resposta inteira, como chegou, no anexo do pedido; sem anexo, o aviso de que ela nao veio. O kernel a confere contra o pedido que ele mesmo emitiu - o nonce, a chave fixada da fonte, a folha do pacote -, nunca contra o que quem entrega diz. Uma resposta recusada nao consome o id (ate 4 entregas); a primeira aceita consome; passado o prazo de 2 s, o id vence. Na ultima fonte da rodada, ela fecha: so o acordo de pelo menos duas chaves do registro move o relogio civil, pelas regras da disciplina, e `round` diz o desfecho. Quem entrega nao escolhe a hora. Um id que nao e seu nao existe para voce: INVALID_REQUEST.",
        params: &[
            ParamSpec {
                nome: "id",
                tipo: TipoParam::Inteiro,
                obrigatorio: true,
                descricao: "O id que time.request devolveu.",
            },
            ParamSpec {
                nome: "attachment",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "Numa sessao cifrada de agente (uma porta ou o TCP): quantos bytes de anexo vieram antes deste pedido - a resposta da fonte, como chegou. Um processo manda o anexo pela chamada PEDIR_COM_ANEXO.",
            },
        ],
        acesso: Acesso::Exige(Permissao::TimeSync),
        recurso: Some("id"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: time_sync,
    },
    Command {
        nome: "time.wake",
        resumo: "Arma, ou rearma, o temporizador do processo que pede: de um tiro, um por processo - armar de novo troca o prazo de antes. Daqui a `ms` milissegundos (de 1 a 600000; a resolucao e a do tique, 10 ms, a do system.uptime) o kernel publica no canal de eventos `notify` - um canal que o processo escuta - um evento RELOGIO, com a geracao do armamento em `a` e nada mais: nao leva dado nem concede nada, so acorda. Cada acao depois dele e um pedido decidido pelo gate. `cancel` desarma, sem `ms` nem `notify`. O canal cheio deixa o evento devido, entregue quando houver vaga. O temporizador morre com o processo e com a troca de imagem, e o filho de um fork nao o herda. No maximo 16 armados por titular (a identidade da cota de processos) e um teto na maquina: acima deles, DENY_QUOTA. So um processo arma. Exige time.read, a permissao do relogio.",
        params: &[
            ParamSpec {
                nome: "ms",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "Daqui a quantos milissegundos o evento chega, de 1 a 600000. Obrigatorio para armar; fora da faixa, INVALID_ARGUMENT e o temporizador de antes continua.",
            },
            ParamSpec {
                nome: "notify",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "O descritor de um canal de eventos que o processo escuta: onde o evento chega. Obrigatorio para armar; um canal que nao e do processo e recusado, e nada e armado.",
            },
            ParamSpec {
                nome: "cancel",
                tipo: TipoParam::Booleano,
                obrigatorio: false,
                descricao: "Se verdadeiro, desarma o temporizador do processo, se ha; sem `ms` nem `notify`.",
            },
        ],
        acesso: Acesso::Exige(Permissao::TimeRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: time_wake,
    },
    Command {
        nome: "tasks.stats",
        resumo: "Estado do escalonador cooperativo e da fila de entrada.",
        params: &[],
        acesso: Acesso::Exige(Permissao::SystemRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: tasks_stats,
    },
    Command {
        nome: "tasks.list",
        resumo: "Tarefas ja lancadas, com id, nome e se ainda estao vivas.",
        params: &[],
        acesso: Acesso::Exige(Permissao::SystemRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: tasks_list,
    },
    Command {
        nome: "threads.stats",
        resumo: "Estado do escalonador preemptivo: fios vivos, trocas de contexto e preempcoes.",
        params: &[],
        acesso: Acesso::Exige(Permissao::SystemRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: threads_stats,
    },
    Command {
        nome: "threads.list",
        resumo: "Fios de execucao do kernel, com id, nome, estado e quantas vezes rodaram.",
        params: &[],
        acesso: Acesso::Exige(Permissao::SystemRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: threads_list,
    },
    Command {
        nome: "user.run",
        resumo: "Lanca um programa no anel sem privilegio, num fio proprio. \
                 O `path` e o recurso que o gate decide: sem ele, quem tem process.run \
                 ouve DENY_RESOURCE, porque nenhum papel alcanca o recurso vazio. \
                 O codigo de fora da imagem (o armazem) so roda com o selo de um editor \
                 em que o seu papel confia: sem ele, `launched` e false, com `code` \
                 CODE_UNSIGNED, CODE_TAMPERED ou CODE_UNTRUSTED. \
                 Nao espera o fim: consulte `user.stats` depois.",
        params: &[ParamSpec {
            nome: "path",
            tipo: TipoParam::Texto,
            obrigatorio: false,
            descricao: "Caminho do programa na arvore de arquivos, por exemplo \
                        `/bin/leitor` ou `/bin/exemplo`, o exemplo embutido. Sem ele, \
                        quem tem process.run ouve DENY_RESOURCE.",
        }],
        acesso: Acesso::Exige(Permissao::ProcessRun),
        recurso: Some("path"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: user_run,
    },
    Command {
        nome: "user.stats",
        resumo: "Chamadas de sistema atendidas e recusadas, bifurcacoes, trocas de \
                 imagem, saidas e o ultimo codigo de saida.",
        params: &[],
        acesso: Acesso::Exige(Permissao::SystemRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: user_stats,
    },
    Command {
        nome: "pci.list",
        resumo: "Dispositivos encontrados no barramento PCI, com fabricante, \
                 modelo e o que cada um faz.",
        params: &[],
        acesso: Acesso::Exige(Permissao::SystemRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: pci_list,
    },
    Command {
        nome: "disk.info",
        resumo: "Capacidade, driver (virtio-blk ou nvme) e estado do disco do sistema, se houver um: se ainda responde, o que confirmou e os erros que o dispositivo devolveu.",
        params: &[],
        acesso: Acesso::Exige(Permissao::SystemRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: disk_info,
    },
    Command {
        nome: "disk.read",
        resumo: "Le um setor de 512 bytes do disco e o devolve em hexadecimal.",
        params: &[
            ParamSpec {
                nome: "sector",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "Numero do setor a ler (padrao: 0).",
            },
            ParamSpec {
                nome: "length",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "Quantos bytes do setor mostrar (padrao: 64, maximo: 512).",
            },
        ],
        acesso: Acesso::Exige(Permissao::FsRawRead),
        recurso: Some("sector"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: disk_read,
    },
    Command {
        nome: "net.info",
        resumo: "Endereco e contadores da placa de rede, se houver uma.",
        params: &[],
        acesso: Acesso::Exige(Permissao::SystemRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: net_info,
    },
    Command {
        nome: "net.arp",
        resumo: "Pergunta quem atende por um endereco IPv4 e espera a resposta.",
        params: &[
            ParamSpec {
                nome: "ip",
                tipo: TipoParam::Texto,
                obrigatorio: false,
                descricao: "IPv4 procurado, em decimal com pontos (padrao: 10.0.2.2).",
            },
            ParamSpec {
                nome: "from",
                tipo: TipoParam::Texto,
                obrigatorio: false,
                descricao: "IPv4 anunciado como origem (padrao: 10.0.2.15).",
            },
        ],
        acesso: Acesso::Exige(Permissao::NetSend),
        recurso: Some("ip"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: net_arp,
    },
    Command {
        nome: "net.connect",
        resumo: "Abre uma conexao de saida para `to`, se o destino esta no alcance do seu papel: TCP com `tcp:<ipv4>:<porta>`, ou uma associacao UDP com `udp:<ipv4>:<porta>`, que manda e recebe datagramas inteiros so com esse destino. Devolve o numero da conexao e o estado (TCP: quase sempre `connecting`, e um net.recv com `wait` espera o aperto terminar; UDP: `open`). A conexao e sua: so voce a usa, e ela acaba com a sua sessao ou o seu processo.",
        params: &[ParamSpec {
            nome: "to",
            tipo: TipoParam::Texto,
            obrigatorio: true,
            descricao: "O destino inteiro, na forma normal: `tcp:10.0.2.100:7`, `udp:10.0.2.2:69`.",
        }],
        acesso: Acesso::Exige(Permissao::NetConnect),
        recurso: Some("to"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: net_connect,
    },
    Command {
        nome: "net.send",
        resumo: "Manda bytes por uma conexao sua: o texto de `content`, ou o anexo do pedido (binario), ate 16384 bytes (o buffer da conexao). Devolve quantos a conexao aceitou — numa TCP, menos que todos com o buffer de saida cheio; numa UDP, um datagrama inteiro, de ate 1472 bytes, ou nada e o motivo — e o estado. Com `wait`, se nada cabe agora e a conexao esta abrindo ou aberta, espera abrir espaco na fila de saida, o estado mudar, a conexao acabar ou o prazo vencer — e o pedido, com os mesmos bytes, e decidido de novo antes de mandar.",
        params: &[
            ParamSpec {
                nome: "connection",
                tipo: TipoParam::Inteiro,
                obrigatorio: true,
                descricao: "O numero que net.connect devolveu.",
            },
            ParamSpec {
                nome: "content",
                tipo: TipoParam::Texto,
                obrigatorio: false,
                descricao: "O que mandar, em texto.",
            },
            ParamSpec {
                nome: "attachment",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "Numa sessao cifrada de agente (uma porta ou o TCP): quantos bytes de anexo vieram antes deste pedido. Um processo manda o anexo pela chamada PEDIR_COM_ANEXO.",
            },
            ParamSpec {
                nome: "wait",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "Quantos milissegundos esperar espaco, se nada cabe agora (padrao: 0, nao espera; teto: 10000). Uma espera de envio por conexao.",
            },
        ],
        acesso: Acesso::Exige(Permissao::NetConnect),
        recurso: Some("connection"),
        mais: Mais::Nada,
        plano: Plano::Dados,
        handler: net_send,
    },
    Command {
        nome: "net.recv",
        resumo: "O que chegou numa conexao sua, ate `max` bytes (padrao e teto: 16384, o buffer da conexao), e o estado dela. Numa UDP, um datagrama inteiro so do destino dela, com o tamanho em `datagram`; o que nao cabe em `max` fica, e a resposta diz o tamanho. Sem `wait`, nao espera: sem nada chegado, devolve vazio. Com `wait`, sem nada chegado e com a conexao ainda abrindo ou aberta, espera ate chegar dado, o estado mudar, a conexao acabar ou o prazo vencer — e o pedido e decidido de novo antes de responder. `encoding` diz `utf-8` (numa TCP, cortado no fim de um caractere; o resto fica para o proximo) ou `base64`.",
        params: &[
            ParamSpec {
                nome: "connection",
                tipo: TipoParam::Inteiro,
                obrigatorio: true,
                descricao: "O numero que net.connect devolveu.",
            },
            ParamSpec {
                nome: "max",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "Quantos bytes, no maximo.",
            },
            ParamSpec {
                nome: "wait",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "Quantos milissegundos esperar, se nada chegou (padrao: 0, nao espera; teto: 10000). Uma espera por conexao.",
            },
        ],
        acesso: Acesso::Exige(Permissao::NetConnect),
        recurso: Some("connection"),
        mais: Mais::Nada,
        plano: Plano::Dados,
        handler: net_recv,
    },
    Command {
        nome: "net.close",
        resumo: "Fecha uma conexao sua. O numero deixa de valer na hora.",
        params: &[ParamSpec {
            nome: "connection",
            tipo: TipoParam::Inteiro,
            obrigatorio: true,
            descricao: "O numero que net.connect devolveu.",
        }],
        acesso: Acesso::Exige(Permissao::NetConnect),
        recurso: Some("connection"),
        mais: Mais::Nada,
        plano: Plano::Fecho,
        handler: net_close,
    },
    Command {
        nome: "net.observe",
        resumo: "Os datagramas trocados com o destino `to` por associacoes de qualquer titular, depois de `after`: o conteudo, em base64, com o dono, a conexao e o sentido. So de um destino que um papel tem em `net.observe` - o que nao e observado nao e guardado.",
        params: &[
            ParamSpec {
                nome: "to",
                tipo: TipoParam::Texto,
                obrigatorio: true,
                descricao: "O destino observado, na forma normal: `udp:10.0.2.3:53`.",
            },
            ParamSpec {
                nome: "after",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "So os datagramas depois deste numero (padrao: 0).",
            },
            ParamSpec {
                nome: "max",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "Quantos, no maximo (padrao: 8, teto: 16).",
            },
        ],
        acesso: Acesso::Exige(Permissao::NetObserve),
        recurso: Some("to"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: net_observe,
    },
    Command {
        nome: "net.block",
        resumo: "Barra o trafego para o destino `to`, para todos ou so para `owner`: o firewall nao deixa passar quadro de fluxo barrado, recusa net.connect e net.send sobre ele, e derruba as conexoes vivas que a regra alcanca. So restringe: nenhuma regra deixa passar o que o gate nao decidiu.",
        params: &[
            ParamSpec {
                nome: "to",
                tipo: TipoParam::Texto,
                obrigatorio: true,
                descricao: "O destino, na forma normal: `tcp:10.0.2.100:7`.",
            },
            ParamSpec {
                nome: "owner",
                tipo: TipoParam::Texto,
                obrigatorio: false,
                descricao: "So os fluxos de `agent:<chave>`, `person:<sessao>`, `process:<fio>` ou `serial` (padrao: todos).",
            },
        ],
        acesso: Acesso::Exige(Permissao::NetBlock),
        recurso: Some("to"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: net_block,
    },
    Command {
        nome: "net.unblock",
        resumo: "Tira a regra que barra `to` para `owner`. O gate continua decidindo cada pedido, como antes dela.",
        params: &[
            ParamSpec {
                nome: "to",
                tipo: TipoParam::Texto,
                obrigatorio: true,
                descricao: "O destino da regra.",
            },
            ParamSpec {
                nome: "owner",
                tipo: TipoParam::Texto,
                obrigatorio: false,
                descricao: "O dono da regra, como em net.block (padrao: todos).",
            },
        ],
        acesso: Acesso::Exige(Permissao::NetBlock),
        recurso: Some("to"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: net_unblock,
    },
    Command {
        nome: "net.rules",
        resumo: "As regras do firewall - o destino, o dono, a decisao do gate que pos cada uma e quem pediu - e os quadros que o firewall descartou.",
        params: &[],
        acesso: Acesso::Exige(Permissao::SecurityRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: net_rules,
    },
    Command {
        nome: "process.list",
        resumo: "Os processos: o fio, o programa (o nome do manifesto, o comeco do resumo e, se veio de fora da imagem, o editor), o pai, o estado, por quem age (system, agent, person, service) e com que papel, se esta isolado, quantas vezes rodou, o nucleo e os descritores abertos. Os zumbis aparecem ate o pai colher.",
        params: &[],
        acesso: Acesso::Exige(Permissao::SystemRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: process_list,
    },
    Command {
        nome: "process.isolate",
        resumo: "Isola o processo `process`: ele continua existindo, mas todo pedido dele e recusado (DENY_CONTAINED) e as conexoes dele caem. Reversivel por process.release. O alcance e o papel de quem o lancou. Idempotente.",
        params: &[ParamSpec {
            nome: "process",
            tipo: TipoParam::Inteiro,
            obrigatorio: true,
            descricao: "O fio do processo.",
        }],
        acesso: Acesso::Exige(Permissao::ProcessIsolate),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: process_isolate,
    },
    Command {
        nome: "process.terminate",
        resumo: "Encerra o processo `process`: ele e isolado na hora (todo pedido dele passa a ser DENY_CONTAINED, o que estava em curso e recusado no commit, e as conexoes caem) e morre no proximo ponto seguro, a entrada ou a volta de uma chamada de sistema, ou o proximo tique do nucleo em que ele gira. Sem volta. O pai colhe um morto, como o de uma falha. Os filhos seguem. O alcance e o papel de quem o lancou.",
        params: &[ParamSpec {
            nome: "process",
            tipo: TipoParam::Inteiro,
            obrigatorio: true,
            descricao: "O fio do processo.",
        }],
        acesso: Acesso::Exige(Permissao::ProcessTerminate),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: process_terminate,
    },
    Command {
        nome: "process.release",
        resumo: "Solta o processo isolado: ele volta a pedir, pelo gate, como antes. Pela mesma permissao.",
        params: &[ParamSpec {
            nome: "process",
            tipo: TipoParam::Inteiro,
            obrigatorio: true,
            descricao: "O fio do processo.",
        }],
        acesso: Acesso::Exige(Permissao::ProcessIsolate),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: process_release,
    },
    Command {
        nome: "agent.suspend",
        resumo: "Suspende o agente `key`: ele continua registrado e conectado, mas todo pedido dele e dos processos dele e recusado (DENY_CONTAINED); as conexoes caem e os arrendamentos sao soltos. Nao e revogacao. Idempotente.",
        params: &[ParamSpec {
            nome: "key",
            tipo: TipoParam::Texto,
            obrigatorio: true,
            descricao: "A chave publica do agente, em hex.",
        }],
        acesso: Acesso::Exige(Permissao::AgentSuspend),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: agent_suspend,
    },
    Command {
        nome: "agent.resume",
        resumo: "Retoma o agente suspenso. Pela mesma permissao.",
        params: &[ParamSpec {
            nome: "key",
            tipo: TipoParam::Texto,
            obrigatorio: true,
            descricao: "A chave publica do agente, em hex.",
        }],
        acesso: Acesso::Exige(Permissao::AgentSuspend),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: agent_resume,
    },
    Command {
        nome: "device.suspend",
        resumo: "Suspende o dispositivo relacionado `device`: ele continua no registro, mas o aperto do enlace dele e recusado, os pedidos que chegam dele sao recusados (DENY_CONTAINED), nada daqui e levado a ele, e os enlaces com ele caem. Nao e revogacao; volatil. Idempotente.",
        params: &[ParamSpec {
            nome: "device",
            tipo: TipoParam::Texto,
            obrigatorio: true,
            descricao: "O dispositivo, `dispositivo:<nome>`, o nome local. E o recurso que o gate decide.",
        }],
        acesso: Acesso::Exige(Permissao::DeviceSuspend),
        recurso: Some("device"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: device_suspend,
    },
    Command {
        nome: "device.forget",
        resumo: "Desfaz a relacao da pessoa de quem pede com o dispositivo `device`: so ela sai, gravada no journal antes da resposta; se era a ultima do dispositivo, ele sai do registro, sem lapide, e os enlaces dele caem. As entregas que chegaram por ela sao anuladas, e os pedidos por ela falham. O nome se resolve no espaco de quem pede: a relacao de outra pessoa responde o mesmo que a que nao existe (DENY_RESOURCE). O outro dispositivo nao e avisado. Revogar o dispositivo inteiro e device.revoke.",
        params: &[ParamSpec {
            nome: "device",
            tipo: TipoParam::Texto,
            obrigatorio: true,
            descricao: "O dispositivo, `dispositivo:<nome>`, o nome local. E o recurso que o gate decide.",
        }],
        acesso: Acesso::Exige(Permissao::DeviceForget),
        recurso: Some("device"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: device_forget,
    },
    Command {
        nome: "device.resume",
        resumo: "Retoma o dispositivo suspenso. Pela mesma permissao.",
        params: &[ParamSpec {
            nome: "device",
            tipo: TipoParam::Texto,
            obrigatorio: true,
            descricao: "O dispositivo, `dispositivo:<nome>`.",
        }],
        acesso: Acesso::Exige(Permissao::DeviceSuspend),
        recurso: Some("device"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: device_resume,
    },
    Command {
        nome: "credential.suspend",
        resumo: "Suspende a credencial de uma pessoa (`person`) ou de um agente (`key`): ela nao autentica - login e aperto recusados com DENY_CREDENTIAL -, e as sessoes abertas com ela nao agem; as conexoes caem e os arrendamentos sao soltos. Nao e revogacao. Idempotente.",
        params: &[
            ParamSpec {
                nome: "person",
                tipo: TipoParam::Texto,
                obrigatorio: false,
                descricao: "A pessoa, `pessoa:<16 hex>`.",
            },
            ParamSpec {
                nome: "key",
                tipo: TipoParam::Texto,
                obrigatorio: false,
                descricao: "Ou a chave publica de um agente, em hex.",
            },
        ],
        acesso: Acesso::Exige(Permissao::CredentialSuspend),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: credential_suspend,
    },
    Command {
        nome: "credential.resume",
        resumo: "Retoma a credencial suspensa. Pela mesma permissao.",
        params: &[
            ParamSpec {
                nome: "person",
                tipo: TipoParam::Texto,
                obrigatorio: false,
                descricao: "A pessoa, `pessoa:<16 hex>`.",
            },
            ParamSpec {
                nome: "key",
                tipo: TipoParam::Texto,
                obrigatorio: false,
                descricao: "Ou a chave publica de um agente, em hex.",
            },
        ],
        acesso: Acesso::Exige(Permissao::CredentialSuspend),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: credential_resume,
    },
    Command {
        nome: "containment.list",
        resumo: "As contencoes que valem agora - processos isolados, agentes suspensos, credenciais suspensas -, para quem investiga e recupera.",
        params: &[],
        acesso: Acesso::Exige(Permissao::SecurityRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: containment_list,
    },
    Command {
        nome: "video.sample",
        resumo: "Amostra a tela numa grade de cores, para o agente conferir o que foi desenhado.",
        params: &[
            ParamSpec {
                nome: "columns",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "Colunas da grade (padrao: 16, maximo: 64).",
            },
            ParamSpec {
                nome: "rows",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "Linhas da grade (padrao: 8, maximo: 64).",
            },
        ],
        acesso: Acesso::Exige(Permissao::UiRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: video_sample,
    },
    Command {
        nome: "display.info",
        resumo: "A pilha grafica: qual adaptador esta ativo, as telas dele, as camadas do \
                 compositor de baixo para cima, quanta memoria as superficies seguram, o ultimo \
                 retangulo que chegou a tela e, num adaptador que so mostra o que se manda, o \
                 que atravessou para o dispositivo.",
        params: &[],
        acesso: Acesso::Exige(Permissao::SystemRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: display_info,
    },
    Command {
        nome: "ui.tree",
        resumo: "A arvore semantica do que esta na tela: cada elemento com papel, rotulo, valor, \
                 moldura e as acoes que aceita. Leia isto em vez de amostrar pixels.",
        params: &[],
        acesso: Acesso::Exige(Permissao::UiRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: ui_tree,
    },
    Command {
        nome: "ui.act",
        resumo: "Age sobre um elemento da arvore semantica pelo mesmo caminho de quem esta na \
                 frente da maquina. Acoes: press, confirm, cancel, set_value.",
        params: &[
            ParamSpec {
                nome: "id",
                tipo: TipoParam::Inteiro,
                obrigatorio: true,
                descricao: "O id do elemento, como `ui.tree` o publica.",
            },
            ParamSpec {
                nome: "action",
                tipo: TipoParam::Texto,
                obrigatorio: true,
                descricao: "Uma das acoes que o elemento aceita, como `ui.tree` as lista.",
            },
            ParamSpec {
                nome: "value",
                tipo: TipoParam::Texto,
                obrigatorio: false,
                descricao: "O valor novo, para `set_value`.",
            },
            ParamSpec {
                nome: "expect_version",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "A versao do campo que voce leu em `ui.tree`. Se ele mudou desde \
                            entao, CONFLICT, e nada muda.",
            },
        ],
        acesso: Acesso::Exige(Permissao::UiAct),
        recurso: Some("id"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: ui_act,
    },
    Command {
        nome: "ui.claim",
        resumo: "Arrenda um campo da arvore para a sua sessao: ninguem mais o edita ou confirma \
                 ate voce soltar, o prazo vencer ou a sua sessao acabar. Editar um campo livre \
                 ja o arrenda; confirmar pede o arrendamento. Sem preempcao: o campo de outro \
                 e CONFLICT. A linha que pede o nome, uma senha ou um codigo de uma pessoa so \
                 o teclado do console arrenda: CONFLICT, e a tecla dela solta o seu.",
        params: &[
            ParamSpec {
                nome: "id",
                tipo: TipoParam::Inteiro,
                obrigatorio: true,
                descricao: "O id do campo, como `ui.tree` o publica.",
            },
            ParamSpec {
                nome: "ttl_ms",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "O prazo, de 1000 a 300000 ms; 30000 se ausente. A atividade o renova.",
            },
        ],
        acesso: Acesso::Exige(Permissao::UiAct),
        recurso: Some("id"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: ui_claim,
    },
    Command {
        nome: "ui.release",
        resumo: "Solta o arrendamento de um campo, se for seu.",
        params: &[ParamSpec {
            nome: "id",
            tipo: TipoParam::Inteiro,
            obrigatorio: true,
            descricao: "O id do campo, como `ui.tree` o publica.",
        }],
        acesso: Acesso::Exige(Permissao::UiAct),
        recurso: Some("id"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: ui_release,
    },
    Command {
        nome: "message.send",
        resumo: "Manda uma mensagem a outro titular: um agente pelo nome, `pessoa:<id>`, \
                 `serial` ou `admin:<nome>`. Quem manda e a sua sessao, nunca um parametro. \
                 O papel do destinatario e o recurso da decisao: so os papeis do alcance do seu. \
                 O corpo e texto opaco, ate 512 bytes. O `nonce` cresce a cada pedido da \
                 sessao; o mesmo pedido com o mesmo nonce devolve o mesmo id.",
        params: &[
            ParamSpec {
                nome: "to",
                tipo: TipoParam::Texto,
                obrigatorio: true,
                descricao: "O destinatario: nome de agente, `pessoa:<16 hex>`, `serial` ou \
                            `admin:<nome>`.",
            },
            ParamSpec {
                nome: "body",
                tipo: TipoParam::Texto,
                obrigatorio: true,
                descricao: "O texto, ate 512 bytes. O kernel nao o interpreta.",
            },
            ParamSpec {
                nome: "nonce",
                tipo: TipoParam::Inteiro,
                obrigatorio: true,
                descricao: "Maior que o ultimo desta sessao; o mesmo de um pedido igual e o \
                            reenvio dele.",
            },
            ParamSpec {
                nome: "ttl_ms",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "O prazo, ate 3600000 ms; 600000 se ausente.",
            },
        ],
        acesso: Acesso::Exige(Permissao::MessageSend),
        recurso: Some("to"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: message_send,
    },
    Command {
        nome: "message.read",
        resumo: "Le a sua caixa, em ordem de aceitacao. Ler nao consome: a mensagem fica ate \
                 o `message.ack`. Sempre a caixa da sua sessao.",
        params: &[
            ParamSpec {
                nome: "after",
                tipo: TipoParam::Texto,
                obrigatorio: false,
                descricao: "So as depois deste id.",
            },
            ParamSpec {
                nome: "max",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "Quantas, de 1 a 32; 8 se ausente.",
            },
        ],
        acesso: Acesso::Exige(Permissao::MessageRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: message_read,
    },
    Command {
        nome: "message.ack",
        resumo: "Confirma uma mensagem da sua caixa, ja lida: ela sai da caixa.",
        params: &[
            ParamSpec {
                nome: "id",
                tipo: TipoParam::Texto,
                obrigatorio: true,
                descricao: "O id da mensagem.",
            },
            ParamSpec {
                nome: "expect_version",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "A versao lida; outra e CONFLICT.",
            },
        ],
        acesso: Acesso::Exige(Permissao::MessageRead),
        recurso: Some("id"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: message_ack,
    },
    Command {
        nome: "message.cancel",
        resumo: "Cancela uma mensagem que voce mandou, enquanto ninguem a leu.",
        params: &[
            ParamSpec {
                nome: "id",
                tipo: TipoParam::Texto,
                obrigatorio: true,
                descricao: "O id da mensagem.",
            },
            ParamSpec {
                nome: "expect_version",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "A versao conhecida; outra e CONFLICT.",
            },
        ],
        // A permissão sobre as próprias mensagens, e não a de mandar: o
        // recurso de `message.send` é sempre um destinatário, e aqui é um
        // id. Só quem mandou cancela — a tabela confere —, e só antes da
        // primeira leitura.
        acesso: Acesso::Exige(Permissao::MessageRead),
        recurso: Some("id"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: message_cancel,
    },
    Command {
        nome: "message.status",
        resumo: "O estado de uma mensagem que voce mandou ou recebeu.",
        params: &[ParamSpec {
            nome: "id",
            tipo: TipoParam::Texto,
            obrigatorio: true,
            descricao: "O id da mensagem.",
        }],
        acesso: Acesso::Exige(Permissao::MessageRead),
        recurso: Some("id"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: message_status,
    },
    Command {
        nome: "fabric.offer",
        resumo: "Oferece uma intencao na malha: abre um endpoint do processo que pede, por onde \
                 chegam as entregas dos outros programas do mesmo titular. So um processo \
                 oferece, e o endpoint some com ele. A intencao e o recurso da decisao, \
                 enumerada na politica. O mesmo processo oferecendo a mesma intencao de novo \
                 recebe o mesmo endpoint.",
        params: &[
            ParamSpec {
                nome: "intent",
                tipo: TipoParam::Formatado(Formato::Intencao),
                obrigatorio: true,
                descricao: "A intencao, `<espaco>.<nome>`: minusculas, digitos e `_`, cada \
                            parte comecando por letra, ate 48 bytes, sem curinga.",
            },
            ParamSpec {
                nome: "notify",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "O descritor de um canal de eventos que este processo escuta: o kernel \
                            avisa ali, com um evento MALHA, quando o endpoint (um pedido de fluxo, uma entrega, o fim) fica pronto. So \
                            sinaliza: cada operacao continua decidida pelo gate.",
            },
        ],
        acesso: Acesso::Exige(Permissao::FabricOffer),
        recurso: Some("intent"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: fabric_offer,
    },
    Command {
        nome: "fabric.withdraw",
        resumo: "Fecha um endpoint seu da malha: o que esperava nele e anulado.",
        params: &[ParamSpec {
            nome: "endpoint",
            tipo: TipoParam::Texto,
            obrigatorio: true,
            descricao: "O id do endpoint, como `fabric.offer` o devolveu.",
        }],
        acesso: Acesso::Exige(Permissao::FabricOffer),
        recurso: Some("endpoint"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: fabric_withdraw,
    },
    Command {
        nome: "fabric.discover",
        resumo: "Os programas do seu titular que oferecem uma intencao na malha, com a \
                 identidade que o kernel conferiu: o nome do manifesto, o resumo da imagem e, \
                 para o codigo de fora dela, o editor. So os do mesmo titular, e so os que \
                 ainda receberiam. Descobrir nao concede nada: cada entrega e decidida.",
        params: &[
            ParamSpec {
                nome: "intent",
                tipo: TipoParam::Formatado(Formato::Intencao),
                obrigatorio: true,
                descricao: "A intencao, `<espaco>.<nome>`.",
            },
            ParamSpec {
                nome: "device",
                tipo: TipoParam::Texto,
                obrigatorio: false,
                descricao: "Outro dispositivo, `dispositivo:<nome>`, relacionado a sua pessoa: o \
                            pedido vai a malha dele pelo enlace. Decidido aqui, com `fabric.remote` \
                            sobre ele, e la, pelo gate dele. A resposta dele vem em `remote`.",
            },
        ],
        acesso: Acesso::Exige(Permissao::FabricSend),
        recurso: Some("intent"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: fabric_discover,
    },
    Command {
        nome: "fabric.send",
        resumo: "Entrega um texto a um endpoint da malha que oferece a intencao, de um \
                 programa do mesmo titular. Quem manda e o seu processo ou a sua sessao, nunca \
                 um parametro. A intencao e o recurso da decisao. O corpo e texto opaco, ate \
                 512 bytes. O `nonce` cresce a cada pedido do canal; o mesmo pedido com o mesmo \
                 nonce devolve o mesmo id.",
        params: &[
            ParamSpec {
                nome: "endpoint",
                tipo: TipoParam::Texto,
                obrigatorio: true,
                descricao: "O endpoint de destino, como `fabric.discover` o mostrou.",
            },
            ParamSpec {
                nome: "intent",
                tipo: TipoParam::Formatado(Formato::Intencao),
                obrigatorio: true,
                descricao: "A intencao, que o endpoint tem de oferecer.",
            },
            ParamSpec {
                nome: "body",
                tipo: TipoParam::Texto,
                obrigatorio: true,
                descricao: "O texto, ate 512 bytes. O kernel nao o interpreta.",
            },
            ParamSpec {
                nome: "nonce",
                tipo: TipoParam::Inteiro,
                obrigatorio: true,
                descricao: "Maior que o ultimo deste canal; o mesmo de um pedido igual e o \
                            reenvio dele.",
            },
            ParamSpec {
                nome: "ttl_ms",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "O prazo, ate 600000 ms; 60000 se ausente.",
            },
            ParamSpec {
                nome: "device",
                tipo: TipoParam::Texto,
                obrigatorio: false,
                descricao: "Outro dispositivo, `dispositivo:<nome>`, relacionado a sua pessoa: o \
                            pedido vai a malha dele pelo enlace. Decidido aqui, com `fabric.remote` \
                            sobre ele, e la, pelo gate dele. A resposta dele vem em `remote`.",
            },
        ],
        acesso: Acesso::Exige(Permissao::FabricSend),
        recurso: Some("intent"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: fabric_send,
    },
    Command {
        nome: "fabric.recv",
        resumo: "Le as entregas que esperam num endpoint seu, em ordem, com o programa que \
                 mandou cada uma. Ler nao consome: a entrega fica ate o `fabric.ack`. Sem \
                 `wait`, nao espera; com `wait`, sem nada novo, espera uma entrega chegar, o \
                 endpoint fechar ou o prazo vencer — e o pedido e decidido de novo antes de \
                 responder.",
        params: &[
            ParamSpec {
                nome: "endpoint",
                tipo: TipoParam::Texto,
                obrigatorio: true,
                descricao: "O id do endpoint.",
            },
            ParamSpec {
                nome: "after",
                tipo: TipoParam::Texto,
                obrigatorio: false,
                descricao: "So as depois deste id.",
            },
            ParamSpec {
                nome: "max",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "Quantas, de 1 a 16; 8 se ausente.",
            },
            ParamSpec {
                nome: "wait",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "Quanto esperar, em ms, ate 10000.",
            },
        ],
        acesso: Acesso::Exige(Permissao::FabricOffer),
        recurso: Some("endpoint"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: fabric_recv,
    },
    Command {
        nome: "fabric.ack",
        resumo: "Confirma uma entrega que chegou a um endpoint seu, ja lida, com uma resposta \
                 opcional para quem mandou: ela sai da fila.",
        params: &[
            ParamSpec {
                nome: "id",
                tipo: TipoParam::Texto,
                obrigatorio: true,
                descricao: "O id da entrega.",
            },
            ParamSpec {
                nome: "reply",
                tipo: TipoParam::Texto,
                obrigatorio: false,
                descricao: "A resposta, texto opaco ate 512 bytes.",
            },
            ParamSpec {
                nome: "expect_version",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "A versao lida; outra e CONFLICT.",
            },
        ],
        acesso: Acesso::Exige(Permissao::FabricOffer),
        recurso: Some("id"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: fabric_ack,
    },
    Command {
        nome: "fabric.cancel",
        resumo: "Cancela uma entrega que voce mandou, enquanto ninguem a leu.",
        params: &[
            ParamSpec {
                nome: "id",
                tipo: TipoParam::Texto,
                obrigatorio: true,
                descricao: "O id da entrega.",
            },
            ParamSpec {
                nome: "expect_version",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "A versao conhecida; outra e CONFLICT.",
            },
            ParamSpec {
                nome: "device",
                tipo: TipoParam::Texto,
                obrigatorio: false,
                descricao: "Outro dispositivo, `dispositivo:<nome>`, relacionado a sua pessoa: o \
                            pedido vai a malha dele pelo enlace. Decidido aqui, com `fabric.remote` \
                            sobre ele, e la, pelo gate dele. A resposta dele vem em `remote`.",
            },
        ],
        acesso: Acesso::Exige(Permissao::FabricSend),
        recurso: Some("id"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: fabric_cancel,
    },
    Command {
        nome: "fabric.status",
        resumo: "O estado de uma entrega que voce mandou, e a resposta de quem a confirmou.",
        params: &[
            ParamSpec {
                nome: "id",
                tipo: TipoParam::Texto,
                obrigatorio: true,
                descricao: "O id da entrega.",
            },
            ParamSpec {
                nome: "device",
                tipo: TipoParam::Texto,
                obrigatorio: false,
                descricao: "Outro dispositivo, `dispositivo:<nome>`, relacionado a sua pessoa: o \
                            pedido vai a malha dele pelo enlace. Decidido aqui, com `fabric.remote` \
                            sobre ele, e la, pelo gate dele. A resposta dele vem em `remote`.",
            },
        ],
        acesso: Acesso::Exige(Permissao::FabricSend),
        recurso: Some("id"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: fabric_status,
    },
    Command {
        nome: "stream.open",
        resumo: "Abre um fluxo — um canal ordenado de bytes, nos dois sentidos — contra um \
                 endpoint da malha que oferece a intencao, de um programa do mesmo titular. \
                 O pedido espera o aceite do dono do endpoint; a abertura efetiva reconfirma \
                 as duas decisoes. So um processo abre. Abrir nao concede nada ao outro lado: \
                 cada escrita e cada leitura sao decididas.",
        params: &[
            ParamSpec {
                nome: "endpoint",
                tipo: TipoParam::Texto,
                obrigatorio: true,
                descricao: "O endpoint de destino, como `fabric.discover` o mostrou.",
            },
            ParamSpec {
                nome: "intent",
                tipo: TipoParam::Formatado(Formato::Intencao),
                obrigatorio: true,
                descricao: "A intencao, que o endpoint tem de oferecer.",
            },
            ParamSpec {
                nome: "device",
                tipo: TipoParam::Texto,
                obrigatorio: false,
                descricao: "Outro dispositivo, `dispositivo:<nome>`, relacionado a sua pessoa: o \
                            fluxo vai ao endpoint de la, pelo enlace. Decidido aqui, com \
                            `fabric.remote` sobre ele, e la, pelo gate de la.",
            },
            ParamSpec {
                nome: "expect_key",
                tipo: TipoParam::Texto,
                obrigatorio: false,
                descricao: "So com `device` e `expect_relation`: a chave do dispositivo, em hex, \
                            como a resposta de um pedido a ele (`key`) a deu. O fluxo so abre se o \
                            nome ainda e desse dispositivo; senao, CONFLICT. So restringe: nao \
                            concede nada.",
            },
            ParamSpec {
                nome: "expect_relation",
                tipo: TipoParam::Texto,
                obrigatorio: false,
                descricao: "So com `device` e `expect_key`: a relacao, o identificador inteiro em \
                            hex, como a resposta de um pedido ao dispositivo (`relation`) a deu. O \
                            fluxo so abre se o nome ainda resolve nela; senao, CONFLICT.",
            },
            ParamSpec {
                nome: "notify",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "O descritor de um canal de eventos que este processo escuta: o kernel \
                            avisa ali, com um evento MALHA, quando a sua ponta (a abertura, dado, espaco, o fim) fica pronto. So \
                            sinaliza: cada operacao continua decidida pelo gate.",
            },
        ],
        acesso: Acesso::Exige(Permissao::FabricStream),
        recurso: Some("intent"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: stream_open,
    },
    Command {
        nome: "stream.accept",
        resumo: "Aceita o pedido de fluxo mais antigo num endpoint seu: a abertura efetiva, \
                 com a sua decisao e a de quem abriu reconfirmadas. Devolve o fluxo e quem \
                 o abriu, como o kernel o conferiu. Sem pedido e sem `wait`, `stream` vem \
                 nulo; com `wait`, espera um pedido, o fim do endpoint ou o prazo. Para \
                 recusar, aceite e feche.",
        params: &[
            ParamSpec {
                nome: "endpoint",
                tipo: TipoParam::Texto,
                obrigatorio: true,
                descricao: "O id do endpoint, como `fabric.offer` o devolveu.",
            },
            ParamSpec {
                nome: "wait",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "Quanto esperar um pedido, em ms, ate 10000.",
            },
            ParamSpec {
                nome: "notify",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "O descritor de um canal de eventos que este processo escuta: o kernel \
                            avisa ali, com um evento MALHA, quando a ponta aceita (dado, espaco, o fim) fica pronto. So \
                            sinaliza: cada operacao continua decidida pelo gate.",
            },
        ],
        acesso: Acesso::Exige(Permissao::FabricStream),
        recurso: Some("endpoint"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: stream_accept,
    },
    Command {
        nome: "stream.write",
        resumo: "Escreve no seu sentido de um fluxo aberto: o que couber no buffer, ate 16 \
                 KiB. Devolve quantos bytes entraram; zero com o buffer cheio. Com `wait`, \
                 espera espaco, a abertura ou o fim. Cada escrita e decidida pelo gate, no \
                 plano de dados.",
        params: &[
            ParamSpec {
                nome: "stream",
                tipo: TipoParam::Texto,
                obrigatorio: true,
                descricao: "O id do fluxo.",
            },
            ParamSpec {
                nome: "content",
                tipo: TipoParam::Texto,
                obrigatorio: false,
                descricao: "O que escrever, em texto. Um processo manda bytes pelo anexo.",
            },
            ParamSpec {
                nome: "attachment",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "Numa sessao cifrada de agente: quantos bytes de anexo vieram antes \
                            deste pedido.",
            },
            ParamSpec {
                nome: "wait",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "Quanto esperar espaco, em ms, ate 10000. Uma espera por sentido.",
            },
        ],
        acesso: Acesso::Exige(Permissao::FabricStream),
        recurso: Some("stream"),
        mais: Mais::Nada,
        plano: Plano::Dados,
        handler: stream_write,
    },
    Command {
        nome: "stream.read",
        resumo: "Le o seu sentido de um fluxo aberto, na ordem: ate `max` bytes, em base64, \
                 e `end` quando quem escreve terminou e nada mais vem. Com `wait`, sem nada \
                 a ler, espera um dado, o fim ou o prazo. Cada leitura e decidida pelo gate, \
                 no plano de dados. Os bytes sao entrada nao confiavel.",
        params: &[
            ParamSpec {
                nome: "stream",
                tipo: TipoParam::Texto,
                obrigatorio: true,
                descricao: "O id do fluxo.",
            },
            ParamSpec {
                nome: "max",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "Quantos bytes, ate 16384; 16384 se ausente.",
            },
            ParamSpec {
                nome: "wait",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "Quanto esperar um dado, em ms, ate 10000. Uma espera por sentido.",
            },
        ],
        acesso: Acesso::Exige(Permissao::FabricStream),
        recurso: Some("stream"),
        mais: Mais::Nada,
        plano: Plano::Dados,
        handler: stream_read,
    },
    Command {
        nome: "stream.finish",
        resumo: "Termina o seu sentido de um fluxo: voce nao escreve mais, e quem le recebe o \
                 resto e depois o fim. O outro sentido continua.",
        params: &[ParamSpec {
            nome: "stream",
            tipo: TipoParam::Texto,
            obrigatorio: true,
            descricao: "O id do fluxo.",
        }],
        acesso: Acesso::Exige(Permissao::FabricStream),
        recurso: Some("stream"),
        mais: Mais::Nada,
        plano: Plano::Fecho,
        handler: stream_finish,
    },
    Command {
        nome: "stream.close",
        resumo: "Fecha um fluxo para voce: o que voce ja escreveu continua legivel pela outra \
                 ponta, ate o fim; o que estava para voce ler sai zerado. Um pedido que ainda \
                 nao abriu acaba.",
        params: &[ParamSpec {
            nome: "stream",
            tipo: TipoParam::Texto,
            obrigatorio: true,
            descricao: "O id do fluxo.",
        }],
        acesso: Acesso::Exige(Permissao::FabricStream),
        recurso: Some("stream"),
        mais: Mais::Nada,
        plano: Plano::Fecho,
        handler: stream_close,
    },
    Command {
        nome: "stream.status",
        resumo: "O estado de um fluxo seu: pendente, aberto ou fechado, com o motivo do fim, os \
                 bytes de cada sentido e a outra ponta, como o kernel a conferiu.",
        params: &[ParamSpec {
            nome: "stream",
            tipo: TipoParam::Texto,
            obrigatorio: true,
            descricao: "O id do fluxo.",
        }],
        acesso: Acesso::Exige(Permissao::FabricStream),
        recurso: Some("stream"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: stream_status,
    },
    Command {
        nome: "disk.partitions",
        resumo: "A tabela de particoes do disco, lida da GPT.",
        params: &[],
        acesso: Acesso::Exige(Permissao::SystemRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: disk_partitions,
    },
    Command {
        nome: "btrfs.chunks",
        resumo: "O mapa de pedacos do Btrfs e a raiz da arvore de pedacos, lida por endereco logico.",
        params: &[],
        acesso: Acesso::Exige(Permissao::SystemRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: btrfs_chunks,
    },
    Command {
        nome: "btrfs.info",
        resumo: "O superbloco do sistema de arquivos da particao de dados.",
        params: &[],
        acesso: Acesso::Exige(Permissao::SystemRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: btrfs_info,
    },
    Command {
        nome: "fs.mounts",
        resumo: "O que esta montado na arvore de arquivos, e de que tipo.",
        params: &[],
        acesso: Acesso::Exige(Permissao::SystemRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: fs_mounts,
    },
    Command {
        nome: "fs.read",
        resumo: "Le um arquivo da arvore. `encoding` diz como o conteudo \
                 vem: `utf-8` quando o arquivo inteiro e texto, `base64` \
                 quando nao e.",
        params: &[
            ParamSpec {
                nome: "path",
                tipo: TipoParam::Texto,
                obrigatorio: true,
                descricao: "Caminho absoluto do arquivo.",
            },
            ParamSpec {
                nome: "offset",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "De que byte comecar (padrao: 0).",
            },
            ParamSpec {
                nome: "max",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "Quantos bytes devolver (padrao: 256, maximo: 4096). \
                            Num texto, o corte recua ate o fim de um caractere: \
                            `returned` diz quantos bytes vieram, e a leitura \
                            seguinte comeca em `offset + returned`.",
            },
        ],
        acesso: Acesso::Exige(Permissao::FsRead),
        recurso: Some("path"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: fs_read,
    },
    Command {
        nome: "fs.list",
        resumo: "Lista um diretorio da arvore de arquivos.",
        params: &[ParamSpec {
            nome: "path",
            tipo: TipoParam::Texto,
            obrigatorio: false,
            descricao: "Caminho absoluto do diretorio (padrao: /bin).",
        }],
        acesso: Acesso::Exige(Permissao::FsRead),
        recurso: Some("path"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: fs_list,
    },
    Command {
        nome: "fs.stat",
        resumo: "O que um caminho do armazem e agora: o tipo, a versao, o tamanho e o \
                 arrendamento.",
        params: &[ParamSpec {
            nome: "path",
            tipo: TipoParam::Texto,
            obrigatorio: true,
            descricao: "Caminho absoluto, abaixo de /armazem.",
        }],
        acesso: Acesso::Exige(Permissao::FsRead),
        recurso: Some("path"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: fs_stat,
    },
    Command {
        nome: "fs.write",
        resumo: "Grava um arquivo no armazem, contra a versao que voce leu: 0 cria (e recusa se ja existe), N substitui (e recusa se a versao nao e N). O conteudo vem de `content` (texto), de `draft` (um rascunho de fs.draft) ou do anexo do pedido (binario, ate 60 KiB). O pai tem de existir. Confirmado so depois de gravado. CONFLICT diz se foi a versao ou o arrendamento de outro titular.",
        params: &[
            ParamSpec {
                nome: "path",
                tipo: TipoParam::Texto,
                obrigatorio: true,
                descricao: "Caminho absoluto, abaixo de /armazem.",
            },
            ParamSpec {
                nome: "content",
                tipo: TipoParam::Texto,
                obrigatorio: false,
                descricao: "O conteudo inteiro, em texto.",
            },
            ParamSpec {
                nome: "draft",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "O rascunho a gravar inteiro, de fs.draft.",
            },
            ParamSpec {
                nome: "expect_version",
                tipo: TipoParam::Inteiro,
                obrigatorio: true,
                descricao: "A versao que voce leu; 0 para criar.",
            },
            ParamSpec {
                nome: "attachment",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "Numa sessao cifrada de agente (uma porta ou o TCP): quantos bytes de anexo vieram nos quadros de anexo antes deste pedido. Um processo manda o anexo pela chamada PEDIR_COM_ANEXO, sem este campo.",
            },
        ],
        acesso: Acesso::Exige(Permissao::FsWrite),
        recurso: Some("path"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: fs_write,
    },
    Command {
        nome: "fs.append",
        resumo: "Acrescenta ao fim de um arquivo do armazem que existe, contra a versao de agora. O que se acrescenta vem de `content` (texto) ou do anexo do pedido (binario).",
        params: &[
            ParamSpec {
                nome: "path",
                tipo: TipoParam::Texto,
                obrigatorio: true,
                descricao: "Caminho absoluto, abaixo de /armazem.",
            },
            ParamSpec {
                nome: "content",
                tipo: TipoParam::Texto,
                obrigatorio: false,
                descricao: "O texto a acrescentar.",
            },
            ParamSpec {
                nome: "expect_version",
                tipo: TipoParam::Inteiro,
                obrigatorio: true,
                descricao: "A versao de agora.",
            },
            ParamSpec {
                nome: "attachment",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "Numa sessao cifrada de agente (uma porta ou o TCP): quantos bytes de anexo vieram nos quadros de anexo antes deste pedido. Um processo manda o anexo pela chamada PEDIR_COM_ANEXO, sem este campo.",
            },
        ],
        acesso: Acesso::Exige(Permissao::FsWrite),
        recurso: Some("path"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: fs_append,
    },
    Command {
        nome: "fs.delete",
        resumo: "Apaga um arquivo do armazem, contra a versao de agora.",
        params: &[
            ParamSpec {
                nome: "path",
                tipo: TipoParam::Texto,
                obrigatorio: true,
                descricao: "Caminho absoluto, abaixo de /armazem.",
            },
            ParamSpec {
                nome: "expect_version",
                tipo: TipoParam::Inteiro,
                obrigatorio: true,
                descricao: "A versao de agora.",
            },
        ],
        acesso: Acesso::Exige(Permissao::FsWrite),
        recurso: Some("path"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: fs_delete,
    },
    Command {
        nome: "fs.mkdir",
        resumo: "Cria um diretorio no armazem. O pai tem de existir; nada e criado de passagem.",
        params: &[ParamSpec {
            nome: "path",
            tipo: TipoParam::Texto,
            obrigatorio: true,
            descricao: "Caminho absoluto, abaixo de /armazem.",
        }],
        acesso: Acesso::Exige(Permissao::FsWrite),
        recurso: Some("path"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: fs_mkdir,
    },
    Command {
        nome: "fs.rmdir",
        resumo: "Remove um diretorio vazio do armazem, contra a versao de agora.",
        params: &[
            ParamSpec {
                nome: "path",
                tipo: TipoParam::Texto,
                obrigatorio: true,
                descricao: "Caminho absoluto, abaixo de /armazem.",
            },
            ParamSpec {
                nome: "expect_version",
                tipo: TipoParam::Inteiro,
                obrigatorio: true,
                descricao: "A versao de agora.",
            },
        ],
        acesso: Acesso::Exige(Permissao::FsWrite),
        recurso: Some("path"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: fs_rmdir,
    },
    Command {
        nome: "fs.rename",
        resumo: "Move um arquivo ou diretorio do armazem (com tudo abaixo) para `to`, que nao pode existir, num pai que existe, e nao pode estar abaixo da origem. O gate decide `fs.write` nos dois caminhos; os arrendamentos de tudo abaixo de cada um contam. Cada no movido ganha versao nova.",
        params: &[
            ParamSpec {
                nome: "path",
                tipo: TipoParam::Texto,
                obrigatorio: true,
                descricao: "Caminho absoluto, abaixo de /armazem.",
            },
            ParamSpec {
                nome: "to",
                tipo: TipoParam::Texto,
                obrigatorio: true,
                descricao: "O caminho de destino, abaixo de /armazem.",
            },
            ParamSpec {
                nome: "expect_version",
                tipo: TipoParam::Inteiro,
                obrigatorio: true,
                descricao: "A versao de agora.",
            },
        ],
        acesso: Acesso::Exige(Permissao::FsWrite),
        recurso: Some("path"),
        mais: Mais::Parametro("to"),
        plano: Plano::Controle,
        handler: fs_rename,
    },
    Command {
        nome: "fs.batch",
        resumo: "Um lote de mutacoes do armazem, tudo ou nada, num registro e numa confirmacao: `ops` e uma lista de objetos com `op` (write, append, delete, mkdir, rmdir, rename), `path`, `to` (rename), `expect_version`, e o conteudo em `content` (texto), `draft`, ou `offset`/`length` no anexo do pedido. Cada operacao ve as anteriores. O gate decide `fs.write` em todos os caminhos. Ate 32 operacoes.",
        params: &[
            ParamSpec {
                nome: "ops",
                tipo: TipoParam::Lista,
                obrigatorio: true,
                descricao: "As operacoes, em ordem.",
            },
            ParamSpec {
                nome: "attachment",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "Numa sessao cifrada de agente (uma porta ou o TCP): quantos bytes de anexo vieram nos quadros de anexo antes deste pedido. Um processo manda o anexo pela chamada PEDIR_COM_ANEXO, sem este campo.",
            },
        ],
        acesso: Acesso::Exige(Permissao::FsWrite),
        recurso: None,
        mais: Mais::Lote("ops"),
        plano: Plano::Controle,
        handler: fs_batch,
    },
    Command {
        nome: "fs.draft",
        resumo: "Acrescenta o anexo do pedido (ou `content`) a um rascunho para `path` — cria um sem `draft`. Os blocos vao para o volume ja, e contam na sua cota; fs.write com `draft` grava o rascunho inteiro num lote so, e fs.restore troca `path` pela copia de seguranca que ele tem. Um rascunho sem uso some em 5 minutos.",
        params: &[
            ParamSpec {
                nome: "path",
                tipo: TipoParam::Texto,
                obrigatorio: true,
                descricao: "Caminho absoluto, abaixo de /armazem — ou /armazem, para uma copia do armazem inteiro a restaurar.",
            },
            ParamSpec {
                nome: "draft",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "O rascunho a continuar; sem ele, um novo.",
            },
            ParamSpec {
                nome: "content",
                tipo: TipoParam::Texto,
                obrigatorio: false,
                descricao: "Texto, em vez do anexo.",
            },
            ParamSpec {
                nome: "attachment",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "Numa sessao cifrada de agente (uma porta ou o TCP): quantos bytes de anexo vieram nos quadros de anexo antes deste pedido. Um processo manda o anexo pela chamada PEDIR_COM_ANEXO, sem este campo.",
            },
        ],
        acesso: Acesso::Exige(Permissao::FsWrite),
        recurso: Some("path"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: fs_draft,
    },
    Command {
        nome: "fs.discard",
        resumo: "Descarta um rascunho seu, com os blocos dele.",
        params: &[
            ParamSpec {
                nome: "path",
                tipo: TipoParam::Texto,
                obrigatorio: true,
                descricao: "Caminho absoluto, abaixo de /armazem.",
            },
            ParamSpec {
                nome: "draft",
                tipo: TipoParam::Inteiro,
                obrigatorio: true,
                descricao: "O rascunho.",
            },
        ],
        acesso: Acesso::Exige(Permissao::FsWrite),
        recurso: Some("path"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: fs_discard,
    },
    Command {
        nome: "fs.claim",
        resumo: "Arrenda um arquivo do armazem para a sua sessao: ninguem mais o muda ate voce \
                 soltar, o prazo vencer ou a sua sessao acabar. Opcional; a versao continua \
                 sendo exigida. Sem preempcao: o de outro e CONFLICT.",
        params: &[
            ParamSpec {
                nome: "path",
                tipo: TipoParam::Texto,
                obrigatorio: true,
                descricao: "Caminho absoluto do arquivo, abaixo de /armazem (pode nao existir \
                            ainda).",
            },
            ParamSpec {
                nome: "ttl_ms",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "O prazo, de 1000 a 300000 ms; 30000 se ausente. A atividade o renova.",
            },
        ],
        acesso: Acesso::Exige(Permissao::FsWrite),
        recurso: Some("path"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: fs_claim,
    },
    Command {
        nome: "fs.release",
        resumo: "Solta o arrendamento de um arquivo do armazem, se for seu.",
        params: &[ParamSpec {
            nome: "path",
            tipo: TipoParam::Texto,
            obrigatorio: true,
            descricao: "Caminho absoluto do arquivo, abaixo de /armazem.",
        }],
        acesso: Acesso::Exige(Permissao::FsWrite),
        recurso: Some("path"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: fs_release,
    },
    Command {
        nome: "fs.verify",
        resumo: "Confere o armazem abaixo de `path`: cada bloco de cada versao viva abre (a cifra autenticada confere o que o disco devolveu) e nenhum esta livre no mapa do volume. So le: nada muda, nada do conteudo sai. Diz quantos arquivos, blocos e bytes conferiu, quais nao abrem, quantos mudaram no meio e quantos blocos vivos o mapa diz livres. O alcance e o do fs.read.",
        params: &[ParamSpec {
            nome: "path",
            tipo: TipoParam::Texto,
            obrigatorio: true,
            descricao: "Onde comecar: /armazem para o armazem inteiro, ou um diretorio ou arquivo abaixo dele.",
        }],
        acesso: Acesso::Exige(Permissao::FsRead),
        recurso: Some("path"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: fs_verify,
    },
    Command {
        nome: "fs.backup",
        resumo: "A copia de seguranca de `path` — /armazem inteiro, ou um no abaixo dele —: os diretorios, os arquivos e o conteudo num instante, cifrados para esta maquina — so ela, nesta instalacao, a abre. Sem `copy`, faz a copia num rascunho seu (na sua cota, com o prazo dos rascunhos) e diz `copy`, `size` e `id`; com `copy`, devolve ate `max` bytes dela a partir de `offset`, em base64; com `copy` e `discard`, a descarta. Nao leva identidade, credencial, politica, chave nem segredo: so os dados do armazem. O alcance e o do fs.read; para voltar, fs.draft no mesmo `path` e fs.restore.",
        params: &[
            ParamSpec {
                nome: "path",
                tipo: TipoParam::Texto,
                obrigatorio: true,
                descricao: "/armazem para o armazem inteiro, ou um diretorio ou arquivo abaixo dele.",
            },
            ParamSpec {
                nome: "copy",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "A copia ja feita, para ler um pedaco ou descarta-la; sem ele, uma nova.",
            },
            ParamSpec {
                nome: "offset",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "De que byte da copia ler (padrao: 0).",
            },
            ParamSpec {
                nome: "max",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "Quantos bytes da copia devolver (padrao e maximo: 49152).",
            },
            ParamSpec {
                nome: "discard",
                tipo: TipoParam::Booleano,
                obrigatorio: false,
                descricao: "Com `copy`: descarta a copia, com os blocos dela.",
            },
        ],
        acesso: Acesso::Exige(Permissao::FsRead),
        recurso: Some("path"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: fs_backup,
    },
    Command {
        nome: "fs.restore",
        resumo: "Troca a subarvore `path` pela copia de seguranca do rascunho `draft` (enviada por fs.draft para o mesmo `path`). A copia e conferida inteira antes de qualquer mudanca — desta maquina, desta instalacao, do mesmo caminho, sem um byte fora do lugar —, e a troca e atomica: tudo ou nada, num registro so, com a auditoria. Cada no restaurado ganha versao nova, e o dono passa a ser quem restaura. So dados do armazem: nada de identidade, credencial, politica ou lapide volta. `expect_version` e a versao de `path` agora (0 se nao ha no; a raiz do armazem e 0). Os arrendamentos de outro titular abaixo de `path` recusam (CONFLICT).",
        params: &[
            ParamSpec {
                nome: "path",
                tipo: TipoParam::Texto,
                obrigatorio: true,
                descricao: "O caminho de onde a copia veio: /armazem, ou um no abaixo dele.",
            },
            ParamSpec {
                nome: "draft",
                tipo: TipoParam::Inteiro,
                obrigatorio: true,
                descricao: "O rascunho com a copia inteira, de fs.draft.",
            },
            ParamSpec {
                nome: "expect_version",
                tipo: TipoParam::Inteiro,
                obrigatorio: true,
                descricao: "A versao de `path` agora: 0 se nao existe; sempre 0 na raiz.",
            },
        ],
        acesso: Acesso::Exige(Permissao::FsRestore),
        recurso: Some("path"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: fs_restore,
    },
    Command {
        nome: "keyboard.read",
        resumo: "O que foi digitado no teclado da maquina desde a ultima leitura de quem pede, e os contadores dele. Le do historico, com um cursor por leitor: nao tira nada de ninguem.",
        params: &[ParamSpec {
            nome: "max",
            tipo: TipoParam::Inteiro,
            obrigatorio: false,
            descricao: "Quantos caracteres ler do historico, a partir do cursor de quem pede (padrao: 64, maximo: 64).",
        }],
        acesso: Acesso::Exige(Permissao::KeyboardRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: keyboard_read,
    },
    Command {
        nome: "irq.stats",
        resumo: "Contadores de interrupcoes de hardware por linha.",
        params: &[],
        acesso: Acesso::Exige(Permissao::SystemRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: irq_stats,
    },
    Command {
        nome: "traps.stats",
        resumo: "Contadores de excecoes por tipo e detalhes da ultima falha.",
        params: &[],
        acesso: Acesso::Exige(Permissao::SystemRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: traps_stats,
    },
    Command {
        nome: "debug.trigger",
        resumo: "Dispara uma excecao de proposito, para autoteste. \
                 `kind`: \"breakpoint\" e recuperavel; \"fatal\" mata o kernel \
                 e o deixa em modo post-mortem; \"stack_overflow\" estoura a \
                 pilha de um handler de excecao, com o mesmo desfecho; \
                 \"hang_core\" trava um nucleo com as interrupcoes desligadas.",
        params: &[
            ParamSpec {
                nome: "kind",
                tipo: TipoParam::Texto,
                obrigatorio: true,
                descricao: "`breakpoint`: recuperavel, o kernel segue vivo. \
                            `fatal`: provoca uma falha irrecuperavel de proposito; \
                            o kernel entra em modo post-mortem e passa a responder \
                            apenas o relatorio da falha. \
                            `stack_overflow`: estoura a pilha em que um handler \
                            de excecao roda; o relatorio diz estouro. \
                            `stack_overflow_edge` (so no ARM): o mesmo, com o \
                            `sp` na borda de baixo da guarda. \
                            `hang_core`: trava o nucleo `core` com as interrupcoes \
                            desligadas, por `ms` milissegundos (zero: para sempre).",
            },
            ParamSpec {
                nome: "core",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "Para `hang_core`: o nucleo a travar. O primeiro, o \
                            do canal, e recusado.",
            },
            ParamSpec {
                nome: "ms",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "Para `hang_core`: por quanto tempo; zero ou ausente \
                            trava para sempre. Teto de dez minutos.",
            },
        ],
        acesso: Acesso::Exige(Permissao::DebugTrigger),
        recurso: Some("kind"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: debug_trigger,
    },
    Command {
        nome: "log.tail",
        resumo: "Retorna os registros de log mais recentes, de forma estruturada.",
        params: &[
            ParamSpec {
                nome: "count",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "Quantos registros examinar, do mais recente para tras (padrao: 32).",
            },
            ParamSpec {
                nome: "min_level",
                tipo: TipoParam::Texto,
                obrigatorio: false,
                descricao: "Severidade minima: error, warn, info, debug ou trace (padrao: trace).",
            },
        ],
        acesso: Acesso::Exige(Permissao::LogRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: log_tail,
    },
    Command {
        nome: "audit.tail",
        resumo: "Os registros mais recentes da auditoria encadeada, com tudo o que entra no \
                 elo: quem, o que, o codigo, o BLAKE2s dos parametros, o elo anterior e o \
                 proprio. Basta para refazer a cadeia fora da maquina.",
        params: &[
            ParamSpec {
                nome: "count",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "Quantos registros, do mais recente para tras (padrao: 32, teto: 128).",
            },
            ParamSpec {
                nome: "after",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "So os registros depois deste numero, do mais velho para o mais novo, ate `count`: a leitura de quem acompanha a cadeia.",
            },
        ],
        acesso: Acesso::Exige(Permissao::AuditRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: audit_tail,
    },
    Command {
        nome: "audit.head",
        resumo: "A cabeca da auditoria: o elo do ultimo registro, para ancorar fora da \
                 maquina, com o numero dele, a ancora da janela guardada e quantos ha nela.",
        params: &[],
        acesso: Acesso::Exige(Permissao::AuditRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: audit_head,
    },
    Command {
        nome: "audit.verify",
        resumo: "Refaz a cadeia guardada a partir da ancora e diz se cada elo confere; se \
                 nao, o primeiro registro que nao confere.",
        params: &[],
        acesso: Acesso::Exige(Permissao::AuditRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: audit_verify,
    },
    Command {
        nome: "audit.declare",
        resumo: "Declara um fato de quem pede para a auditoria: uma alegacao, e nao um fato do \
                 kernel. O evento, o assunto e o desfecho vao, como vieram, no recurso de um \
                 registro da cadeia; o que so o kernel sabe - quem, o papel, a sessao, o \
                 processo e o programa, e o numero da decisao - vai no detalhe. Com \
                 `connection`, a declaracao se ancora numa conexao de quem declara, e o \
                 kernel escreve no detalhe o destino real dela, pela tabela da pilha; uma \
                 conexao de outro titular, ou que nao existe, e INVALID_ARGUMENT, sem dizer \
                 de quem e. Com `decision`, ela se ancora num ALLOW da propria auditoria - de \
                 quem declara, e do mesmo processo -, e o kernel escreve no detalhe o numero e \
                 o metodo dele; uma decisao de outro, de outro processo, que nao e ALLOW, que \
                 e outra declaracao, ou que saiu da janela da auditoria, e INVALID_ARGUMENT. \
                 Uma ancora so: `connection` ou `decision`. Nenhuma decisao le uma \
                 declaracao: ela nao autoriza, nao nega e nao muda nada alem do registro. \
                 Gasta a taxa do papel, como todo exercicio de autoridade.",
        params: &[
            ParamSpec {
                nome: "event",
                tipo: TipoParam::Formatado(Formato::Evento),
                obrigatorio: true,
                descricao: "O evento, `<espaco>.<nome>`: minusculas, digitos e `_`, cada parte comecando por letra, ate 32 bytes. O espaco nao e o de um comando do registro.",
            },
            ParamSpec {
                nome: "subject",
                tipo: TipoParam::Formatado(Formato::Simbolo),
                obrigatorio: true,
                descricao: "O assunto: ASCII imprimivel sem espaco, aspas, barra invertida nem `;`, de 1 a 64 bytes.",
            },
            ParamSpec {
                nome: "outcome",
                tipo: TipoParam::Formatado(Formato::Palavra),
                obrigatorio: true,
                descricao: "O desfecho: minusculas, digitos e `_`, comecando por letra, ate 24 bytes.",
            },
            ParamSpec {
                nome: "connection",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "O numero de uma conexao de quem declara: o destino real dela vai no registro.",
            },
            ParamSpec {
                nome: "decision",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "O numero de um registro ALLOW da auditoria de quem declara, do mesmo processo - a assinatura de um key.sign, por exemplo: o numero e o metodo dele vao no registro.",
            },
        ],
        acesso: Acesso::Exige(Permissao::AuditDeclare),
        // Sem recurso para o gate: a permissão não tem alcance, e nenhum
        // campo da declaração chega à decisão.
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: audit_declare,
    },
    Command {
        nome: "key.create",
        resumo: "Cria uma chave de assinatura Ed25519 da identidade de quem pede - a pessoa, o \
                 agente -, num dominio do registro de dominios (o arquivo `dominios` da configuracao) que o papel \
                 usa (linha `dominios`). A privada nasce do gerador do kernel e nunca sai \
                 dele: nenhum comando a devolve, nem a recebe. O nome, `chave:<nome>`, e do \
                 espaco da identidade de quem pede; um nome ja usado - por uma chave viva ou \
                 por uma destruida - nao se cria de novo. A chave vai para o journal cifrado \
                 antes da resposta, com a execucao que cita a decisao no mesmo registro, e \
                 volta a cada boot; sem persistencia, nenhuma nasce. Devolve a chave publica.",
        params: &[
            ParamSpec {
                nome: "key",
                tipo: TipoParam::Texto,
                obrigatorio: true,
                descricao: "A chave, `chave:<nome>`: o nome no espaco da identidade de quem pede. E o recurso que o gate decide.",
            },
            ParamSpec {
                nome: "domain",
                tipo: TipoParam::Texto,
                obrigatorio: true,
                descricao: "O dominio de assinatura: um nome do registro de dominios.",
            },
        ],
        acesso: Acesso::Exige(Permissao::KeyCreate),
        recurso: Some("key"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: key_create,
    },
    Command {
        nome: "key.read",
        resumo: "O que e publico de uma chave da identidade de quem pede: a chave publica, a \
                 impressao, o algoritmo, o dominio, a custodia e o estado - viva, destruida \
                 ou anulada. Nunca a privada. Um nome sem chave para quem pede e \
                 INVALID_ARGUMENT, com a mesma resposta se outra identidade tem uma chave com \
                 esse nome.",
        params: &[ParamSpec {
            nome: "key",
            tipo: TipoParam::Texto,
            obrigatorio: true,
            descricao: "A chave, `chave:<nome>`, no espaco da identidade de quem pede.",
        }],
        acesso: Acesso::Exige(Permissao::KeyRead),
        recurso: Some("key"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: key_read,
    },
    Command {
        nome: "key.sign",
        resumo: "Assina, com uma chave viva da identidade de quem pede, um resumo de exatamente \
                 32 bytes no dominio da chave: a assinatura Ed25519 do prefixo registrado do \
                 dominio seguido do resumo. O kernel nao sabe o que o resumo resume. Uma \
                 decisao por assinatura; no ponto de commit, a autoridade, a contencao, o \
                 papel e o dominio, e a chave, sao conferidos de novo, e o registro da \
                 execucao vai para a auditoria e para o journal antes de a assinatura sair - \
                 sem persistencia, nada se assina. Devolve a assinatura, a chave publica e o \
                 numero do registro (`record`), a ancora de uma declaracao.",
        params: &[
            ParamSpec {
                nome: "key",
                tipo: TipoParam::Texto,
                obrigatorio: true,
                descricao: "A chave, `chave:<nome>`, no espaco da identidade de quem pede.",
            },
            ParamSpec {
                nome: "domain",
                tipo: TipoParam::Texto,
                obrigatorio: true,
                descricao: "O dominio da chave, pelo nome do registro de dominios.",
            },
            ParamSpec {
                nome: "digest",
                tipo: TipoParam::Texto,
                obrigatorio: true,
                descricao: "O resumo a assinar: exatamente 32 bytes, em 64 digitos hexadecimais minusculos.",
            },
        ],
        acesso: Acesso::Exige(Permissao::KeySign),
        recurso: Some("key"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: key_sign,
    },
    Command {
        nome: "key.destroy",
        resumo: "Destroi uma chave da identidade de quem pede: a privada e apagada, e o nome \
                 fica marcado para sempre - nao se cria outra chave com ele. A publica fica, \
                 para a historia. A lapide vai para o journal: o boot nao traz a chave de \
                 volta, e uma fotografia velha do disco e recusada.",
        params: &[ParamSpec {
            nome: "key",
            tipo: TipoParam::Texto,
            obrigatorio: true,
            descricao: "A chave, `chave:<nome>`, no espaco da identidade de quem pede.",
        }],
        acesso: Acesso::Exige(Permissao::KeyDestroy),
        recurso: Some("key"),
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: key_destroy,
    },
    Command {
        nome: "policy.show",
        resumo: "A politica em vigor: cada papel com as permissoes, os recursos e a taxa; o \
                 papel da serial e o da autoridade local (o console e os processos do \
                 sistema); o limite de apertos; e se ela veio do disco ou e a de emergencia.",
        params: &[],
        acesso: Acesso::Exige(Permissao::PolicyRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: policy_show,
    },
    Command {
        nome: "security.status",
        resumo: "O tecido de seguranca: o papel com que o gate decide as leituras dele, ate onde leu a auditoria, o que perdeu, o que pediu e quantos incidentes ha.",
        params: &[],
        acesso: Acesso::Exige(Permissao::SecurityRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: security_status,
    },
    Command {
        nome: "security.incidents",
        resumo: "Os incidentes; com `id`, um inteiro: atores, deteccoes, registros, recursos, evidencia, risco, estado e acoes - cada acao com o pedido, o nivel, a decisao do gate e quem a autorizou.",
        params: &[ParamSpec {
            nome: "id",
            tipo: TipoParam::Inteiro,
            obrigatorio: false,
            descricao: "O incidente.",
        }],
        acesso: Acesso::Exige(Permissao::SecurityRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: security_incidents,
    },
    Command {
        nome: "security.events",
        resumo: "A linha do tempo de seguranca: os eventos que o tecido leu, de um ator, de um incidente, ou todos - cada um com o processo, a decisao, a correlacao e a severidade.",
        params: &[
            ParamSpec {
                nome: "principal",
                tipo: TipoParam::Texto,
                obrigatorio: false,
                descricao: "So os de uma identidade: `agent:<chave>`, `person:<id>`, `serial`, `system`, `service:nsf`.",
            },
            ParamSpec {
                nome: "incident",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "So os de um incidente.",
            },
            ParamSpec {
                nome: "max",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "Quantos, dos mais novos (padrao: 32, teto: 128).",
            },
        ],
        acesso: Acesso::Exige(Permissao::SecurityRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: security_events,
    },
    Command {
        nome: "security.explain",
        resumo: "A interpretacao de uma decisao gravada: o que o codigo quer dizer, os eventos da mesma cadeia, e - numa conexao - a resolucao de DNS que a precedeu. Nunca uma segunda decisao: quem decide e o gate.",
        params: &[ParamSpec {
            nome: "seq",
            tipo: TipoParam::Inteiro,
            obrigatorio: true,
            descricao: "O numero do registro na auditoria.",
        }],
        acesso: Acesso::Exige(Permissao::SecurityRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: security_explain,
    },
    Command {
        nome: "security.provenance",
        resumo: "A cadeia de um processo ate a identidade que a comecou - cada criador, o programa e a autoridade -, os filhos, e a rede dele: cada conexao pedida, a decisao do gate, o DNS que a precedeu e a regra do firewall.",
        params: &[
            ParamSpec {
                nome: "process",
                tipo: TipoParam::Inteiro,
                obrigatorio: true,
                descricao: "O fio do processo.",
            },
            ParamSpec {
                nome: "boot",
                tipo: TipoParam::Inteiro,
                obrigatorio: false,
                descricao: "O boot, pela contagem do tecido (padrao: o de agora).",
            },
        ],
        acesso: Acesso::Exige(Permissao::SecurityRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: security_provenance,
    },
    Command {
        nome: "security.risk",
        resumo: "O risco de uma identidade, com os fatores; o perfil de comportamento dela; e o raio do que ela ja tocou. Contexto, nunca autorizacao.",
        params: &[ParamSpec {
            nome: "principal",
            tipo: TipoParam::Texto,
            obrigatorio: true,
            descricao: "A identidade: `agent:<chave>`, `person:<id>`, `serial`, `system`.",
        }],
        acesso: Acesso::Exige(Permissao::SecurityRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: security_risk,
    },
    Command {
        nome: "security.verify",
        resumo: "Refaz a cadeia do cofre de evidencias a partir da ancora e diz se cada elo confere.",
        params: &[],
        acesso: Acesso::Exige(Permissao::SecurityRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: security_verify,
    },
    Command {
        nome: "security.metrics",
        resumo: "O custo e o efeito da seguranca, medidos: o gate (decisoes, recusas por codigo, latencia), a politica, a auditoria, o tecido (voltas, tempo de maquina, memoria, falsos positivos, contencoes desfeitas, repeticoes de recusa), a latencia da resposta, os arrendamentos soltos, por causa, a conferencia do codigo de fora da imagem (o selo e a confianca no editor), e o orcamento (`budget`): decisoes de controle (a taxa do papel), de dados e de fecho sobre um recurso ja aberto, recusas por taxa, esperas pelo caminho da auditoria, o atraso dela e o que saiu do anel antes do journal, a vazao do plano de dados e a justica entre os principais; e os fluxos (`streams`): os vivos, os remotos e o pico dos buffers contra o teto de cada sentido.",
        params: &[],
        acesso: Acesso::Exige(Permissao::SecurityRead),
        recurso: None,
        mais: Mais::Nada,
        plano: Plano::Controle,
        handler: security_metrics,
    },
];

// ---------------------------------------------------------------------------
// agent.*
// ---------------------------------------------------------------------------

fn agent_session(_params: Json, w: &mut JsonWriter) -> fmt::Result {
    // A sessão do canal que pediu. Uma pessoa no interpretador e um
    // processo não falam por canal: não têm sessão a descrever.
    let Some(sessao) = crate::autorizacao::sessao_do_canal() else {
        w.begin_object()?;
        w.key("session")?;
        w.null_value()?;
        w.field_str("error", "quem pediu nao fala por um canal do agente")?;
        return w.end_object();
    };
    let Some(canal) = super::sessao::Canal::da_sessao(sessao) else {
        w.begin_object()?;
        w.key("session")?;
        w.null_value()?;
        w.field_str("error", "a sessao nao e de um canal do agente")?;
        return w.end_object();
    };
    w.begin_object()?;
    w.field_u64("session", sessao as u64)?;
    w.field_str("transport", canal.transporte())?;
    escrever_identidade(w, sessao)?;
    // No TCP, o par da conexão: quem está do outro lado — o que a conexão
    // diz, e não quem a sessão é. Quem a sessão é, é a chave.
    if let super::sessao::Canal::Tcp(v) = canal {
        escrever_par(w, crate::rede::canal::remoto(v))?;
    }
    w.end_object()
}

/// O par de uma conexão do canal TCP, como `remote`: `a.b.c.d:porta`, ou
/// `null` sem conexão.
fn escrever_par(w: &mut JsonWriter, par: Option<([u8; 4], u16)>) -> fmt::Result {
    w.key("remote")?;
    match par {
        Some(([a, b, c, d], porta)) => w.str_value(&alloc::format!("{a}.{b}.{c}.{d}:{porta}")),
        None => w.null_value(),
    }
}

/// Quem está numa sessão: numa porta ou no TCP, o agente que provou a
/// chave; na serial, ninguém — ela é aberta, o canal de emergência. O
/// aperto do TCP cuja chave ainda não foi confirmada não diz agente
/// nenhum: quem o fez pode só ter repetido o de outro — ver
/// `agent::seguro`, a confirmação.
fn escrever_identidade(w: &mut JsonWriter, sessao: u8) -> fmt::Result {
    if sessao == super::sessao::SERIAL {
        w.field_bool("authenticated", false)?;
        w.field_bool("emergency", true)?;
        let papel = crate::autorizacao::com_politica(|p| alloc::string::String::from(p.serial()));
        return w.field_str("role", &papel);
    }
    match crate::sessoes::identidade(sessao) {
        Some(id) if !id.confirmada => {
            w.field_bool("authenticated", false)?;
            w.field_bool("confirming", true)
        }
        Some(id) => {
            w.field_bool("authenticated", true)?;
            w.field_str("agent", &id.nome)?;
            w.field_str("key", &sigilo::hex(&id.chave))?;
            w.key("role")?;
            // O papel de agora, e não o do aperto: uma atribuição vale na
            // hora — ver [`crate::autorizacao`].
            match crate::identidade::papel_do_agente(&id.chave) {
                Some(papel) => w.str_value(&papel)?,
                None => w.null_value()?,
            }
            w.field_u64("since_ms", id.desde_ms)
        }
        None => w.field_bool("authenticated", false),
    }
}

// ---------------------------------------------------------------------------
// audit.* e policy.*
// ---------------------------------------------------------------------------

/// O teto de `audit.tail`: a resposta inteira é montada na memória antes de
/// sair por uma porta, e cada registro tem perto de quinhentos bytes.
const MAIOR_CAUDA_DA_AUDITORIA: u64 = 128;

fn audit_tail(params: Json, w: &mut JsonWriter) -> fmt::Result {
    let n = params
        .member("count")
        .and_then(|v| v.as_u64())
        .unwrap_or(32)
        .min(MAIOR_CAUDA_DA_AUDITORIA) as usize;
    let depois = params.member("after").and_then(|v| v.as_u64());
    // Com a trava, só os ponteiros: os `Arc` dos registros do anel, para um
    // vetor reservado antes — nada ali pede memória —, e achados pela
    // posição, sem passar pela janela: as sequências do anel são seguidas.
    // Com `after`, os primeiros `n` depois dele; sem, os últimos `n`. Com a
    // trava solta, o JSON: a escrita vai ao canal, e o canal não é lugar de
    // segurar a trava da auditoria. Um registro que sai do anel no meio
    // continua inteiro para quem o segura — ver "O anel e a trava de quem o
    // guarda", em `politica::auditoria`.
    //
    // Até onde a cadeia está no journal — o que vem depois ainda é só da
    // memória, e uma queda de energia o leva —, lido na mesma tomada: a
    // gravada nunca passa da cadeia que se leu, e no boot, que troca a
    // cadeia pela do journal, as duas trocam juntas — ver
    // `persistencia::gravada_na_adocao`.
    let mut registros: alloc::vec::Vec<alloc::sync::Arc<politica::auditoria::Registro>> =
        alloc::vec::Vec::with_capacity(n);
    let gravada = crate::autorizacao::com_auditoria(|c| {
        match depois {
            Some(depois) => registros.extend(c.compartilhados_depois_de(depois).take(n).cloned()),
            None => registros.extend(c.ultimos_compartilhados(n).cloned()),
        }
        crate::persistencia::auditoria_gravada()
    })
    .unwrap_or_else(crate::persistencia::auditoria_gravada);
    w.begin_object()?;
    w.field_u64("durable_seq", gravada)?;
    w.key("records")?;
    w.begin_array()?;
    for r in &registros {
        let e = &r.evento;
        w.begin_object()?;
        w.field_u64("seq", r.seq)?;
        w.field_u64("ts_ms", e.ts_ms)?;
        w.field_str("holder", e.titular.nome())?;
        w.field_u64("session", u64::from(e.sessao))?;
        w.key("person_session")?;
        match &e.sessao_de_pessoa {
            Some(s) => w.str_value(&sigilo::hex_de(s))?,
            None => w.null_value()?,
        }
        w.field_str("agent", &e.agente)?;
        w.key("key")?;
        match &e.chave {
            Some(k) => w.str_value(&sigilo::hex(k))?,
            None => w.null_value()?,
        }
        w.field_str("role", &e.papel)?;
        w.field_str("method", &e.metodo)?;
        w.field_str("resource", &e.recurso)?;
        w.field_str("result", e.codigo.resultado())?;
        w.field_str("code", e.codigo.nome())?;
        w.field_str("params", &sigilo::hex(&e.parametros))?;
        w.field_str("detail", &e.detalhe)?;
        w.field_str("prev", &sigilo::hex(&r.anterior))?;
        w.field_str("link", &sigilo::hex(&r.elo))?;
        w.field_bool("durable", r.seq <= gravada)?;
        w.end_object()?;
    }
    w.end_array()?;
    w.end_object()
}

fn audit_head(_params: Json, w: &mut JsonWriter) -> fmt::Result {
    // A gravada na mesma tomada da cabeça — ver `audit_tail`.
    let estado = crate::autorizacao::com_auditoria(|c| {
        (
            c.ultima_seq(),
            c.cabeca(),
            c.ancora(),
            c.guardados(),
            crate::persistencia::auditoria_gravada(),
        )
    });
    w.begin_object()?;
    match estado {
        Some((seq, cabeca, ancora, guardados, gravada)) => {
            w.field_u64("seq", seq)?;
            w.field_str("head", &sigilo::hex(&cabeca))?;
            w.field_str("anchor", &sigilo::hex(&ancora))?;
            w.field_u64("stored", guardados as u64)?;
            w.field_u64(
                "capacity",
                crate::autorizacao::CAPACIDADE_DA_AUDITORIA as u64,
            )?;
            w.field_u64("durable_seq", gravada)?;
        }
        None => w.field_str("error", "a auditoria nao foi iniciada")?,
    }
    w.end_object()
}

/// `audit.declare`: grava a declaração de quem pede, como execução da
/// decisão do gate — ver o cabeçalho de `politica::permissao`.
///
/// O que se alega vai no **recurso**, como veio: o evento, o assunto e o
/// desfecho, separados por espaço — nenhum tem espaço, e o registro do
/// comando confere a forma de cada um antes do gate. O que só o kernel sabe
/// vai no **detalhe**: o processo e o programa (pela auditoria), a conexão
/// e o destino real dela (pela tabela da pilha, para o dono deste pedido),
/// e a decisão. Nada do que quem declara escreveu entra no detalhe: é nele
/// que se lê quem nasceu, que conexão caiu, o que o firewall cortou.
///
/// Não decide nada — a decisão foi a do gate, sobre a permissão —, e o que
/// grava só vai para a cadeia, que nenhuma decisão lê.
fn audit_declare(params: Json, w: &mut JsonWriter) -> fmt::Result {
    use crate::rede::conexoes::{self, Dono};
    use politica::Codigo;
    w.begin_object()?;
    fn texto<'a>(v: Option<Json<'a>>) -> &'a str {
        v.and_then(|v| v.as_str()).unwrap_or("")
    }
    let alegacao = alloc::format!(
        "{} {} {}",
        texto(params.member("event")),
        texto(params.member("subject")),
        texto(params.member("outcome"))
    );
    let numero = params.member("connection").and_then(|v| v.as_u64());
    let decisao = params.member("decision").and_then(|v| v.as_u64());
    // Uma âncora só: o detalhe tem teto, e uma declaração diz a que fato do
    // kernel ela se refere — a conexão, ou a decisão.
    let recusar = |w: &mut JsonWriter, detalhe: &str, motivo: &str| -> fmt::Result {
        crate::autorizacao::auditar_execucao(&alegacao, Codigo::InvalidArgument, detalhe);
        w.field_bool("declared", false)?;
        w.field_str("code", Codigo::InvalidArgument.nome())?;
        w.field_str("error", motivo)?;
        explicar_falha(w, Codigo::InvalidArgument, motivo)?;
        w.end_object()
    };
    if numero.is_some() && decisao.is_some() {
        let motivo = "uma ancora so: connection ou decision";
        return recusar(w, motivo, motivo);
    }
    let ancora = match (numero, decisao) {
        (None, Some(d)) => match crate::autorizacao::decisao_de_quem_pede(d) {
            Ok(metodo) if metodo != "audit.declare" => alloc::format!("ancorada em {d} {metodo}"),
            // Uma declaração não se ancora em outra: a âncora é um fato do
            // kernel, e outra declaração é outra alegação.
            Ok(_) => {
                return recusar(
                    w,
                    &alloc::format!("decisao {d} e outra declaracao"),
                    "uma declaracao nao se ancora em outra",
                );
            }
            Err(motivo) => {
                return recusar(
                    w,
                    &alloc::format!("decisao {d} nao e de quem declara"),
                    motivo,
                );
            }
        },
        (None, None) => alloc::string::String::from("sem conexao"),
        (Some(n), _) => match Dono::do_comando().map(|dono| conexoes::destino_para(Some(n), &dono))
        {
            Some(Ok(destino)) => alloc::format!("conexao {n} {}", destino.texto()),
            // A de outro titular e a que não existe respondem o mesmo: quem
            // declara não descobre o que é dos outros. O detalhe é curto: com
            // o processo e a decisão, cabe no teto do detalhe da auditoria.
            Some(Err(_)) | None => {
                let motivo = "a conexao nao e de quem declara, ou nao existe";
                crate::autorizacao::auditar_execucao(
                    &alegacao,
                    Codigo::InvalidArgument,
                    &alloc::format!("conexao {n} nao e de quem declara"),
                );
                w.field_bool("declared", false)?;
                w.field_str("code", Codigo::InvalidArgument.nome())?;
                w.field_str("error", motivo)?;
                explicar_falha(w, Codigo::InvalidArgument, motivo)?;
                return w.end_object();
            }
        },
    };
    let registro = crate::autorizacao::auditar_execucao(&alegacao, Codigo::Allow, &ancora);
    if registro == 0 {
        w.field_bool("declared", false)?;
        w.field_str("error", "fora de um comando autorizado")?;
        return w.end_object();
    }
    w.field_bool("declared", true)?;
    w.field_u64("record", registro)?;
    if let Some(d) = crate::autorizacao::decisao_atual() {
        w.field_u64("decision", d)?;
    }
    w.end_object()
}

/// O texto de um parâmetro, cru; vazio sem ele.
fn texto_de(v: Option<Json<'_>>) -> &str {
    v.and_then(|v| v.as_str()).unwrap_or("")
}

/// Uma operação de chave que não aconteceu depois do gate: o registro da
/// execução, com o código e o motivo, e a resposta — `campo` falso, o
/// código, o erro e a explicação.
fn falha_de_chave(
    w: &mut JsonWriter,
    campo: &str,
    recurso: &str,
    codigo: politica::Codigo,
    motivo: &str,
) -> fmt::Result {
    crate::autorizacao::auditar_execucao(recurso, codigo, motivo);
    w.field_bool(campo, false)?;
    w.field_str("code", codigo.nome())?;
    w.field_str("error", motivo)?;
    explicar_falha(w, codigo, motivo)?;
    w.end_object()
}

/// O que é público de uma chave, nos campos da resposta.
fn escrever_chave(w: &mut JsonWriter, v: &crate::chaves::Vista) -> fmt::Result {
    w.field_str(
        "key",
        &alloc::format!("{}{}", politica::arquivo::PREFIXO_DE_CHAVE, v.nome),
    )?;
    w.field_str("algorithm", crate::chaves::ALGORITMO)?;
    w.field_str("domain", &v.dominio)?;
    w.field_str("custody", v.custodia.como_str())?;
    // A custódia é do kernel; a semente, em repouso, selada no TPM.
    w.field_str("seal", if v.selada { "tpm" } else { "none" })?;
    w.field_str("state", v.estado.como_str())?;
    w.field_str("public", &sigilo::hex(&v.publica))?;
    w.field_str("fingerprint", &v.impressao())?;
    w.field_u64("created_ms", v.criada_ms)
}

/// A chave do pedido e o dono dela: o nome de `chave:<nome>`, e a
/// identidade durável de quem pede — o espaço em que o nome se resolve.
/// Nunca um dono vindo do pedido.
fn chave_de_quem_pede(
    recurso: &str,
) -> Result<(&str, alloc::string::String), crate::chaves::Falha> {
    let nome =
        politica::arquivo::nome_de_chave(recurso).ok_or(crate::chaves::Falha::Inexistente)?;
    let dono = crate::autorizacao::dono_duravel().ok_or(crate::chaves::Falha::SemDono)?;
    Ok((nome, dono))
}

/// A falha de chave como o par da recusa: o código e o motivo.
fn como_recusa(f: crate::chaves::Falha) -> (politica::Codigo, &'static str) {
    (f.codigo(), f.motivo())
}

fn key_create(params: Json, w: &mut JsonWriter) -> fmt::Result {
    use crate::chaves::{self, Falha};
    use politica::Codigo;
    w.begin_object()?;
    let recurso = texto_de(params.member("key"));
    let dominio = texto_de(params.member("domain"));
    let (nome, dono) = match chave_de_quem_pede(recurso) {
        Ok(c) => c,
        Err(f) => return falha_de_chave(w, "created", recurso, f.codigo(), f.motivo()),
    };
    // Com a ordem das gravações: a criação de outra chave com o mesmo nome,
    // a revogação do dono e uma política nova vêm antes desta inteira, ou
    // depois.
    let feito = crate::persistencia::em_ordem(|| {
        #[cfg(feature = "modo-teste")]
        crate::autorizacao::gancho_da_reconfirmacao();
        crate::autorizacao::reconfirmar()?;
        // Sem persistência, nenhuma chave nasce: um boot não a traria de
        // volta, e a assinatura também não sairia.
        crate::persistencia::exigir().map_err(|_| {
            (
                Codigo::Error,
                "sem persistencia, nenhuma chave nasce: um boot nao a traria de volta",
            )
        })?;
        if chaves::dominio(dominio).is_none() {
            return Err(como_recusa(Falha::DominioDesconhecido));
        }
        if !crate::autorizacao::usa_o_dominio(dominio) {
            return Err(como_recusa(Falha::DominioNaoUsado));
        }
        let v = chaves::criar(&dono, nome, dominio).map_err(como_recusa)?;
        // No journal antes de responder, com a execução no mesmo registro:
        // a semente selada no TPM, e o objeto selado no registro. Sem a
        // selagem ou sem a gravação, a chave sai da tabela inteira — sem
        // lápide: o nome não foi de chave nenhuma.
        //
        // A execução, com a ordem na mão, citando a decisão do gate — que
        // foi registrada antes da ordem, e pode já estar no journal: é a
        // execução que vai no registro da criação. Registrada logo antes
        // da gravação, com a entrada pronta.
        let mut registro = 0;
        let gravada = chaves::gravavel(&dono, nome)
            .ok_or("a chave criada nao esta na tabela")
            .and_then(|g| crate::persistencia::entrada_da_criacao(&g))
            .and_then(|e| {
                crate::persistencia::gravar_operacao("key.create", recurso, &mut [e], || {
                    registro = crate::autorizacao::auditar_execucao(
                        &alloc::format!("{recurso} {dominio}"),
                        Codigo::Allow,
                        &alloc::format!("criada {} {}", chaves::ALGORITMO, v.impressao()),
                    );
                    registro
                })
            });
        if let Err(m) = gravada {
            crate::log_error!(
                "chaves",
                "a criacao de {} nao ficou gravada: {}",
                recurso,
                m
            );
            chaves::desfazer_criacao(&dono, nome);
            // A execução "criada" — se a gravação a pediu antes de falhar —
            // já está na auditoria, e a chave, desfeita, não existe: o
            // desfecho diz isso depois, como a administração (A3 do
            // adversário da AUD-JUNTO).
            crate::autorizacao::auditar_execucao(
                &alloc::format!("{recurso} {dominio}"),
                Codigo::Error,
                // Curto: o detalhe da auditoria passa de 96 bytes cortado, e
                // o motivo já está no log do kernel.
                "criacao desfeita: nao gravada no journal",
            );
            return Err((
                Codigo::Error,
                "a chave nao ficou gravada no journal: nenhuma nasceu",
            ));
        }
        // A vista de agora, com a semente já selada.
        let v = chaves::ler(&dono, nome).unwrap_or(v);
        Ok((v, registro))
    });
    match feito {
        Ok((v, registro)) => {
            w.field_bool("created", true)?;
            escrever_chave(w, &v)?;
            w.field_u64("record", registro)?;
            if let Some(d) = crate::autorizacao::decisao_atual() {
                w.field_u64("decision", d)?;
            }
            w.end_object()
        }
        Err((codigo, motivo)) => falha_de_chave(w, "created", recurso, codigo, motivo),
    }
}

fn key_read(params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    let recurso = texto_de(params.member("key"));
    let lida = chave_de_quem_pede(recurso).and_then(|(nome, dono)| crate::chaves::ler(&dono, nome));
    match lida {
        Ok(v) => {
            w.field_bool("found", true)?;
            escrever_chave(w, &v)?;
            w.end_object()
        }
        Err(f) => falha_de_chave(w, "found", recurso, f.codigo(), f.motivo()),
    }
}

// O registro de uma assinatura leva o resumo inteiro: a chave de nome mais
// longo, no domínio de nome mais longo, cabe no teto do recurso da
// auditoria, e nada do resumo se corta.
const _: () = assert!(
    politica::arquivo::PREFIXO_DE_CHAVE.len()
        + politica::arquivo::MAIOR_NOME
        + 1
        + sigilo::chaves::MAIOR_NOME_DE_DOMINIO
        + 1
        + 2 * sigilo::chaves::TAM_RESUMO
        <= crate::autorizacao::MAIOR_RECURSO
);

fn key_sign(params: Json, w: &mut JsonWriter) -> fmt::Result {
    use crate::chaves::{self, Falha};
    use politica::Codigo;
    w.begin_object()?;
    let recurso = texto_de(params.member("key"));
    let dominio = texto_de(params.member("domain"));
    let (nome, dono) = match chave_de_quem_pede(recurso) {
        Ok(c) => c,
        Err(f) => return falha_de_chave(w, "signed", recurso, f.codigo(), f.motivo()),
    };
    // O resumo tem exatamente 32 bytes: com um de tamanho livre, o prefixo
    // de um domínio seguido dele poderia ser o de outro. E uma grafia só,
    // hexadecimal minúsculo: o que se assina tem uma forma, e não várias.
    let digitos = texto_de(params.member("digest"));
    let minusculo = digitos
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    let Some(resumo) = sigilo::de_hex_fixo::<32>(digitos).filter(|_| minusculo) else {
        return falha_de_chave(
            w,
            "signed",
            recurso,
            Codigo::InvalidArgument,
            "o resumo nao tem exatamente 32 bytes em 64 digitos hexadecimais minusculos",
        );
    };
    // Tudo de novo no ponto de commit, com a ordem das gravações na mão — a
    // revogação, a destruição, a anulação e a política nova gravam com ela:
    // ou esta assinatura as vê e é recusada, ou elas vêm depois dela
    // inteira.
    let feito = crate::persistencia::em_ordem(|| {
        #[cfg(feature = "modo-teste")]
        crate::autorizacao::gancho_da_reconfirmacao();
        crate::autorizacao::reconfirmar()?;
        // Sem persistência, nada se assina: o registro não chegaria ao
        // journal antes da assinatura.
        crate::persistencia::exigir().map_err(|_| {
            (
                Codigo::Error,
                "sem persistencia, nada se assina: a auditoria nao chegaria ao journal antes",
            )
        })?;
        if !crate::autorizacao::usa_o_dominio(dominio) {
            return Err(como_recusa(Falha::DominioNaoUsado));
        }
        let (privada, v, d) = chaves::para_assinar(&dono, nome, dominio).map_err(como_recusa)?;
        // O registro primeiro — o que assina, com que chave, em que domínio
        // e sobre que resumo; nunca a privada, nem a assinatura —, e no
        // journal; só então a assinatura.
        let registro = crate::autorizacao::auditar_execucao(
            &alloc::format!("{recurso} {dominio} {}", sigilo::hex(&resumo)),
            Codigo::Allow,
            &alloc::format!("assinatura {} {}", chaves::ALGORITMO, v.impressao()),
        );
        if registro == 0 {
            return Err((Codigo::Error, "fora de um comando autorizado"));
        }
        crate::persistencia::gravar_auditoria_ate(registro).map_err(|_| {
            (
                Codigo::Error,
                "a auditoria da assinatura nao chegou ao journal: nada foi assinado",
            )
        })?;
        let assinatura = privada.assinar(&d, &resumo);
        drop(privada);
        Ok((v, registro, assinatura))
    });
    match feito {
        Ok((v, registro, assinatura)) => {
            w.field_bool("signed", true)?;
            escrever_chave(w, &v)?;
            w.field_str("signature", &sigilo::hex_de(&assinatura))?;
            w.field_u64("record", registro)?;
            if let Some(d) = crate::autorizacao::decisao_atual() {
                w.field_u64("decision", d)?;
            }
            w.end_object()
        }
        Err((codigo, motivo)) => falha_de_chave(w, "signed", recurso, codigo, motivo),
    }
}

fn key_destroy(params: Json, w: &mut JsonWriter) -> fmt::Result {
    use politica::Codigo;
    w.begin_object()?;
    let recurso = texto_de(params.member("key"));
    let (nome, dono) = match chave_de_quem_pede(recurso) {
        Ok(c) => c,
        Err(f) => return falha_de_chave(w, "destroyed", recurso, f.codigo(), f.motivo()),
    };
    let feito = crate::persistencia::em_ordem(|| {
        #[cfg(feature = "modo-teste")]
        crate::autorizacao::gancho_da_reconfirmacao();
        crate::autorizacao::reconfirmar()?;
        // Sem persistência de pé, nenhuma chave morre: a destruição que não
        // ficasse gravada valeria só até o boot, e uma persistência
        // recusada — o journal que não confere — não é rebaixada por uma
        // gravação que falha atrás dela (A1 do adversário da AUD-JUNTO).
        crate::persistencia::exigir().map_err(|_| {
            (
                Codigo::Error,
                "sem persistencia, nenhuma chave morre: a destruicao nao ficaria gravada",
            )
        })?;
        let v = crate::chaves::destruir(&dono, nome).map_err(como_recusa)?;
        // A lápide no journal, com a execução — feita com a ordem na mão,
        // citando a decisão, logo antes da gravação: depois da selagem das
        // vivas para a geração seguinte, que a gravação faz antes de a
        // registrar — a execução registrada antes dela saía do anel com uma
        // enxurrada na auditoria (a I2 do adversário da AUD-JUNTO). Sem a
        // gravação, a destruição fica — a privada já foi apagada — até o
        // boot, como toda revogação que não ficou gravada; e a persistência,
        // indisponível, não deixa nada assinar até lá.
        let mut registro = 0;
        let execucao = || {
            registro = crate::autorizacao::auditar_execucao(
                recurso,
                Codigo::Allow,
                &alloc::format!("destruida {} {}", crate::chaves::ALGORITMO, v.impressao()),
            );
            registro
        };
        // A lápide que não se monta — depois de a chave já estar morta — cai
        // na mesma regra de toda falha antes da gravação: a persistência
        // indisponível e a execução na auditoria, uma vez (A2 do adversário
        // da AUD-JUNTO).
        let gravada = match crate::chaves::gravavel(&dono, nome)
            .ok_or("a chave destruida nao esta na tabela")
            .and_then(|g| crate::persistencia::entrada_da_chave_morta(&g))
        {
            Ok(e) => {
                crate::persistencia::gravar_operacao("key.destroy", recurso, &mut [e], execucao)
            }
            Err(m) => {
                crate::persistencia::falhou_a_montagem_da_operacao(m, execucao);
                Err(m)
            }
        };
        if gravada.is_err() {
            return Err((
                Codigo::Error,
                "a destruicao nao ficou gravada no journal: a chave fica destruida ate o boot",
            ));
        }
        Ok((v, registro))
    });
    match feito {
        Ok((v, registro)) => {
            w.field_bool("destroyed", true)?;
            escrever_chave(w, &v)?;
            w.field_u64("record", registro)?;
            w.end_object()
        }
        Err((codigo, motivo)) => falha_de_chave(w, "destroyed", recurso, codigo, motivo),
    }
}

/// A cadeia guardada refeita da âncora: a cabeça, ou o número do primeiro
/// registro que não confere, e quantos foram conferidos — ou que a cadeia
/// não existe.
///
/// Com a trava, só a fotografia: a âncora e os `Arc` de todos os guardados,
/// na mesma tomada, para um vetor reservado antes — nada ali pede memória.
/// A conta — o BLAKE2s de cada registro — fica para depois de soltá-la: é a
/// de `Cadeia::verificar`, sobre os mesmos registros, que não mudam depois
/// de entrar no anel; e os que saírem dele no meio da conta continuam
/// inteiros para a fotografia — ver "O anel e a trava de quem o guarda", em
/// `politica::auditoria`.
///
/// O lugar reservado é o do anel cheio: todo anel do kernel tem a
/// capacidade [`crate::autorizacao::CAPACIDADE_DA_AUDITORIA`]. Sem ele — o
/// heap sem um bloco do tamanho da fotografia, ou um anel maior que o
/// lugar, que faria o vetor crescer com a trava —, e no post-mortem, onde
/// não há gate a esperar e a memória pode ter acabado, a conta é feita com
/// a trava na mão, como antes: a resposta é a mesma, e a conta não pede
/// memória. O pedido, este, ainda pede — como todo pedido do canal, também
/// no post-mortem: o registro que o gate anexa e o texto da cabeça na
/// resposta; sem memória para eles, o pedido entra em pânico, e o
/// post-mortem acaba. A fumaça confere este caminho no kernel de produção,
/// pelas contas do alocador (`sob_falha_a_auditoria`, no `xtask`).
///
/// As duas tomadas ficam aqui, no relatório: a cadeia só é lida por quem a
/// guarda, pela persistência e pelos relatórios (`cargo xtask
/// invariantes`).
fn audit_verify(_params: Json, w: &mut JsonWriter) -> fmt::Result {
    let lugar = crate::autorizacao::CAPACIDADE_DA_AUDITORIA;
    let no_post_mortem = crate::traps::em_post_mortem();
    // Na suíte, os casos passam pela conta com a trava sem estilhaçar o heap
    // nem entrar no post-mortem.
    #[cfg(feature = "modo-teste")]
    let (lugar, no_post_mortem) = verificacao_de_teste::caminho(lugar, no_post_mortem);
    let mut fotografia: alloc::vec::Vec<alloc::sync::Arc<politica::auditoria::Registro>> =
        alloc::vec::Vec::new();
    let com_fotografia = !no_post_mortem && fotografia.try_reserve_exact(lugar).is_ok();
    let tomada = if com_fotografia {
        crate::autorizacao::com_auditoria(|c| {
            if c.guardados() > fotografia.capacity() {
                return Err(conta_com_a_trava(c));
            }
            fotografia.extend(c.ultimos_compartilhados(usize::MAX).cloned());
            Ok(ancora_da_verificacao(c))
        })
    } else {
        crate::autorizacao::com_auditoria(|c| Err(conta_com_a_trava(c)))
    };
    let verificada = tomada.map(|t| {
        #[cfg(feature = "modo-teste")]
        verificacao_de_teste::contar(t.is_ok());
        match t {
            Ok(ancora) => (
                politica::auditoria::verificar(ancora, fotografia.iter().map(|r| &**r)),
                fotografia.len(),
            ),
            Err(feita) => feita,
        }
    });
    escrever_verificacao(w, verificada)
}

/// A âncora de onde `audit.verify` refaz a cadeia: a do anel. Na suíte, um
/// caso pode pôr outra no lugar dela, nos dois caminhos — e a conta para no
/// primeiro guardado, sem que o anel mude.
fn ancora_da_verificacao(c: &politica::auditoria::Cadeia) -> [u8; 32] {
    #[cfg(feature = "modo-teste")]
    if verificacao_de_teste::ancora_trocada() {
        return verificacao_de_teste::ANCORA_TROCADA;
    }
    c.ancora()
}

/// A conta de `audit.verify` com a trava na mão — sem lugar para a
/// fotografia, com um anel maior que o lugar e no post-mortem: a de
/// `Cadeia::verificar`, a mesma da fotografia, da âncora de
/// [`ancora_da_verificacao`] sobre os guardados; e quantos são. Nada aqui
/// pede memória.
fn conta_com_a_trava(c: &politica::auditoria::Cadeia) -> (Result<[u8; 32], u64>, usize) {
    (
        politica::auditoria::verificar(ancora_da_verificacao(c), c.ultimos(usize::MAX)),
        c.guardados(),
    )
}

/// A resposta de `audit.verify` para a cadeia refeita da âncora — ver
/// [`audit_verify`].
pub(crate) fn escrever_verificacao(
    w: &mut JsonWriter,
    r: Option<(Result<[u8; 32], u64>, usize)>,
) -> fmt::Result {
    w.begin_object()?;
    match r {
        Some((Ok(cabeca), guardados)) => {
            w.field_bool("ok", true)?;
            w.field_str("head", &sigilo::hex(&cabeca))?;
            w.field_u64("checked", guardados as u64)?;
        }
        Some((Err(seq), _)) => {
            w.field_bool("ok", false)?;
            w.field_u64("failed_at", seq)?;
        }
        None => w.field_str("error", "a auditoria nao foi iniciada")?,
    }
    w.end_object()
}

/// Só na suíte: por qual caminho cada `audit.verify` passou — a fotografia,
/// com a conta fora da trava, ou a conta com a trava na mão —, e os
/// interruptores que levam os casos ao segundo sem estilhaçar o heap do
/// kernel nem entrar no post-mortem: o lugar da fotografia trocado — grande
/// demais para o alocador, ou menor que o anel — e o post-mortem visto só
/// por esta pergunta. E um terceiro, a âncora trocada, que leva a conta, em
/// qualquer caminho, a parar no primeiro guardado: a resposta da cadeia que
/// não confere, de ponta a ponta, sem mexer no anel.
///
/// As contas e os interruptores são de todo `audit.verify` do kernel, de
/// qualquer fio: hoje, só a suíte o pede — o NSF lê com `audit.tail`. Um
/// verificador em segundo plano pediria contá-los e trocá-los por fio.
#[cfg(feature = "modo-teste")]
pub(crate) mod verificacao_de_teste {
    use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

    static PELA_FOTOGRAFIA: AtomicU64 = AtomicU64::new(0);
    static COM_A_TRAVA: AtomicU64 = AtomicU64::new(0);
    /// O lugar da fotografia, em vez do do anel cheio; zero, o de sempre.
    static LUGAR: AtomicUsize = AtomicUsize::new(0);
    static NO_POST_MORTEM: AtomicBool = AtomicBool::new(false);
    static ANCORA: AtomicBool = AtomicBool::new(false);

    /// A âncora que `audit.verify` usa no lugar da do anel com o interruptor
    /// ligado: nenhum anel do kernel a tem — a gênese é de zeros, e as
    /// outras são elos —, e a conta para no primeiro guardado.
    pub const ANCORA_TROCADA: [u8; 32] = [0x5a; 32];

    /// Quantos `audit.verify` passaram pela fotografia, e quantos fizeram a
    /// conta com a trava, desde o boot.
    pub fn contas() -> (u64, u64) {
        (
            PELA_FOTOGRAFIA.load(Ordering::Acquire),
            COM_A_TRAVA.load(Ordering::Acquire),
        )
    }

    /// O lugar que `audit.verify` reserva para a fotografia, em ponteiros,
    /// em vez do do anel cheio; `None`, o de sempre.
    pub fn trocar_o_lugar(lugar: Option<usize>) {
        LUGAR.store(lugar.unwrap_or(0), Ordering::Release);
    }

    /// `audit.verify` se vê no post-mortem, ou deixa de se ver — só ele: o
    /// resto do kernel não muda.
    pub fn como_no_post_mortem(sim: bool) {
        NO_POST_MORTEM.store(sim, Ordering::Release);
    }

    /// `audit.verify` refaz a cadeia de [`ANCORA_TROCADA`], ou volta à do
    /// anel — só ele: o anel e a âncora dele não mudam.
    pub fn trocar_a_ancora(sim: bool) {
        ANCORA.store(sim, Ordering::Release);
    }

    /// Se `audit.verify` refaz a cadeia de [`ANCORA_TROCADA`].
    pub(super) fn ancora_trocada() -> bool {
        ANCORA.load(Ordering::Acquire)
    }

    /// O lugar e o post-mortem que `audit.verify` vê.
    pub(super) fn caminho(lugar: usize, no_post_mortem: bool) -> (usize, bool) {
        let trocado = LUGAR.load(Ordering::Acquire);
        (
            if trocado == 0 { lugar } else { trocado },
            no_post_mortem || NO_POST_MORTEM.load(Ordering::Acquire),
        )
    }

    /// Conta o caminho de um `audit.verify` que achou a cadeia.
    pub(super) fn contar(pela_fotografia: bool) {
        let conta = if pela_fotografia {
            &PELA_FOTOGRAFIA
        } else {
            &COM_A_TRAVA
        };
        conta.fetch_add(1, Ordering::AcqRel);
    }
}

fn policy_show(_params: Json, w: &mut JsonWriter) -> fmt::Result {
    let politica = crate::autorizacao::com_politica(Clone::clone);
    w.begin_object()?;
    w.field_str("path", crate::configuracao::Arquivo::Politica.caminho())?;
    w.field_bool("from_disk", crate::autorizacao::politica_do_disco())?;
    w.field_str("serial_role", politica.serial())?;
    w.field_str("local_role", politica.local())?;
    let apertos = politica.apertos();
    w.key("handshakes")?;
    w.begin_object()?;
    w.field_u64("max", u64::from(apertos.quantos))?;
    w.field_u64("window_ms", apertos.janela_ms)?;
    w.end_object()?;
    w.key("roles")?;
    w.begin_array()?;
    for papel in politica.papeis() {
        w.begin_object()?;
        w.field_str("name", &papel.nome)?;
        w.key("includes")?;
        w.begin_array()?;
        for incluido in &papel.inclui {
            w.str_value(incluido)?;
        }
        w.end_array()?;
        w.key("permissions")?;
        w.begin_array()?;
        for p in papel.permissoes() {
            w.str_value(p.nome())?;
        }
        w.end_array()?;
        w.key("resources")?;
        w.begin_object()?;
        for (p, prefixos) in &papel.recursos {
            w.key(p.nome())?;
            w.begin_array()?;
            for prefixo in prefixos {
                w.str_value(prefixo)?;
            }
            w.end_array()?;
        }
        w.end_object()?;
        w.key("rate")?;
        w.begin_object()?;
        w.field_u64("per_second", u64::from(papel.taxa.por_segundo))?;
        w.field_u64("burst", u64::from(papel.taxa.rajada))?;
        w.end_object()?;
        w.end_object()?;
    }
    w.end_array()?;
    w.end_object()
}

fn admin_challenge(params: Json, w: &mut JsonWriter) -> fmt::Result {
    let para = params.member("for").and_then(|v| v.as_str());
    super::administracao::desafiar(para, w)
}

/// Os parâmetros são lidos aqui, como os de todo comando; quem confere a
/// prova e executa é [`super::administracao`].
fn admin_execute(params: Json, w: &mut JsonWriter) -> fmt::Result {
    let mut buffer = [0u8; super::administracao::MAIORES_PARAMETROS];
    let pedido = super::administracao::Pedido {
        desafio: params.member("challenge").and_then(|v| v.as_u64()),
        comando: params.member("command").and_then(|v| v.as_str()),
        parametros: params
            .member("params")
            .and_then(|v| v.desescapar_em(&mut buffer)),
        administrador: params
            .member("admin")
            .and_then(|v| v.as_str())
            .and_then(sigilo::de_hex),
        prova: params
            .member("proof")
            .and_then(|v| v.as_str())
            .and_then(sigilo::de_hex),
        assinaturas: params.member("signatures").and_then(|v| v.as_str()),
    };
    super::administracao::executar(pedido, w)
}

fn agent_registry(_params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    w.key("duke_key")?;
    match crate::identidade::publica_do_duke() {
        Some(k) => w.str_value(&sigilo::hex(&k))?,
        None => w.null_value()?,
    }
    w.key("agents")?;
    w.begin_array()?;
    for a in crate::identidade::agentes() {
        w.begin_object()?;
        w.field_str("name", &a.nome)?;
        w.field_str("key", &sigilo::hex(&a.chave))?;
        w.key("role")?;
        match &a.papel {
            Some(papel) => w.str_value(papel)?,
            None => w.null_value()?,
        }
        w.field_str("origin", a.origem.como_str())?;
        w.end_object()?;
    }
    w.end_array()?;
    w.field_u64(
        "administrators",
        crate::identidade::quantos_administradores() as u64,
    )?;
    w.key("admin_operations")?;
    w.begin_array()?;
    for (nome, _) in super::administracao::operacoes() {
        w.str_value(nome)?;
    }
    w.end_array()?;
    w.field_u64(
        "admin_max_params",
        super::administracao::MAIORES_PARAMETROS as u64,
    )?;
    w.end_object()
}

fn device_registry(_params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    w.key("devices")?;
    w.begin_array()?;
    let relacoes = crate::dispositivos::relacoes();
    let mut vistos: alloc::vec::Vec<[u8; 32]> = alloc::vec::Vec::new();
    for (chave, nome, _) in &relacoes {
        if vistos.contains(chave) {
            continue;
        }
        vistos.push(*chave);
        w.begin_object()?;
        w.field_str("name", nome)?;
        w.field_str("key", &sigilo::hex(chave))?;
        w.field_bool("suspended", crate::contencao::dispositivo_suspenso(chave))?;
        w.key("relations")?;
        w.begin_array()?;
        for (_, _, r) in relacoes.iter().filter(|(k, _, _)| k == chave) {
            w.begin_object()?;
            w.field_str("relation", &politica::dispositivos::id_texto(&r.id))?;
            w.field_str("person", &sigilo::pessoas::IdPessoa(r.pessoa).texto())?;
            w.field_str("role", &r.papel)?;
            w.key("address")?;
            match &r.endereco {
                Some(e) => w.str_value(e)?,
                None => w.null_value()?,
            }
            w.end_object()?;
        }
        w.end_array()?;
        w.end_object()?;
    }
    w.end_array()?;
    w.key("revoked")?;
    w.begin_array()?;
    for k in crate::dispositivos::lapides() {
        w.str_value(&crate::identidade::impressao(&k))?;
    }
    w.end_array()?;
    // Os enlaces que chegaram, de pé agora — e quantos pedidos daqui
    // esperam um par. Volátil: nada disso é gravado.
    w.key("links")?;
    w.begin_array()?;
    for (vaga, chave, confirmada) in crate::enlace::sessoes() {
        w.begin_object()?;
        w.field_u64("slot", u64::from(vaga))?;
        w.field_str("key", &crate::identidade::impressao(&chave))?;
        w.field_bool("confirmed", confirmada)?;
        w.end_object()?;
    }
    w.end_array()?;
    w.field_u64("pending", crate::enlace::pedidos() as u64)?;
    w.field_bool(
        "listening",
        crate::dispositivos::ha_relacao() || crate::pareamento::escutando(),
    )?;
    // A cerimônia de pareamento em curso, se há uma: o lado, o passo, o
    // nome, a impressão do par e o tempo que falta. Nunca o código, o
    // nonce, o desafio ou o resumo do aperto. Volátil.
    w.key("pairing")?;
    match crate::pareamento::resumo() {
        Some(r) => {
            w.begin_object()?;
            w.field_str("side", r.lado)?;
            w.field_str("step", r.passo)?;
            w.field_str("device", &r.nome)?;
            w.key("peer")?;
            match &r.par {
                Some(p) => w.str_value(p)?,
                None => w.null_value()?,
            }
            w.field_u64("remaining_ms", r.restante_ms)?;
            w.field_str("console", &r.console)?;
            w.end_object()?;
        }
        None => w.null_value()?,
    }
    w.end_object()
}

fn person_registry(_params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    w.key("persons")?;
    w.begin_array()?;
    for p in crate::pessoas::resumos() {
        w.begin_object()?;
        w.field_str("id", &p.id.texto())?;
        w.field_str("name", &p.nome)?;
        w.field_str("role", &p.papel)?;
        w.field_str("state", p.estado.nome())?;
        w.key("sessions")?;
        w.begin_array()?;
        for (id, console, desde) in &p.sessoes {
            w.begin_object()?;
            w.field_str("session", &id.texto())?;
            w.field_str("console", &console.texto())?;
            w.field_u64("since_ms", *desde)?;
            w.end_object()?;
        }
        w.end_array()?;
        w.end_object()?;
    }
    w.end_array()?;
    w.end_object()
}

fn agent_sessions(_params: Json, w: &mut JsonWriter) -> fmt::Result {
    use crate::virtio::console;
    w.begin_object()?;
    w.key("current")?;
    match crate::autorizacao::sessao_do_canal() {
        Some(s) => w.u64_value(s as u64)?,
        None => w.null_value()?,
    }
    w.key("sessions")?;
    w.begin_array()?;
    w.begin_object()?;
    w.field_u64("session", super::sessao::SERIAL as u64)?;
    w.field_str("transport", "serial")?;
    escrever_identidade(w, super::sessao::SERIAL)?;
    w.field_u64("lost_in", super::sessao::Canal::Serial.perdidos())?;
    w.end_object()?;
    for p in 1..=console::PORTAS {
        if !console::anunciada(p) {
            continue;
        }
        let mut nome = [0u8; 32];
        let n = console::nome(p, &mut nome);
        w.begin_object()?;
        w.field_u64("session", p as u64)?;
        w.field_str("transport", "virtio-console")?;
        w.field_str("name", core::str::from_utf8(&nome[..n]).unwrap_or(""))?;
        w.field_bool("connected", console::aberta(p))?;
        w.field_u64("connections", console::geracao(p))?;
        w.field_u64("lost_in", console::perdidos(p))?;
        w.field_u64("lost_out", console::perdidos_na_saida(p))?;
        escrever_identidade(w, p)?;
        w.end_object()?;
    }
    // As vagas do canal por TCP: as mesmas sessões cifradas, numa conexão
    // que o kernel aceita na porta do canal — ver `crate::rede::canal`.
    // Sem a pilha IP no ar, não há vaga.
    if crate::rede::pilha::resumo().is_some() {
        use crate::rede::canal;
        let escutando = crate::rede::pilha::vagas_escutando();
        for v in 1..=canal::VAGAS {
            let s = canal::sessao(v);
            w.begin_object()?;
            w.field_u64("session", u64::from(s))?;
            w.field_str("transport", "tcp")?;
            w.field_u64("port", u64::from(canal::PORTA))?;
            w.field_bool("connected", canal::aberta(v))?;
            w.field_bool("listening", escutando[usize::from(v) - 1])?;
            w.field_u64("connections", canal::geracao(v))?;
            w.field_u64("lost_in", 0)?;
            w.field_u64("lost_out", canal::perdidos_na_saida(v))?;
            w.field_u64("queued_out", canal::na_saida(v) as u64)?;
            escrever_par(w, canal::remoto(v))?;
            escrever_identidade(w, s)?;
            w.end_object()?;
        }
    }
    w.end_array()?;
    let (recusados, encerradas) = crate::sessoes::contadores();
    w.field_u64("handshakes_refused", recusados)?;
    w.field_u64("sessions_ended", encerradas)?;
    let (recebidos, enviados) = console::trafego();
    w.field_u64("console_bytes_in", recebidos)?;
    w.field_u64("console_bytes_out", enviados)?;
    let (aceitas, expiradas) = crate::rede::canal::contadores();
    w.field_u64("tcp_connections_accepted", aceitas)?;
    w.field_u64("tcp_handshakes_expired", expiradas)?;
    w.end_object()
}

/// `agent.list`: quem está conectado, e o que cada um fez por último.
///
/// O comando e o momento, e nunca os parâmetros: o que um agente pediu é
/// dele — a auditoria guarda o resumo, e só quem tem `audit.read` o lê. E
/// nada das caixas de mensagem dos outros: quantas mensagens um tem diria
/// quem fala com quem.
fn agent_list(_params: Json, w: &mut JsonWriter) -> fmt::Result {
    let agora = crate::tempo::uptime_ms();
    // Um comando e o momento dele, como `{method, ago_ms}`, ou `null`.
    let feito = |w: &mut JsonWriter, chave: &str, f: Option<(&str, u64)>| -> fmt::Result {
        w.key(chave)?;
        match f {
            Some((metodo, quando)) => {
                w.begin_object()?;
                w.field_str("method", metodo)?;
                w.field_u64("ago_ms", agora.saturating_sub(quando))?;
                w.end_object()
            }
            None => w.null_value(),
        }
    };
    let conectados: alloc::vec::Vec<_> = crate::atividade::conectados().collect();
    w.begin_object()?;
    w.field_u64("connected", conectados.len() as u64)?;
    w.key("agents")?;
    w.begin_array()?;
    for (p, id) in &conectados {
        let uso = crate::atividade::uso(*p, &id.chave);
        w.begin_object()?;
        w.field_u64("session", u64::from(*p))?;
        w.field_str("name", &id.nome)?;
        match crate::identidade::papel_do_agente(&id.chave) {
            Some(papel) => w.field_str("role", &papel)?,
            None => {
                w.key("role")?;
                w.null_value()?;
            }
        }
        w.field_u64("connected_ms", agora.saturating_sub(id.desde_ms))?;
        w.field_u64(
            "leases",
            crate::coordenacao::quantos_do_agente(*p, id.chave) as u64,
        )?;
        feito(w, "last_command", uso.and_then(|u| u.comando))?;
        feito(w, "last_action", uso.and_then(|u| u.acao))?;
        w.end_object()?;
    }
    w.end_array()?;
    w.key("last")?;
    match crate::atividade::ultima() {
        Some(a) => {
            w.begin_object()?;
            w.field_str("actor", &a.rotulo)?;
            w.field_str("role", &a.papel)?;
            w.field_str("method", a.metodo)?;
            w.field_u64("ago_ms", agora.saturating_sub(a.quando_ms))?;
            w.end_object()?;
        }
        None => w.null_value()?,
    }
    if let Some((_, texto)) = crate::barra::indicador_na_tela() {
        w.field_str("indicator", &texto)?;
    }
    w.end_object()
}

fn ping(_params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    w.field_bool("pong", true)?;
    w.field_str("arch", crate::arch::nome())?;
    // Devolver o contador de log dá ao agente uma medida barata de progresso:
    // comparando duas chamadas dá para saber se o kernel esteve ativo no
    // intervalo, mesmo sem termos um timer ainda.
    w.field_u64("log_seq", crate::log::total_emitidos())?;
    w.end_object()
}

fn describe(_params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    w.field_str("protocol", "jsonrpc-2.0")?;
    w.field_str("transport", "serial-ndjson")?;
    w.field_str("kernel", env!("CARGO_PKG_NAME"))?;
    w.field_str("version", env!("CARGO_PKG_VERSION"))?;
    w.field_str("arch", crate::arch::nome())?;

    // O que o cliente deve fazer ao conectar, e por que ninguém além dele pode
    // fazer. O kernel não enxerga a conexão — não há linha de modem entre ele
    // e a serial —, então um pedaço de requisição deixado por quem desconectou
    // antes cola no primeiro pedido de quem chega. Uma linha vazia fecha esse
    // pedaço; se não havia nenhum, não custa nada.
    //
    // Vai em `describe`, e não só num comentário, porque este canal existe
    // para ser descoberto em tempo de execução: uma convenção que só está na
    // documentação é uma convenção que o agente não tem como seguir.
    w.key("on_connect")?;
    w.begin_object()?;
    w.field_str(
        "send",
        core::str::from_utf8(crate::agent::LIMPAR_AO_CONECTAR).unwrap_or("\\n"),
    )?;
    w.field_str(
        "why",
        "fecha um quadro que o cliente anterior possa ter deixado pela metade",
    )?;
    // E o que fazer com o que vier em resposta a isso.
    w.field_str(
        "expect",
        "pode vir um quadro de erro referente ao lixo anterior; case respostas por id e ignore o que nao pediu",
    )?;
    w.end_object()?;

    w.key("commands")?;
    w.begin_array()?;
    for cmd in crate::agent::registry::todos() {
        w.begin_object()?;
        w.field_str("name", cmd.nome)?;
        w.field_str("summary", cmd.resumo)?;
        // O orçamento da decisão: `control` gasta a taxa do papel; `data` e
        // `release` agem sobre um recurso já aberto — ver `registry::Plano`.
        w.field_str("plane", cmd.plano.nome())?;
        w.key("params")?;
        w.begin_array()?;
        for spec in cmd.params {
            w.begin_object()?;
            w.field_str("name", spec.nome)?;
            w.field_str("type", spec.tipo.nome())?;
            w.field_bool("required", spec.obrigatorio)?;
            w.field_str("description", spec.descricao)?;
            w.end_object()?;
        }
        w.end_array()?;
        w.end_object()?;
    }
    w.end_array()?;
    w.end_object()
}

// ---------------------------------------------------------------------------
// system.*
// ---------------------------------------------------------------------------

/// Reinicia ou desliga, pela ordem de [`crate::energia`]: a resposta diz o
/// registro do pedido, já no journal, e em quanto tempo as gravações param.
fn parar_a_maquina(acao: crate::energia::Acao, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    // Com outra a caminho, nem o registro do pedido: ele diria um pedido
    // que nao vai acontecer.
    let registro = if crate::energia::pedida().is_some() {
        0
    } else {
        crate::autorizacao::auditar_execucao(
            acao.nome(),
            politica::Codigo::Allow,
            &crate::energia::detalhe_do_pedido(acao),
        )
    };
    let feito = match crate::energia::pedida() {
        Some(_) => Err("a maquina ja esta reiniciando ou desligando"),
        None => crate::energia::preparar(acao, registro),
    };
    if let Err(motivo) = feito
        && registro != 0
    {
        // O pedido gravado, e a recusa logo depois: a cadeia diz as duas.
        crate::autorizacao::auditar_execucao(acao.nome(), politica::Codigo::Error, motivo);
    }
    match feito.map(|()| registro) {
        Ok(registro) => {
            w.field_str("action", acao.nome())?;
            w.field_str("state", acao.estado())?;
            w.field_u64("record", registro)?;
            w.field_u64("in_ms", crate::energia::ESPERA_MS)?;
        }
        Err(motivo) => {
            w.field_str("error", motivo)?;
            explicar_falha(w, politica::Codigo::Error, motivo)?;
        }
    }
    w.end_object()
}

fn system_reboot(_params: Json, w: &mut JsonWriter) -> fmt::Result {
    parar_a_maquina(crate::energia::Acao::Reiniciar, w)
}

fn system_poweroff(_params: Json, w: &mut JsonWriter) -> fmt::Result {
    parar_a_maquina(crate::energia::Acao::Desligar, w)
}

/// `update.status`: ver [`crate::slots::relatar`].
fn update_status(_params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    crate::slots::relatar(w)?;
    w.end_object()
}

/// `update.stage`: um pedaço da versão nova no slot inativo — ver
/// [`crate::slots::encenar`].
fn update_stage(params: Json, w: &mut JsonWriter) -> fmt::Result {
    use politica::Codigo;
    w.begin_object()?;
    let anexo = crate::autorizacao::tirar_anexo();
    let deslocamento = params.member("offset").and_then(|v| v.as_u64());
    let feito = match (
        deslocamento,
        anexo_declarado(params.member("attachment"), &anexo),
    ) {
        (_, Err(m)) => Err((Codigo::InvalidArgument, m.into())),
        (None, Ok(())) => Err((Codigo::InvalidArgument, "falta offset".into())),
        (Some(d), Ok(())) => crate::slots::encenar(d, &anexo).map(|r| (d, r)),
    };
    match feito {
        Ok((de, (slot, ate))) => {
            crate::autorizacao::auditar_execucao(
                slot.nome(),
                Codigo::Allow,
                &alloc::format!("{} bytes no slot inativo, de {de} a {ate}", anexo.len()),
            );
            w.field_str("slot", slot.nome())?;
            w.field_u64("offset", de)?;
            w.field_u64("written", anexo.len() as u64)?;
            w.field_u64("end", ate)?;
        }
        Err((codigo, motivo)) => {
            crate::autorizacao::auditar_execucao("", codigo, &motivo);
            w.field_str("error", &motivo)?;
            explicar_falha(w, codigo, &motivo)?;
        }
    }
    w.end_object()
}

/// `configuration.stage`: um arquivo da configuração nova, encenado só em
/// memória — ver [`crate::configuracao_nova::encenar`].
fn configuration_stage(params: Json, w: &mut JsonWriter) -> fmt::Result {
    use politica::Codigo;
    w.begin_object()?;
    let mut anexo = crate::autorizacao::tirar_anexo();
    let limpar = params.member("clear").and_then(|v| v.as_bool()) == Some(true);
    let ausente = params.member("absent").and_then(|v| v.as_bool()) == Some(true);
    let caminho = params.member("path").and_then(|v| v.as_str());
    let feito = match (
        limpar,
        caminho,
        anexo_declarado(params.member("attachment"), &anexo),
    ) {
        (_, _, Err(m)) => Err((Codigo::InvalidArgument, m.into())),
        (true, None, Ok(())) if anexo.is_empty() && !ausente => {
            crate::configuracao_nova::descartar();
            Ok((alloc::string::String::from("descartado"), 0))
        }
        (true, _, Ok(())) => Err((
            Codigo::InvalidArgument,
            "clear vai sozinho, sem path, absent nem anexo".into(),
        )),
        (false, None, Ok(())) => Err((Codigo::InvalidArgument, "falta path".into())),
        (false, Some(c), Ok(())) if ausente && !anexo.is_empty() => {
            let _ = c;
            Err((
                Codigo::InvalidArgument,
                "absent e um anexo no mesmo pedido".into(),
            ))
        }
        (false, Some(c), Ok(())) => {
            let bytes = (!ausente).then_some(&anexo[..]);
            crate::configuracao_nova::encenar(c, bytes).map(|n| {
                let privado = c == "privado" || c.starts_with("privado/");
                let o_que = match bytes {
                    None => alloc::string::String::from("ausente"),
                    Some(_) if privado => alloc::string::String::from("encenado"),
                    Some(b) => alloc::format!(
                        "{} bytes, {}",
                        b.len(),
                        crate::slots::hex(&atualizacao::configuracao::resumo_do_arquivo(b))
                    ),
                };
                (o_que, n)
            })
        }
    };
    // O anexo pode ser o registro de pessoas: a cópia encenada se zera ao
    // sair, e esta também (a revisão adversarial da I5.2, B-2).
    politica::sigiloso::zerar_bloco(&mut anexo);
    match feito {
        Ok((o_que, n)) => {
            crate::autorizacao::auditar_execucao(caminho.unwrap_or(""), Codigo::Allow, &o_que);
            w.field_str("staged", &o_que)?;
            w.field_u64("files", n as u64)?;
        }
        Err((codigo, motivo)) => {
            crate::autorizacao::auditar_execucao(caminho.unwrap_or(""), codigo, &motivo);
            w.field_str("error", &motivo)?;
            explicar_falha(w, codigo, &motivo)?;
        }
    }
    w.end_object()
}

fn system_info(_params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    w.field_str("arch", crate::arch::nome())?;
    w.field_str("kernel", env!("CARGO_PKG_NAME"))?;
    w.field_str("version", env!("CARGO_PKG_VERSION"))?;
    // A última fase completa do roteiro. Era um "0" escrito aqui à mão, e
    // continuou dizendo isso por cinco fases — ver [`crate::FASE`].
    w.field_str("phase", crate::FASE)?;
    // A versão da interface nativa — o que um programa do Duke pode pedir
    // pelo registro, e como. Ver `docs/INTERFACE.md`.
    w.field_u64(
        "native_interface",
        protocolo::usuario::nativo::VERSAO as u64,
    )?;

    // De onde veio o disco desta máquina: a imagem de produção, montada do
    // que o operador trouxe, ou a da bancada — ver `crate::imagem`. Só
    // informação: nenhuma decisão lê a marca.
    w.key("image")?;
    w.begin_object()?;
    match crate::imagem::estado() {
        crate::imagem::Estado::Marcada(m) => {
            w.field_str("kind", m.tipo.em_ingles())?;
            w.field_str("name", &m.nome)?;
            w.field_str("id", &alloc::format!("{}", crate::imagem::Id(&m.id)))?;
        }
        crate::imagem::Estado::SemMarca => w.field_str("kind", "unmarked")?,
        crate::imagem::Estado::NaoLida => w.field_str("kind", "unread")?,
        crate::imagem::Estado::Ilegivel(linha, motivo) => {
            w.field_str("kind", "invalid")?;
            w.field_u64("line", linha as u64)?;
            w.field_str("error", motivo)?;
        }
    }
    w.end_object()?;

    // A identidade do Duke: a chave pública que os agentes fixam, de onde
    // ela veio — a imagem, o selo no TPM, ou nascida neste boot —, ou por
    // que não há uma. Ver `crate::selo`.
    w.key("identity")?;
    w.begin_object()?;
    match crate::identidade::situacao_da_chave() {
        crate::identidade::SituacaoDaChave::Em(origem) => {
            w.field_str("origin", origem.como_str())?;
            w.key("key")?;
            match crate::identidade::publica_do_duke() {
                Some(k) => w.str_value(&sigilo::hex(&k))?,
                None => w.null_value()?,
            }
            // Aberta do selo com o journal, ou sem ele — reinstalação ou
            // injeção (R13-I4, A2 (b)) —, e o aviso: "nascida neste boot",
            // ou o da abertura sem estado anterior. Só sinaliza.
            if let Some(anterior) = crate::selo::estado_anterior() {
                w.field_bool("previous_state", anterior)?;
            }
            if let Some(aviso) = crate::selo::aviso() {
                w.field_str("notice", aviso)?;
            }
        }
        crate::identidade::SituacaoDaChave::Pendente => w.field_str("origin", "pending")?,
        crate::identidade::SituacaoDaChave::Sem(motivo) => {
            w.field_str("origin", "none")?;
            w.field_str("error", motivo)?;
        }
    }
    // O boot fora do conjunto vivo (R13-I4, A4 (b)): a medição deste boot
    // não é a que o journal aprova — distinto do journal recusado.
    if crate::selo::fora().is_some() {
        w.field_bool("outside_live_set", true)?;
    }
    // Na dimensão da configuração (a I5.2): o `C` que o operador escreve
    // na raiz.
    if let Some(c) = crate::selo::configuracao_a_escrever() {
        w.field_str("write_configuration", &crate::slots::hex(&c))?;
    }
    w.end_object()?;

    // O boot medido (R13-BOOT, I3): o fecho do PCR 8, o registro de eventos
    // conferido contra os PCR, e o PCR 8 contra o M deste boot. Informação,
    // como um aviso: nada recusa, nem rebaixa, por ela. Ver
    // `crate::registro_tcg`.
    crate::registro_tcg::relatar(w)?;

    let cpu = crate::arch::identificar_cpu();
    w.field_str("cpu_vendor", cpu.como_str())?;

    // Os núcleos, e o pulso de cada um. É por aqui que um agente responde
    // "um núcleo travou?" sem perguntar nada ao núcleo travado: um núcleo
    // cujo `ticks` parou de crescer está com as interrupções desligadas há
    // esse tempo todo. Tudo atômico, sem trava — ver `crate::nucleos`.
    w.field_u64("cores_online", crate::nucleos::ligados() as u64)?;
    w.field_u64("cores_beyond_limit", crate::nucleos::descartados() as u64)?;
    // Quantas vezes um núcleo mandou os outros largarem uma tradução do
    // kernel, e quantas vezes precisou reenviar o aviso a quem demorava a
    // confirmar. No ARM são sempre zero: lá o hardware difunde a
    // invalidação.
    w.field_u64(
        "remote_tlb_invalidations",
        crate::arch::invalidacoes_remotas(),
    )?;
    w.field_u64("remote_tlb_resends", crate::arch::reavisos_remotos())?;
    // Depois de uma falha fatal: quais núcleos pararam a pedido do caminho
    // de falha, e quais não responderam — como máscaras de bits.
    // Quantas vezes um núcleo acordou outro que dormia sem trabalho.
    w.field_u64("core_wakeups_sent", cutucoes_mostradas())?;
    let (parados, sem_resposta) = crate::nucleos::parada_do_fim();
    w.field_u64("fatal_stopped_mask", parados)?;
    w.field_u64("fatal_unanswered_mask", sem_resposta)?;
    w.key("cores")?;
    w.begin_array()?;
    let mut erro: Option<fmt::Error> = None;
    crate::nucleos::com_nucleos(|n| {
        if erro.is_some() {
            return;
        }
        let resultado = (|| -> fmt::Result {
            w.begin_object()?;
            w.field_u64("index", n.indice as u64)?;
            w.field_str("state", n.estado.nome())?;
            w.field_u64("hardware_id", n.hardware)?;
            w.field_u64("ticks", n.tiques)?;
            w.end_object()
        })();
        if let Err(e) = resultado {
            erro = Some(e);
        }
    });
    if let Some(e) = erro {
        return Err(e);
    }
    w.end_array()?;

    w.key("framebuffer")?;
    match crate::tela::tela_fisica() {
        Some(t) => {
            w.begin_object()?;
            w.field_u64("width", t.largura as u64)?;
            w.field_u64("height", t.altura as u64)?;
            w.field_u64("stride", t.stride as u64)?;
            w.field_u64("bytes_per_pixel", t.bytes_por_pixel as u64)?;
            w.field_str("pixel_format", t.formato.como_str())?;
            w.end_object()?;
        }
        None => w.null_value()?,
    }

    w.field_u64("uptime_ms", crate::tempo::uptime_ms())?;
    // Um reinicio ou desligamento ja pedido, a caminho: as gravacoes param
    // em meio segundo, e nenhum outro e aceito.
    w.key("power")?;
    match crate::energia::pedida() {
        Some(acao) => w.str_value(acao.estado())?,
        None => w.null_value()?,
    }
    // E como a maquina reinicia e desliga: pelo que a ACPI ou o device
    // tree descrevem. `nenhum` e uma maquina que o kernel nao desliga.
    let (reinicio, desligamento) = crate::arch::meios_da_energia();
    w.field_str("reboot_via", reinicio)?;
    w.field_str("poweroff_via", desligamento)?;
    // E o botão de energia: como a máquina avisa o aperto — ou por que não
    // avisa —, e o que veio dele. Ver `crate::botao`.
    w.key("power_button")?;
    crate::botao::escrever(w)?;
    // O relógio de parede, cru: o que o RTC diz, em segundos desde 1970.
    // Cru de propósito — o tempo que vale para prazos é o lógico, que a
    // persistência mantém e nunca volta; este é o que o hardware diz.
    w.key("rtc")?;
    match crate::hora::rtc() {
        Some(s) => w.u64_value(s)?,
        None => w.null_value()?,
    }
    // O relógio civil e o lógico: o estado, a incerteza, as marcas, as
    // fontes em resumo, a régua — ver `crate::hora::escrever`.
    w.key("time")?;
    crate::hora::escrever(w)?;
    // A persistência: se as operações de autoridade podem acontecer agora,
    // e por que não; a geração administrativa, que um signatário de quórum
    // compara com a maior que já viu; a âncora do TPM; e o tempo lógico,
    // que nunca volta.
    w.key("persistence")?;
    w.begin_object()?;
    // Os números, de uma vez: em pedaços, um registro que o coletor grave
    // no meio entraria num e não no outro — ver
    // [`crate::persistencia::relatorio`].
    let r = crate::persistencia::relatorio();
    w.field_str("state", r.estado.como_str())?;
    w.field_str("reason", r.estado.motivo())?;
    w.field_u64("generation", r.geracao)?;
    w.key("anchor")?;
    match r.ancora {
        Some(a) => w.u64_value(a)?,
        None => w.null_value()?,
    }
    w.field_u64("records", r.registros)?;
    w.field_u64("audit_records", r.de_auditoria)?;
    w.field_u64(
        "audit_durable_seq",
        crate::persistencia::auditoria_gravada(),
    )?;
    // A região do journal e quanto dela está ocupado: a compactação
    // acontece com três quartos.
    w.field_u64("region", r.regiao as u64)?;
    w.field_u64("region_used", r.usados)?;
    w.field_u64("region_sectors", r.setores)?;
    w.field_u64("compactions", r.compactacoes)?;
    // O TPM: por qual interface, e a impressão da EK com que o journal
    // fala — os oito primeiros bytes do ponto, para distinguir um TPM de
    // outro sem expor nada que importe.
    w.field_str("tpm_interface", crate::tpm::interface().unwrap_or("none"))?;
    let mut impressao = [0u8; 16];
    let ek = crate::persistencia::ponto_da_ek()
        .map(|p| {
            for (i, b) in p[..8].iter().enumerate() {
                impressao[2 * i] = b"0123456789abcdef"[(b >> 4) as usize];
                impressao[2 * i + 1] = b"0123456789abcdef"[(b & 0xF) as usize];
            }
            core::str::from_utf8(&impressao).unwrap_or("")
        })
        .unwrap_or("");
    w.field_str("tpm_ek", ek)?;
    w.field_u64("boots", r.boots)?;
    w.field_u64("clock", crate::persistencia::agora())?;
    // O que o disco confirmou: escritas e descargas. É de fora que se vê
    // uma operação de autoridade terminar numa descarga.
    let (escritas, descargas) = crate::bloco::com_o_disco(|d| d.contadores()).unwrap_or((0, 0));
    w.field_u64("disk_writes", escritas)?;
    w.field_u64("disk_flushes", descargas)?;
    w.end_object()?;
    w.field_u64("log_records", crate::log::total_emitidos())?;
    // Bytes que a porta serial nao conseguiu enviar. Diferente de zero aqui
    // quer dizer que o que se le do log esta incompleto, e e a unica forma de
    // saber disso: a espera por espaco na FIFO tem teto — sem ele o kernel
    // travaria — e o que nao coube dentro do teto e descartado.
    w.field_u64(
        "log_bytes_dropped",
        crate::serial::bytes_de_saida_perdidos(),
    )?;

    // Como um estouro de pilha se manifesta nesta máquina. Serve para
    // correlação: um agente que veja este nome aparecer em `traps.stats`
    // depois de uma falha sabe que foi a pilha, e não outra coisa.
    w.key("stack_guard")?;
    w.begin_object()?;
    w.field_str("mechanism", "guard-page")?;
    w.field_str("fault", crate::arch::falha_de_estouro_de_pilha())?;
    w.end_object()?;

    // De onde vêm as chaves efêmeras. Sem fonte, o gerador não é semeado e
    // as portas de agente recusam o aperto de mão: este campo é o que diz
    // por quê, de dentro da serial, que continua aberta.
    w.key("entropy")?;
    w.begin_object()?;
    w.field_str("source", "virtio-rng")?;
    w.field_bool("present", crate::virtio::entropia::presente())?;
    w.field_bool("generator_seeded", crate::aleatorio::semeado())?;
    match crate::virtio::entropia::entregues() {
        Some(n) => w.field_u64("bytes_delivered", n)?,
        None => {
            w.key("bytes_delivered")?;
            w.null_value()?
        }
    }
    w.end_object()?;

    w.end_object()
}

fn system_uptime(_params: Json, w: &mut JsonWriter) -> fmt::Result {
    let hz = crate::tempo::frequencia_hz();

    w.begin_object()?;
    w.field_u64("ticks", crate::tempo::ticks())?;
    w.field_u64("uptime_ms", crate::tempo::uptime_ms())?;
    w.field_u64("timer_hz", hz as u64)?;
    // Sem timer, `uptime_ms` é zero e seria indistinguível de "acabou de
    // bootar". Este campo remove a ambiguidade.
    w.field_bool("timer_active", hz > 0)?;
    w.end_object()
}

/// `time.wake`: o temporizador do processo (HO-D1) — ver
/// [`crate::temporizador`]. O gate já decidiu `time.read`; aqui só se
/// confere que quem pede é um processo, que o canal é dele e que o prazo
/// cabe. O evento que o temporizador publica só acorda: nenhuma autoridade
/// viaja com ele.
fn time_wake(params: Json, w: &mut JsonWriter) -> fmt::Result {
    use crate::autorizacao::Pedinte;
    use politica::Codigo;
    w.begin_object()?;
    let Some(Pedinte::Processo(fio)) = crate::autorizacao::pedinte() else {
        return recusa_do_temporizador(
            w,
            Codigo::DenyPermission,
            "so um processo arma um temporizador: o canal de eventos e dele",
        );
    };
    let cancelar = params.member("cancel").and_then(|v| v.as_bool()) == Some(true);
    let ms = params.member("ms").and_then(|v| v.as_u64());
    let notify = params.member("notify");
    if cancelar {
        if ms.is_some() || notify.is_some() {
            return recusa_do_temporizador(
                w,
                Codigo::InvalidArgument,
                "cancel nao leva ms nem notify",
            );
        }
        let havia = crate::temporizador::desarmar(fio);
        crate::autorizacao::auditar_execucao(
            "temporizador",
            Codigo::Allow,
            if havia { "desarmado" } else { "nada armado" },
        );
        w.field_bool("ok", true)?;
        w.field_bool("armed", false)?;
        return w.end_object();
    }
    let prazo = crate::temporizador::MENOR_PRAZO_MS..=crate::temporizador::MAIOR_PRAZO_MS;
    let Some(ms) = ms.filter(|m| prazo.contains(m)) else {
        return recusa_do_temporizador(
            w,
            Codigo::InvalidArgument,
            "ms e obrigatorio para armar, de 1 a 600000",
        );
    };
    if notify.is_none() {
        return recusa_do_temporizador(
            w,
            Codigo::InvalidArgument,
            "notify e obrigatorio para armar",
        );
    }
    let canal = match crate::aviso::canal_do_pedido(notify) {
        Ok(Some(c)) => c,
        Ok(None) => {
            return recusa_do_temporizador(w, Codigo::InvalidArgument, crate::aviso::RECUSA);
        }
        Err(m) => return recusa_do_temporizador(w, Codigo::InvalidArgument, m),
    };
    match crate::temporizador::armar(fio, canal.chave(), ms) {
        Ok(a) => {
            // O armamento no registro da execução da decisão, como a
            // designação do aviso: o prazo e o canal — o gate
            // grava o ALLOW sem os parâmetros, e sem isto não se distingue
            // armar de cancelar. O prazo vem antes do canal: o detalhe tem
            // teto (`MAIOR_DETALHE`), e o corte leva o fim do texto — um
            // nome de canal longo perde o fim dele, e não o prazo.
            crate::autorizacao::auditar_execucao(
                "temporizador",
                Codigo::Allow,
                &alloc::format!(
                    "armado: {} ms, canal {}",
                    ms,
                    crate::aviso::nome_do_canal(canal)
                ),
            );
            w.field_bool("ok", true)?;
            w.field_bool("armed", true)?;
            w.field_u64("generation", a.geracao)?;
            w.field_u64("due_ms", a.vence_em_ms)?;
            w.end_object()
        }
        Err(r) => recusa_do_temporizador(w, r.codigo(), r.motivo()),
    }
}

/// A recusa de `time.wake`: o comando falha antes de armar nada, e a falha
/// vai à auditoria como a execução da decisão — o código e o motivo, nunca o
/// que outro processo armou.
fn recusa_do_temporizador(
    w: &mut JsonWriter,
    codigo: politica::Codigo,
    motivo: &str,
) -> fmt::Result {
    crate::autorizacao::auditar_execucao("temporizador", codigo, motivo);
    recusa_de_mensagem(w, codigo, motivo)
}

/// Quantos bytes um `random.read` devolve sem `bytes`, e no máximo.
const ALEATORIOS_PADRAO: u64 = 32;
const ALEATORIOS_MAX: usize = 256;

/// Bytes do gerador do kernel — ver [`crate::aleatorio`].
///
/// # O que fica de fora da auditoria
///
/// Os bytes. A auditoria grava a decisão — quem pediu, `random.read`, o
/// resumo dos parâmetros —, e a resposta não passa por ela: um registro que
/// guardasse a chave efêmera de um aperto TLS a entregaria a quem lê a
/// auditoria. A resposta mora num texto que se apaga quando sai de cena, e a
/// cópia daqui também se apaga.
///
/// # Falhar fechado
///
/// Sem fonte de entropia, o gerador não existe, e o pedido não recebe bytes
/// de outro lugar: `ENTROPY_UNAVAILABLE`, um erro técnico — não uma recusa;
/// o gate deixou.
fn random_read(params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    let quantos = params
        .member("bytes")
        .and_then(|v| v.as_u64())
        .unwrap_or(ALEATORIOS_PADRAO);
    // Fora da faixa é erro, e não um corte calado: quem pediu 512 bytes de
    // chave não pode receber 256 sem saber.
    let Some(quantos) = usize::try_from(quantos)
        .ok()
        .filter(|q| (1..=ALEATORIOS_MAX).contains(q))
    else {
        w.field_str("error", "bytes vai de 1 a 256")?;
        return w.end_object();
    };
    let mut bytes = [0u8; ALEATORIOS_MAX];
    let r = match crate::aleatorio::preencher(&mut bytes[..quantos]) {
        Ok(()) => (|| {
            w.field_u64("bytes", quantos as u64)?;
            w.field_str("encoding", "hex")?;
            w.key("content")?;
            w.begin_str()?;
            for &b in &bytes[..quantos] {
                escrever_byte_hex(w, b)?;
            }
            w.end_str()
        })(),
        Err(crate::aleatorio::SemEntropia) => (|| {
            w.field_str(
                "error",
                "o kernel nao tem fonte de entropia: nenhum byte aleatorio sai",
            )?;
            w.field_str("code", "ENTROPY_UNAVAILABLE")
        })(),
    };
    politica::sigiloso::zerar(&mut bytes);
    r?;
    w.end_object()
}

/// `time.request`: o pedido do Roughtime para uma fonte do registro.
///
/// O gate decidiu `time.sync`. Aqui, a fonte tem de estar no registro de
/// fontes — uma fora dele não existe, e nenhuma ausência de registro dá
/// fonte a ninguém —, e o pedido sai do serviço de hora do kernel
/// ([`crate::hora::pedir`]): o nonce do kernel, ligado ao principal que o
/// gate decidiu, à fonte e à chave fixada dela. Uma recusa depois do gate
/// — fora da ordem da rodada, a tabela cheia, sem entropia — vai para a
/// auditoria como execução da decisão.
fn time_request(params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    let nome = params
        .member("source")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    match crate::hora::pedir(nome) {
        Ok(p) => {
            w.field_u64("id", p.id)?;
            w.field_str("source", p.fonte.nome())?;
            w.field_str("to", p.fonte.destino())?;
            w.field_u64("round", p.rodada)?;
            w.key("request")?;
            w.begin_str()?;
            em_base64(p.pedido.bytes(), |c| w.push_str(c))?;
            w.end_str()?;
        }
        Err(f) => {
            w.field_str("error", f.motivo())?;
            w.field_str("code", f.codigo())?;
        }
    }
    w.end_object()
}

/// `time.sync`: a resposta de uma fonte de hora, entregue para um pedido.
///
/// O gate decidiu `time.sync`. O id é de um pedido que o kernel emitiu para
/// quem entrega — nunca o de outro —, e a resposta é conferida contra o
/// registro do pedido, e não contra o que quem entrega diz dela — ver
/// [`crate::hora::entregar`]. Sem anexo, o aviso de que ela não veio.
fn time_sync(params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    let anexo = crate::autorizacao::tirar_anexo();
    let id = params.member("id").and_then(|v| v.as_u64());
    if anexo_declarado(params.member("attachment"), &anexo).is_err() {
        w.field_str("error", "o anexo nao confere com attachment")?;
        w.field_str("code", "INVALID_REQUEST")?;
        return w.end_object();
    }
    let Some(id) = id else {
        w.field_str("error", "id invalido")?;
        w.field_str("code", "INVALID_REQUEST")?;
        return w.end_object();
    };
    let pacote = (!anexo.is_empty()).then_some(&anexo[..]);
    let e = match crate::hora::entregar(id, pacote) {
        Ok(e) => e,
        Err(f) => {
            w.field_str("error", f.motivo())?;
            w.field_str("code", f.codigo())?;
            return w.end_object();
        }
    };
    drop(anexo);
    w.field_u64("id", id)?;
    w.field_str("source", e.fonte.nome())?;
    w.field_str("verdict", e.resultado.nome())?;
    let (aceita, fechado) = match e.resultado {
        crate::hora::Resultado::Aceita { prova, rtt_ms } => {
            w.field_u64("midp", prova.midp)?;
            w.field_u64("radi", u64::from(prova.radi))?;
            w.field_u64("rtt_ms", rtt_ms)?;
            (true, true)
        }
        crate::hora::Resultado::Recusada {
            tentativa, fechou, ..
        } => {
            w.field_u64("attempt", u64::from(tentativa))?;
            w.field_u64("max_attempts", u64::from(hora::pedidos::MAIS_TENTATIVAS))?;
            (false, fechou)
        }
        crate::hora::Resultado::SemResposta | crate::hora::Resultado::Vencida => (false, true),
    };
    w.field_bool("accepted", aceita)?;
    w.field_bool("closed", fechado)?;
    w.key("round")?;
    w.begin_object()?;
    w.field_u64("number", e.rodada)?;
    w.field_bool("closed", e.fechamento.is_some())?;
    if let Some(d) = &e.fechamento {
        w.field_str("outcome", crate::hora::nome_do_desfecho(d))?;
        if let hora::quorum::Desfecho::Acordo(a) = d {
            w.field_u64("coverage", a.cobertura as u64)?;
            w.field_u64("uncertainty_ms", a.incerteza_ms())?;
        }
        if let Some(motivo) = e.descartada {
            w.field_str("discarded", motivo)?;
        }
        if let Some(m) = e.mudanca {
            w.field_str("effect", crate::hora::nome_do_efeito(&m.efeito))?;
            w.field_str("state_before", m.antes.estado.nome())?;
            w.field_str("state_after", m.depois.estado.nome())?;
            w.field_bool("divergent", m.depois.divergente)?;
            w.key("pending_ms")?;
            match m.depois.pendente_ms {
                Some(p) => w.i64_value(p)?,
                None => w.null_value()?,
            }
        }
    }
    w.end_object()?;
    w.end_object()
}

fn memory_frames(_params: Json, w: &mut JsonWriter) -> fmt::Result {
    let (livres, rastreados) = crate::frames::estatisticas();

    w.begin_object()?;
    w.field_u64("frame_size", crate::frames::TAMANHO_FRAME)?;
    w.field_u64("base", crate::frames::base())?;
    w.field_u64("tracked", rastreados as u64)?;
    w.field_u64("free", livres as u64)?;
    w.field_u64("used", (rastreados - livres) as u64)?;
    w.field_u64("free_bytes", livres as u64 * crate::frames::TAMANHO_FRAME)?;

    // A cópia na escrita quebra a equivalência entre "frame usado" e "uma
    // página apontando para ele": depois de um `fork`, um frame serve dois
    // espaços de endereços. Sem estes campos, um agente vendo `used` parado
    // enquanto dois processos rodam não teria como saber se a memória está
    // sendo compartilhada ou se a contabilidade está errada.
    let (compartilhadas, resolvidas, copiadas) =
        crate::paginacao::estatisticas_de_copia_na_escrita();
    w.key("copy_on_write")?;
    w.begin_object()?;
    w.field_u64("shared_frames", crate::frames::compartilhados() as u64)?;
    w.field_u64("pages_shared", compartilhadas)?;
    w.field_u64("faults_resolved", resolvidas)?;
    // A diferença entre `faults_resolved` e `copies` é o que a cópia na
    // escrita economizou: uma resolução sem cópia é um frame de 4 KiB que
    // não foi alocado nem preenchido.
    w.field_u64("copies", copiadas)?;
    w.end_object()?;

    w.end_object()
}

// ---------------------------------------------------------------------------
// heap.*
// ---------------------------------------------------------------------------

fn heap_stats(_params: Json, w: &mut JsonWriter) -> fmt::Result {
    let e = crate::heap::estatisticas();

    w.begin_object()?;
    // A memória que cada tecla aloca: enquanto um console pede uma senha,
    // fica retida — ver `crate::rastro` (a DT-1, a 3(c)).
    w.field_bool("held", crate::rastro::retidos())?;
    w.field_u64("total_bytes", e.total as u64)?;
    w.field_u64(
        "allocated_bytes",
        crate::rastro::mostrado("heap.stats.allocated_bytes", 0, e.alocado as u64),
    )?;
    w.field_u64(
        "peak_bytes",
        crate::rastro::mostrado("heap.stats.peak_bytes", 0, e.pico as u64),
    )?;
    w.field_u64(
        "free_bytes",
        crate::rastro::mostrado("heap.stats.free_bytes", 0, e.livre as u64),
    )?;
    w.field_u64(
        "free_blocks",
        crate::rastro::mostrado("heap.stats.free_blocks", 0, e.blocos_livres as u64),
    )?;
    // A medida honesta de fragmentacao: quando o maior bloco fica muito menor
    // que o total livre, ha memoria de sobra mas nenhuma peca grande o
    // bastante para um pedido maior.
    w.field_u64(
        "largest_free_block",
        crate::rastro::mostrado("heap.stats.largest_free_block", 0, e.maior_bloco as u64),
    )?;
    w.field_u64(
        "allocations",
        crate::rastro::mostrado("heap.stats.allocations", 0, e.alocacoes),
    )?;
    w.field_u64(
        "deallocations",
        crate::rastro::mostrado("heap.stats.deallocations", 0, e.liberacoes),
    )?;
    w.field_u64("failures", e.falhas)?;
    w.end_object()
}

// ---------------------------------------------------------------------------
// paging.*
// ---------------------------------------------------------------------------

fn paging_translate(params: Json, w: &mut JsonWriter) -> fmt::Result {
    // O registro já garantiu que é inteiro; o `unwrap_or` cobre o impossível.
    let virtual_ = params
        .member("address")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);

    w.begin_object()?;
    w.field_u64("virtual", virtual_)?;
    match crate::arch::traduzir(virtual_) {
        Some(fisico) => {
            w.field_bool("mapped", true)?;
            w.field_u64("physical", fisico)?;
        }
        None => {
            // Um endereço sem tradução não é erro: é informação, e uma das
            // mais úteis que o agente pode pedir ao investigar uma falha de
            // pagina.
            w.field_bool("mapped", false)?;
            w.key("physical")?;
            w.null_value()?;
        }
    }
    w.end_object()
}

// ---------------------------------------------------------------------------
// net.*
// ---------------------------------------------------------------------------

fn net_info(_params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;

    let dados = crate::rede::placa::com_a_placa(|placa| {
        (
            placa.mac(),
            placa.contadores(),
            placa.maior_espera(),
            (placa.driver(), placa.vivo(), placa.enlace(), placa.perdas()),
        )
    });

    match dados {
        Some((mac, (transmitidos, recebidos), maior_espera, (driver, vivo, enlace, perdas))) => {
            w.field_bool("present", true)?;
            // Qual placa a pilha usa, se ela ainda responde e, numa placa
            // com cabo, se ha enlace — null na virtio, que nao tem.
            w.field_str("driver", driver)?;
            w.field_bool("alive", vivo)?;
            w.key("link")?;
            match enlace {
                Some(e) => w.bool_value(e)?,
                None => w.null_value()?,
            }
            // O que se perdeu, numa placa que conta: os quadros recebidos
            // com erro, os que nao sairam sem enlace, e os reinicios por
            // uma transmissao que nao se confirmou.
            if let Some(p) = perdas {
                w.field_u64("frames_dropped", p.descartados)?;
                w.field_u64("frames_without_link", p.sem_enlace)?;
                w.field_u64("resets", p.reinicios)?;
            }

            // O endereco vai como texto no formato em que se le um MAC, e nao
            // como seis numeros. Um agente que precise compara-lo compara uma
            // string; um humano que o leia reconhece o que esta vendo.
            w.key("mac")?;
            match mac {
                Some(mac) => escrever_mac(w, &mac)?,
                None => w.null_value()?,
            }

            w.field_u64("frames_sent", transmitidos)?;
            w.field_u64("frames_received", recebidos)?;
            w.field_u64("max_frame", crate::rede::placa::MAIOR_QUADRO as u64)?;
            // A maior espera por uma confirmação de transmissão, em voltas:
            // quão perto do teto que desliga a placa o emulador já chegou.
            w.field_u64("tx_wait_max_spins", u64::from(maior_espera))?;
            // A pilha IP: o endereço que o DHCP deu, e as conexões.
            match crate::rede::pilha::resumo() {
                Some(r) => {
                    w.field_bool("stack", true)?;
                    w.key("address")?;
                    match r.endereco {
                        Some(([a, b, c, d], prefixo)) => {
                            w.str_value(&alloc::format!("{a}.{b}.{c}.{d}/{prefixo}"))?
                        }
                        None => w.null_value()?,
                    }
                    w.key("gateway")?;
                    match r.roteador {
                        Some([a, b, c, d]) => w.str_value(&alloc::format!("{a}.{b}.{c}.{d}"))?,
                        None => w.null_value()?,
                    }
                    // Os servidores de DNS que a rede anunciou. Para quem
                    // configura um resolvedor; nao para quem decide: falar
                    // com um deles e um net.connect, e o destino precisa
                    // estar no alcance do papel como qualquer outro.
                    w.key("dns")?;
                    w.begin_array()?;
                    for [a, b, c, d] in r.dns.iter().flatten() {
                        w.str_value(&alloc::format!("{a}.{b}.{c}.{d}"))?;
                    }
                    w.end_array()?;
                    // De onde veio o endereco: o DHCP, ou o /etc/duke/rede
                    // da imagem — e, se ele nao se leu, por que.
                    w.field_str("mode", r.modo)?;
                    if let Some(motivo) = r.erro_de_configuracao {
                        w.field_str("config_error", motivo)?;
                    }
                    w.field_u64("connections", r.conexoes as u64)?;
                    w.field_u64("connections_opened", r.abertas)?;
                    // Os datagramas que chegaram a uma associação UDP de
                    // outra origem que não o destino dela, descartados.
                    w.field_u64("foreign_datagrams_dropped", r.datagramas_alheios)?;
                }
                None => w.field_bool("stack", false)?,
            }
        }
        None => w.field_bool("present", false)?,
    }

    w.end_object()
}

/// O dono do comando, o número da conexão do pedido e o destino dela — a
/// mesma conexão que o gate resolveu, ou a recusa escrita.
fn conexao_do_pedido(
    numero: Option<u64>,
    w: &mut JsonWriter,
) -> Result<
    Option<(
        crate::rede::conexoes::Dono,
        u64,
        politica::endereco::Destino,
    )>,
    fmt::Error,
> {
    let Some(dono) = crate::rede::conexoes::Dono::do_comando() else {
        w.field_str(
            "error",
            "este pedido nao vem de ninguem que possa ter conexao",
        )?;
        return Ok(None);
    };
    let Some(numero) = numero else {
        w.field_str("error", "falta o numero da conexao")?;
        return Ok(None);
    };
    // O handler só age sobre o destino que o gate decidiu: a conexão é a
    // mesma, de quem pediu — o número não volta a ser de outra.
    match crate::rede::pilha::destino_de(numero, &dono) {
        Ok(d) if crate::autorizacao::endereco_decidido(&d.texto()) => Ok(Some((dono, numero, d))),
        Ok(_) => {
            w.field_str("error", "a conexao nao e a que foi decidida")?;
            Ok(None)
        }
        Err(motivo) => {
            w.field_str("error", motivo)?;
            Ok(None)
        }
    }
}

fn net_connect(params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    let texto = params.member("to").and_then(|v| v.as_str()).unwrap_or("");
    let Some(destino) = politica::endereco::ler(texto) else {
        w.field_str(
            "error",
            "destino invalido: so `tcp:<ipv4>:<porta>` ou `udp:<ipv4>:<porta>`, na forma normal",
        )?;
        return w.end_object();
    };
    if !crate::autorizacao::endereco_decidido(&destino.texto()) {
        w.field_str("error", "o destino nao e o que foi decidido")?;
        return w.end_object();
    }
    let Some(dono) = crate::rede::conexoes::Dono::do_comando() else {
        w.field_str(
            "error",
            "este pedido nao vem de ninguem que possa ter conexao",
        )?;
        return w.end_object();
    };
    let fluxo = dono.fluxo_do_comando();
    match crate::rede::pilha::abrir(dono, destino, fluxo) {
        Ok((numero, estado)) => {
            w.field_u64("connection", numero)?;
            w.field_str("to", &destino.texto())?;
            w.field_str("state", estado.nome())?;
        }
        Err(crate::rede::pilha::BARRADO) => {
            let regra = crate::rede::pilha::barrado(&destino, &fluxo).unwrap_or(0);
            barrado(w, &destino, regra)?
        }
        Err(motivo) => falha_de_rede(w, motivo)?,
    }
    w.end_object()
}

/// Uma falha da rede depois do gate, com o código que a distingue de uma
/// recusa da política — ver [`crate::rede::pilha::codigo_da_falha`].
fn falha_de_rede(w: &mut JsonWriter, motivo: &str) -> fmt::Result {
    w.field_str("error", motivo)?;
    w.field_str("code", crate::rede::pilha::codigo_da_falha(motivo))
}

/// O firewall recusou o pedido de rede que o gate tinha permitido — a
/// regra `regra`: a recusa vai para a auditoria como execução da decisão,
/// com a regra, e para quem pediu.
fn barrado(w: &mut JsonWriter, destino: &politica::endereco::Destino, regra: u64) -> fmt::Result {
    crate::autorizacao::auditar_execucao(
        &destino.texto(),
        politica::Codigo::DenyPolicy,
        &alloc::format!("bloqueado pelo firewall, regra {regra}"),
    );
    falha_de_rede(w, crate::rede::pilha::BARRADO)?;
    w.field_u64("rule", regra)
}

// As descrições de `net.send` e `net.recv` dizem o buffer da conexão pelo
// número: quem o muda muda o texto.
const _: () = assert!(
    crate::rede::pilha::BUFFER_DA_CONEXAO == 16384,
    "as descricoes de net.send e net.recv dizem 16384"
);

fn net_send(params: Json, w: &mut JsonWriter) -> fmt::Result {
    let mut anexo = crate::autorizacao::tirar_anexo();
    let numero = params.member("connection").and_then(|v| v.as_u64());
    let declarado = anexo_declarado(params.member("attachment"), &anexo);
    // A espera antes de qualquer escrita, como a do `net.recv`: o comando
    // que suspende não responde agora — ver `rede::espera`. Só um pedido
    // que mandaria algo espera: um malformado responde na hora com o
    // motivo, em vez de ocupar a vaga da conexão. O anexo tirado aqui se
    // apaga; quem despachou guarda o dele para a reexecução.
    let mandaria = declarado.is_ok()
        && !(params.member("content").is_some() && !anexo.is_empty())
        && anexo.len() <= crate::rede::pilha::BUFFER_DA_CONEXAO;
    let espera_recusada = match params.member("wait").and_then(|v| v.as_u64()) {
        Some(ms) if ms > 0 && mandaria && crate::autorizacao::pode_suspender() => {
            match suspender_na_conexao(numero, ms, crate::rede::espera::Sentido::Escrita) {
                Ok(true) => {
                    politica::sigiloso::zerar_bloco(&mut anexo);
                    return Ok(());
                }
                Ok(false) => None,
                Err(motivo) => Some(motivo),
            }
        }
        _ => None,
    };
    w.begin_object()?;
    let mut buffer = buffer_do_texto(params.member("content"));
    let r = match espera_recusada {
        // A segunda espera de envio na mesma conexão: nada sai, e o motivo
        // diz por quê — depois da conferência de sempre da conexão.
        Some(motivo) => conexao_do_pedido(numero, w).and_then(|achou| match achou {
            Some(_) => falha_de_rede(w, motivo),
            None => Ok(()),
        }),
        None => net_send_com(params, numero, declarado, w, &anexo, &mut buffer),
    };
    politica::sigiloso::zerar_bloco(&mut buffer);
    politica::sigiloso::zerar_bloco(&mut anexo);
    r?;
    w.end_object()
}

fn net_send_com(
    params: Json,
    numero: Option<u64>,
    declarado: Result<(), &'static str>,
    w: &mut JsonWriter,
    anexo: &[u8],
    buffer: &mut [u8],
) -> fmt::Result {
    let Some((dono, numero, destino)) = conexao_do_pedido(numero, w)? else {
        return Ok(());
    };
    let dados: Result<&[u8], &'static str> = match params.member("content") {
        _ if declarado.is_err() => Err("o anexo nao confere com attachment"),
        Some(_) if !anexo.is_empty() => Err("os dados vem do anexo ou de content, nao dos dois"),
        Some(t) => t
            .desescapar_em(buffer)
            .map(str::as_bytes)
            .ok_or("o conteudo nao e texto"),
        None => Ok(anexo),
    };
    let dados = match dados {
        Ok(d) if d.len() > crate::rede::pilha::BUFFER_DA_CONEXAO => {
            w.field_str("error", "mais que o buffer da conexao num envio")?;
            return w.field_u64("max", crate::rede::pilha::BUFFER_DA_CONEXAO as u64);
        }
        Ok(d) => d,
        Err(m) => return w.field_str("error", m),
    };
    match crate::rede::pilha::mandar(numero, &dono, dados) {
        Ok((aceitos, estado)) => {
            crate::metricas::BYTES_MANDADOS
                .fetch_add(aceitos as u64, core::sync::atomic::Ordering::Relaxed);
            // Um datagrama para um destino observado fica na captura.
            if aceitos > 0 {
                crate::rede::captura::guardar(numero, &dono, &destino, true, &dados[..aceitos]);
            }
            w.field_u64("connection", numero)?;
            w.field_u64("sent", aceitos as u64)?;
            w.field_str("state", estado.nome())
        }
        Err(crate::rede::pilha::BARRADO) => {
            barrado(w, &destino, regra_da_conexao(numero, &dono, &destino))
        }
        Err(motivo) => falha_de_rede(w, motivo),
    }
}

/// A regra que barra a conexão `numero` de `dono`: a que a cortou, se uma
/// cortou — a conexão caiu quando a regra entrou —, ou a que barra o fluxo
/// dela agora, se a conexão ainda está na tabela.
fn regra_da_conexao(
    numero: u64,
    dono: &crate::rede::conexoes::Dono,
    destino: &politica::endereco::Destino,
) -> u64 {
    crate::rede::pilha::regra_que_cortou(numero, dono)
        .or_else(|| {
            crate::rede::pilha::fluxo_de(numero, dono)
                .and_then(|(_, f)| crate::rede::pilha::barrado(destino, &f))
        })
        .unwrap_or(0)
}

fn net_recv(params: Json, w: &mut JsonWriter) -> fmt::Result {
    let numero = params.member("connection").and_then(|v| v.as_u64());
    // A espera antes de qualquer escrita: o comando que suspende não
    // responde agora — ver `rede::espera`.
    let espera_recusada = match params.member("wait").and_then(|v| v.as_u64()) {
        Some(ms) if ms > 0 && crate::autorizacao::pode_suspender() => {
            match suspender_na_conexao(numero, ms, crate::rede::espera::Sentido::Leitura) {
                Ok(true) => return Ok(()),
                Ok(false) => None,
                Err(motivo) => Some(motivo),
            }
        }
        _ => None,
    };
    w.begin_object()?;
    let Some((dono, numero, destino)) = conexao_do_pedido(numero, w)? else {
        return w.end_object();
    };
    if let Some(motivo) = espera_recusada {
        falha_de_rede(w, motivo)?;
        return w.end_object();
    }
    let maximo = params
        .member("max")
        .and_then(|v| v.as_u64())
        .map_or(crate::rede::pilha::BUFFER_DA_CONEXAO, |m| {
            (m as usize).min(crate::rede::pilha::BUFFER_DA_CONEXAO)
        });
    if destino.protocolo == politica::endereco::Protocolo::Udp {
        return net_recv_datagrama(numero, &dono, &destino, maximo, w);
    }
    let (dados, estado) = match crate::rede::pilha::espiar(numero, &dono, maximo) {
        Ok(r) => r,
        Err(crate::rede::pilha::BARRADO) => {
            barrado(w, &destino, regra_da_conexao(numero, &dono, &destino))?;
            return w.end_object();
        }
        Err(motivo) => {
            falha_de_rede(w, motivo)?;
            return w.end_object();
        }
    };
    // Texto quando é texto, cortado no fim de um caractere — o pedaço do
    // seguinte fica na conexão para a próxima leitura —; base64 quando não
    // é. E base64 também quando **só** há o começo de um caractere: esperar
    // o resto prenderia esses bytes para sempre se o resto não viesse — o
    // outro lado fechou, ou mandou lixo —, e cada leitura devolveria nada.
    let (tirar, texto) = match core::str::from_utf8(&dados) {
        Ok(t) => (dados.len(), Some(t)),
        Err(e) if e.error_len().is_none() && e.valid_up_to() > 0 => {
            let n = e.valid_up_to();
            (n, core::str::from_utf8(&dados[..n]).ok())
        }
        Err(_) => (dados.len(), None),
    };
    w.field_u64("connection", numero)?;
    w.field_str("state", estado.nome())?;
    w.field_u64("returned", tirar as u64)?;
    match texto {
        Some(t) => {
            w.field_str("encoding", "utf-8")?;
            w.field_str("content", t)?;
        }
        None => {
            w.field_str("encoding", "base64")?;
            w.key("content")?;
            w.begin_str()?;
            em_base64(&dados[..tirar], |c| w.push_str(c))?;
            w.end_str()?;
        }
    }
    if tirar > 0 {
        match crate::rede::pilha::consumir(numero, &dono, tirar) {
            Ok(_) => {
                crate::metricas::BYTES_LIDOS
                    .fetch_add(tirar as u64, core::sync::atomic::Ordering::Relaxed);
            }
            Err(motivo) => falha_de_rede(w, motivo)?,
        }
    }
    w.end_object()
}

/// `net.recv` numa associação UDP: um datagrama inteiro, ou nenhum — ver
/// `rede::pilha` sobre a associação. Em texto se o datagrama inteiro é
/// texto, em base64 se não é: um datagrama não se corta no meio de um
/// caractere, porque o resto dele não vem depois. O que não cabe em `max`
/// fica na associação, e a resposta diz o tamanho em `datagram`.
fn net_recv_datagrama(
    numero: u64,
    dono: &crate::rede::conexoes::Dono,
    destino: &politica::endereco::Destino,
    maximo: usize,
    w: &mut JsonWriter,
) -> fmt::Result {
    use crate::rede::pilha::Datagrama;
    let (datagrama, estado) = match crate::rede::pilha::espiar_datagrama(numero, dono, maximo) {
        Ok(r) => r,
        Err(crate::rede::pilha::BARRADO) => {
            barrado(w, destino, regra_da_conexao(numero, dono, destino))?;
            return w.end_object();
        }
        Err(motivo) => {
            falha_de_rede(w, motivo)?;
            return w.end_object();
        }
    };
    w.field_u64("connection", numero)?;
    w.field_str("state", estado.nome())?;
    let (dados, chegou) = match datagrama {
        Datagrama::Inteiro(dados) => (dados, true),
        Datagrama::Nenhum => (alloc::vec::Vec::new(), false),
        Datagrama::Grande(tamanho) => {
            w.field_u64("returned", 0)?;
            w.field_u64("datagram", tamanho as u64)?;
            w.field_str(
                "error",
                "o proximo datagrama nao cabe em max: ele fica na conexao, com o tamanho em `datagram`",
            )?;
            return w.end_object();
        }
    };
    w.field_u64("returned", dados.len() as u64)?;
    if chegou {
        w.field_u64("datagram", dados.len() as u64)?;
    }
    match core::str::from_utf8(&dados) {
        Ok(t) => {
            w.field_str("encoding", "utf-8")?;
            w.field_str("content", t)?;
        }
        Err(_) => {
            w.field_str("encoding", "base64")?;
            w.key("content")?;
            w.begin_str()?;
            em_base64(&dados, |c| w.push_str(c))?;
            w.end_str()?;
        }
    }
    if chegou {
        match crate::rede::pilha::consumir_datagrama(numero, dono, dados.len()) {
            Ok(()) => {
                crate::metricas::BYTES_LIDOS
                    .fetch_add(dados.len() as u64, core::sync::atomic::Ordering::Relaxed);
                // O datagrama de um destino observado fica na captura.
                if let Ok(destino) = crate::rede::pilha::destino_de(numero, dono) {
                    crate::rede::captura::guardar(numero, dono, &destino, false, &dados);
                }
            }
            Err(motivo) => falha_de_rede(w, motivo)?,
        }
    }
    w.end_object()
}

/// Arma a espera de um `net.recv` — ou, no sentido da escrita, de um
/// `net.send` — na conexão `numero` e suspende o comando — ver
/// `rede::espera`. `Ok(true)` suspenso; `Ok(false)` quando há o que dizer
/// agora, ou a conexão não é a que foi decidida para quem pede — e a
/// resposta de sempre diz o quê. `Err` com o motivo de não esperar.
fn suspender_na_conexao(
    numero: Option<u64>,
    ms: u64,
    sentido: crate::rede::espera::Sentido,
) -> Result<bool, &'static str> {
    let (Some(dono), Some(numero)) = (crate::rede::conexoes::Dono::do_comando(), numero) else {
        return Ok(false);
    };
    // A mesma conferência de [`conexao_do_pedido`]: só se espera na
    // conexão que o gate decidiu.
    match crate::rede::pilha::destino_de(numero, &dono) {
        Ok(d) if crate::autorizacao::endereco_decidido(&d.texto()) => {}
        _ => return Ok(false),
    }
    let Some(espera) = crate::rede::espera::Espera::armar(numero, dono, ms, sentido)? else {
        return Ok(false);
    };
    // Não pode suspender afinal: a espera volta, e largá-la a desarma.
    Ok(crate::autorizacao::suspender(espera).is_ok())
}

fn net_close(params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    let numero = params.member("connection").and_then(|v| v.as_u64());
    let Some((dono, numero, _)) = conexao_do_pedido(numero, w)? else {
        return w.end_object();
    };
    match crate::rede::pilha::fechar(numero, &dono) {
        Ok(()) => {
            w.field_u64("connection", numero)?;
            w.field_bool("closed", true)?;
        }
        Err(motivo) => falha_de_rede(w, motivo)?,
    }
    w.end_object()
}

/// O roteador da rede em modo usuario do QEMU, e o endereco que ela da ao
/// hospede.
///
/// Padroes, e nao constantes do protocolo: sao o que ha do outro lado na
/// maquina de testes, e e util que `net.arp` sem parametro nenhum ja faca uma
/// pergunta com resposta. Quem estiver noutra rede passa os dois.
const ROTEADOR_PADRAO: [u8; 4] = [10, 0, 2, 2];
const ORIGEM_PADRAO: [u8; 4] = [10, 0, 2, 15];

/// Interpreta um IPv4 em decimal com pontos.
///
/// Escrito a mao porque sao quatro numeros e tres pontos, e porque o que
/// importa e recusar o que nao e isso: um octeto acima de 255, um campo
/// vazio, pontos a mais ou a menos. Um parser permissivo aqui produziria um
/// endereco plausivel a partir de uma string errada.
fn interpretar_ipv4(texto: &str) -> Option<[u8; 4]> {
    let mut octetos = [0u8; 4];
    let mut quantos = 0;

    for parte in texto.split('.') {
        if quantos == 4 || parte.is_empty() || parte.len() > 3 {
            return None;
        }
        let mut valor = 0u16;
        for byte in parte.bytes() {
            if !byte.is_ascii_digit() {
                return None;
            }
            valor = valor * 10 + (byte - b'0') as u16;
        }
        if valor > 255 {
            return None;
        }
        octetos[quantos] = valor as u8;
        quantos += 1;
    }

    (quantos == 4).then_some(octetos)
}

fn net_arp(params: Json, w: &mut JsonWriter) -> fmt::Result {
    let procurado = params
        .member("ip")
        .and_then(|v| v.as_str())
        .map(interpretar_ipv4);
    let origem = params
        .member("from")
        .and_then(|v| v.as_str())
        .map(interpretar_ipv4);

    w.begin_object()?;

    // Um endereco malformado e recusado antes de tocar a placa. Tratar o
    // ilegivel como o padrao faria o comando responder sobre um endereco que
    // ninguem pediu.
    let (Some(procurado), Some(origem)) = (
        procurado.unwrap_or(Some(ROTEADOR_PADRAO)),
        origem.unwrap_or(Some(ORIGEM_PADRAO)),
    ) else {
        w.field_bool("ok", false)?;
        w.field_str("error", "endereco IPv4 malformado")?;
        return w.end_object();
    };

    w.key("ip")?;
    escrever_ipv4(w, &procurado)?;

    match crate::rede::resolver(&procurado, &origem) {
        Ok(mac) => {
            w.field_bool("ok", true)?;
            w.key("mac")?;
            escrever_mac(w, &mac)?;
        }
        Err(motivo) => {
            w.field_bool("ok", false)?;
            w.field_str("error", motivo)?;
        }
    }

    w.end_object()
}

/// Escreve um IPv4 em decimal com pontos.
fn escrever_ipv4(w: &mut JsonWriter, ip: &[u8; 4]) -> fmt::Result {
    w.begin_str()?;
    for (indice, octeto) in ip.iter().enumerate() {
        if indice > 0 {
            w.push_char('.')?;
        }
        // Tres digitos bastam para um octeto, e o zero a esquerda e omitido.
        let mut restante = *octeto;
        let mut digitos = [0u8; 3];
        let mut quantos = 0;
        loop {
            digitos[quantos] = restante % 10;
            quantos += 1;
            restante /= 10;
            if restante == 0 {
                break;
            }
        }
        for digito in digitos[..quantos].iter().rev() {
            w.push_char((b'0' + digito) as char)?;
        }
    }
    w.end_str()
}

/// Escreve um endereco de placa no formato em que um MAC se le.
fn escrever_mac(w: &mut JsonWriter, mac: &[u8]) -> fmt::Result {
    w.begin_str()?;
    for (indice, byte) in mac.iter().enumerate() {
        if indice > 0 {
            w.push_char(':')?;
        }
        escrever_byte_hex(w, *byte)?;
    }
    w.end_str()
}

// ---------------------------------------------------------------------------
// video.*
// ---------------------------------------------------------------------------

/// Tamanho padrao da grade de amostragem.
///
/// Dezesseis por oito cabe numa tela de terminal e ja distingue as regioes
/// grandes de uma tela — um banner no topo, um fundo, uma faixa de cor. Quem
/// precisar de detalhe pede mais.
const COLUNAS_PADRAO: u64 = 16;
const LINHAS_PADRAO: u64 = 8;
/// Teto da grade. Sessenta e quatro por sessenta e quatro sao quatro mil
/// cores, ja perto do que vale mandar por um canal serial.
const MAX_GRADE: u64 = 64;

/// Amostra a tela numa grade de cores.
///
/// # Por que uma grade, e nao os pixels
///
/// Porque um agente nao tem olhos, e porque a tela inteira sao milhoes de
/// pixels que nao cabem numa resposta. O que ele precisa responder e "foi
/// desenhado o que eu mandei desenhar?", e para isso uma amostra grosseira
/// basta: ela distingue um fundo de uma faixa, e um retangulo de nada.
///
/// A amostra e por ponto, e nao por media da regiao. A media suavizaria
/// justamente a borda entre duas cores, que e o que se quer enxergar.
/// O mapa de pedaços, e o primeiro nó lido por endereço lógico.
///
/// Os dois juntos porque é o segundo que prova o primeiro: o endereço da raiz
/// da árvore de pedaços vem do superbloco em forma lógica, e só dá para
/// lê-lo depois de o mapa traduzir. Um nó que volta com a soma certa e o
/// endereço que ele mesmo afirma é a tradução tendo funcionado.
fn btrfs_chunks(_params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;

    let tabela = match crate::particoes::varrer() {
        Ok(t) => t,
        Err(motivo) => {
            w.field_str("error", motivo)?;
            return w.end_object();
        }
    };
    let Some(particao) = tabela.primeira(crate::particoes::Tipo::Dados) else {
        w.field_str("error", "nao ha particao de dados no disco")?;
        return w.end_object();
    };

    let volume = match crate::vfs::btrfs::Volume::abrir(particao.primeiro) {
        Ok(v) => v,
        Err(motivo) => {
            w.field_str("error", motivo)?;
            return w.end_object();
        }
    };

    w.key("chunks")?;
    w.begin_array()?;
    for pedaco in volume.mapa.iter() {
        w.begin_object()?;
        w.field_u64("logical", pedaco.logico)?;
        w.field_u64("length", pedaco.tamanho)?;
        w.field_u64("physical", pedaco.fisico)?;
        w.field_u64("type", pedaco.tipo)?;
        w.field_u64("stripes", u64::from(pedaco.faixas))?;
        w.end_object()?;
    }
    w.end_array()?;

    let mut bloco = alloc::vec![0u8; volume.superbloco.tamanho_de_no as usize];

    // A raiz da árvore de raízes, e não mais a de pedaços: ela mora em
    // metadados, cujo pedaço tem endereço lógico e físico diferentes. Lê-la é
    // a tradução funcionando de verdade, e não por coincidência de disposição.
    match volume.ler_no(volume.superbloco.raiz, &mut bloco) {
        Ok(cabecalho) => {
            w.key("root_tree_node")?;
            w.begin_object()?;
            w.field_u64("logical", cabecalho.endereco)?;
            w.field_u64(
                "physical",
                volume.mapa.traduzir(cabecalho.endereco).unwrap_or(0),
            )?;
            w.field_u64("generation", cabecalho.geracao)?;
            w.field_u64("owner", cabecalho.dono)?;
            w.field_u64("items", u64::from(cabecalho.itens))?;
            w.field_u64("level", u64::from(cabecalho.nivel))?;
            w.end_object()?;

            // E as raízes das outras árvores, percorridas pela árvore de
            // raízes inteira — que pode ter mais de um nível, e tem assim
            // que o sistema de arquivos passa de um punhado de arquivos.
            // Ler só o nó de topo mostraria as raízes do primeiro nó e
            // omitiria as outras, sem nenhum sinal de que faltou algo.
            let mut raizes = alloc::vec::Vec::new();
            let percurso = volume.percorrer(
                volume.superbloco.raiz,
                crate::vfs::btrfs::folha::Chave {
                    objeto: 0,
                    tipo: 0,
                    offset: 0,
                },
                |item| {
                    if item.chave.tipo == crate::vfs::btrfs::folha::tipo::RAIZ {
                        raizes.push((
                            item.chave.objeto,
                            crate::vfs::btrfs::raiz_da_arvore(item.dados).unwrap_or(0),
                        ));
                    }
                    crate::vfs::btrfs::Passo::Segue
                },
            );

            w.key("roots")?;
            w.begin_array()?;
            for (arvore, bytenr) in &raizes {
                w.begin_object()?;
                w.field_u64("tree", *arvore)?;
                w.field_u64("bytenr", *bytenr)?;
                // O nível de cada árvore, que é o que diz se a descida está
                // sendo exercitada de verdade ou se tudo cabe numa folha.
                w.field_u64(
                    "level",
                    u64::from(volume.nivel_da_arvore(*bytenr).unwrap_or(0)),
                )?;
                w.end_object()?;
            }
            w.end_array()?;
            if let Err(motivo) = percurso {
                w.field_str("roots_error", motivo)?;
            }
        }
        Err(motivo) => w.field_str("error", motivo)?,
    }

    w.end_object()
}

/// O superbloco do Btrfs da partição de dados.
///
/// Todo campo aqui tem um valor conhecido do lado de fora: um
/// `btrfs inspect-internal dump-super` sobre a mesma imagem imprime os
/// mesmos números. É o que torna esta resposta uma conferência e não uma
/// afirmação — se o leitor errar um deslocamento, os dois discordam.
fn btrfs_info(_params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;

    let tabela = match crate::particoes::varrer() {
        Ok(t) => t,
        Err(motivo) => {
            w.field_str("error", motivo)?;
            return w.end_object();
        }
    };
    let Some(particao) = tabela.primeira(crate::particoes::Tipo::Dados) else {
        w.field_str("error", "nao ha particao de dados no disco")?;
        return w.end_object();
    };

    w.field_u64("partition_first_sector", particao.primeiro)?;

    // O bloco vai no heap: quatro kilobytes na pilha de uma tarefa do
    // executor seriam metade de uma pilha de fio.
    let mut bloco = alloc::vec![0u8; 4096];
    match crate::vfs::btrfs::do_disco(particao.primeiro, &mut bloco) {
        Ok(sb) => {
            w.field_str("label", crate::vfs::btrfs::rotulo(&bloco))?;
            w.field_u64("generation", sb.geracao)?;
            w.field_u64("root", sb.raiz)?;
            w.field_u64("root_level", u64::from(sb.nivel_da_raiz))?;
            w.field_u64("chunk_root", sb.raiz_dos_pedacos)?;
            w.field_u64("chunk_root_level", u64::from(sb.nivel_da_raiz_dos_pedacos))?;
            w.field_u64("total_bytes", sb.total)?;
            w.field_u64("bytes_used", sb.usado)?;
            w.field_u64("sectorsize", u64::from(sb.tamanho_de_setor))?;
            w.field_u64("nodesize", u64::from(sb.tamanho_de_no))?;
            w.field_u64(
                "sys_chunk_array_size",
                u64::from(sb.tamanho_do_vetor_de_pedacos),
            )?;
        }
        Err(motivo) => w.field_str("error", motivo)?,
    }

    w.end_object()
}

/// A tabela de partições.
///
/// A primeira pergunta de quem vai montar qualquer coisa: o que existe neste
/// disco, e onde. Os números saem do mesmo lugar que um `sgdisk -p` do lado
/// de fora reporta, o que torna a resposta conferível sem confiar em nós.
fn disk_partitions(_params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;

    match crate::particoes::varrer() {
        Ok(tabela) => {
            w.key("partitions")?;
            w.begin_array()?;
            for (numero, particao) in tabela.iter().enumerate() {
                w.begin_object()?;
                // Numeradas a partir de um, como toda ferramenta de
                // particionamento numera.
                w.field_u64("number", numero as u64 + 1)?;
                w.field_u64("first_sector", particao.primeiro)?;
                w.field_u64("sectors", particao.setores)?;
                w.field_str("type", particao.tipo.como_str())?;
                w.end_object()?;
            }
            w.end_array()?;
        }
        Err(motivo) => w.field_str("error", motivo)?,
    }

    w.end_object()
}

/// O que está montado.
///
/// A resposta mais curta do canal, e a que responde à primeira pergunta de
/// quem vai investigar qualquer coisa de arquivo: existe alguém servindo este
/// caminho?
fn fs_mounts(_params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    w.key("mounts")?;
    w.begin_array()?;
    let mut erro = Ok(());
    crate::vfs::com_montagens(|em, tipo| {
        if erro.is_err() {
            return;
        }
        erro = (|| {
            w.begin_object()?;
            w.field_str("at", em)?;
            w.field_str("type", tipo)?;
            w.end_object()
        })();
    });
    erro?;
    w.end_array()?;
    w.end_object()
}

/// Quantos bytes uma leitura de arquivo devolve por padrão, e no máximo.
///
/// O teto existe porque a resposta é uma linha do canal: um arquivo de
/// megabytes viraria um quadro que o enquadrador do outro lado recusa.
///
/// É o teto que obriga o `offset` a existir. Sem ele, um arquivo maior que
/// quatro kilobytes seria inalcançável do quinto kilobyte em diante — e a
/// resposta diria `size` sem que houvesse como chegar lá.
const BYTES_PADRAO: u64 = 256;
const BYTES_MAX: u64 = 4096;

/// Lê um arquivo da árvore.
///
/// # Por que o conteúdo sai como texto
///
/// Porque quem pergunta é um agente ou uma pessoa, e os dois leem texto. O
/// que não for UTF-8 válido é substituído em vez de recusado: um arquivo
/// binário devolve algo legível sobre o que ele **não** é, em vez de um erro
/// que não distingue "não existe" de "não é texto".
fn fs_read(params: Json, w: &mut JsonWriter) -> fmt::Result {
    let Some(caminho) = params.member("path").and_then(|v| v.as_str()) else {
        w.begin_object()?;
        w.field_str("error", "falta o parametro `path`")?;
        return w.end_object();
    };
    let max = params
        .member("max")
        .and_then(|v| v.as_u64())
        .unwrap_or(BYTES_PADRAO)
        .clamp(1, BYTES_MAX) as usize;
    let de = params
        .member("offset")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as usize;

    w.begin_object()?;
    w.field_str("path", caminho)?;

    match crate::vfs::ler_tudo(caminho) {
        Ok(conteudo) => {
            w.field_u64("size", conteudo.len() as u64)?;
            // Um `offset` além do fim devolve zero bytes, e não erro: é a
            // resposta certa para quem está lendo em partes e chegou ao fim.
            let de = de.min(conteudo.len());
            let quanto = max.min(conteudo.len() - de);
            // Texto ou não é o arquivo **inteiro** que diz, e não o pedaço:
            // um pedaço de texto cortado no meio de um caractere de dois
            // bytes não é UTF-8, e saía como binário — quem lia em partes um
            // texto com acento recebia, no lugar de um pedaço, a frase que
            // dizia "não é texto". E a frase era o conteúdo, no mesmo campo:
            // um arquivo cujo texto fosse ela não se distinguia de um
            // binário, e um binário, que o agente grava pelo anexo, não se
            // lia de volta de jeito nenhum.
            match core::str::from_utf8(&conteudo) {
                Ok(texto) => {
                    if !texto.is_char_boundary(de) {
                        w.field_str("error", "o offset cai no meio de um caractere")?;
                        return w.end_object();
                    }
                    let fim = fim_de_pedaco(texto, de, de + quanto);
                    w.field_u64("offset", de as u64)?;
                    w.field_u64("returned", (fim - de) as u64)?;
                    w.field_str("encoding", "utf-8")?;
                    w.field_str("content", &texto[de..fim])?;
                }
                Err(_) => {
                    w.field_u64("offset", de as u64)?;
                    w.field_u64("returned", quanto as u64)?;
                    w.field_str("encoding", "base64")?;
                    w.key("content")?;
                    w.begin_str()?;
                    em_base64(&conteudo[de..de + quanto], |c| w.push_str(c))?;
                    w.end_str()?;
                }
            }
        }
        Err(motivo) => w.field_str("error", motivo.motivo())?,
    }

    w.end_object()
}

/// Onde termina o pedaço de `texto` que começa em `de` e iria até `ate`:
/// recuado até o fim de um caractere. Se nem um caractere cabe — `max`
/// menor que ele —, o caractere inteiro: um pedaço vazio no meio do arquivo
/// faria quem lê em partes ler para sempre no mesmo lugar.
fn fim_de_pedaco(texto: &str, de: usize, ate: usize) -> usize {
    let ate = ate.min(texto.len());
    let mut fim = ate;
    while !texto.is_char_boundary(fim) {
        fim -= 1;
    }
    if fim == de && ate > de {
        fim = ate;
        while !texto.is_char_boundary(fim) {
            fim += 1;
        }
    }
    fim
}

/// `bytes` em base64 (RFC 4648, com `=`), entregues a `f` em pedaços.
fn em_base64(bytes: &[u8], mut f: impl FnMut(&str) -> fmt::Result) -> fmt::Result {
    const ALFABETO: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for trio in bytes.chunks(3) {
        let b = [
            trio[0],
            trio.get(1).copied().unwrap_or(0),
            trio.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        let mut quatro = [b'='; 4];
        for (i, q) in quatro.iter_mut().enumerate().take(trio.len() + 1) {
            *q = ALFABETO[((n >> (18 - 6 * i)) & 0x3F) as usize];
        }
        // O alfabeto e o `=` são ASCII: a conversão não falha.
        f(core::str::from_utf8(&quatro).map_err(|_| fmt::Error)?)?;
    }
    Ok(())
}

/// Lista um diretório.
///
/// # Por que o erro vem no corpo, e não como erro de protocolo
///
/// Porque um caminho que não existe é uma resposta legítima a uma pergunta
/// bem formada, e não uma requisição inválida. Um agente explorando a árvore
/// vai bater em caminhos que não existem o tempo todo; transformar isso em
/// `-32602` faria ele ter de distinguir "perguntei errado" de "não tem".
fn fs_list(params: Json, w: &mut JsonWriter) -> fmt::Result {
    let caminho = params
        .member("path")
        .and_then(|v| v.as_str())
        .unwrap_or(crate::vfs::DIRETORIO_DOS_PROGRAMAS);

    w.begin_object()?;
    w.field_str("path", caminho)?;

    let mut escrita = Ok(());
    let mut aberto = false;
    let resultado = crate::vfs::listar(caminho, |entrada| {
        if escrita.is_err() {
            return;
        }
        escrita = (|| {
            if !aberto {
                w.key("entries")?;
                w.begin_array()?;
                aberto = true;
            }
            w.begin_object()?;
            w.field_str("name", &entrada.nome)?;
            w.field_str(
                "type",
                match entrada.tipo {
                    crate::vfs::Tipo::Arquivo => "file",
                    crate::vfs::Tipo::Diretorio => "dir",
                },
            )?;
            w.end_object()
        })();
    });
    escrita?;

    match resultado {
        Ok(()) => {
            if !aberto {
                w.key("entries")?;
                w.begin_array()?;
            }
            w.end_array()?;
        }
        Err(motivo) => {
            // O array não é aberto quando a listagem falha: uma lista vazia
            // e uma listagem que não aconteceu são coisas diferentes, e
            // devolver `[]` nas duas apagaria a diferença.
            w.field_str("error", motivo.motivo())?;
        }
    }

    w.end_object()
}

// ---------------------------------------------------------------------------
// O armazém: ver crate::armazem e docs/ARMAZENAMENTO.md. O gate já decidiu
// `fs.write` (ou `fs.read`) e o alcance do caminho; os handlers não decidem
// de novo — dizem o arrendamento, a versão, a persistência e o resultado.
// ---------------------------------------------------------------------------

/// Escreve a recusa de uma mutação do armazém: o código, qual conflito e o
/// que o explica — a versão de agora, ou quem tem o arrendamento.
fn recusa_do_armazem(w: &mut JsonWriter, caminho: &str, f: crate::armazem::Falha) -> fmt::Result {
    use crate::armazem::Falha;
    w.field_bool("ok", false)?;
    w.field_str("code", f.codigo().nome())?;
    if let Some(c) = f.conflito() {
        w.field_str("conflict", c)?;
    }
    match f {
        Falha::Versao { atual } => w.field_u64("current_version", atual)?,
        Falha::Arrendamento(_) => {
            if let Some((_, s)) = crate::armazem::situacao(caminho)
                && let Some(a) = s.arrendamento
            {
                w.key("lease")?;
                escrever_arrendamento(w, &a)?;
            }
        }
        _ => {}
    }
    w.field_str("error", f.motivo())?;
    explicar_falha(w, f.codigo(), f.motivo())?;
    w.end_object()
}

/// O texto de um parâmetro, desescapado num buffer de quem chama — que o
/// zera depois: o conteúdo de um arquivo não fica no heap. O desescapado
/// nunca é maior que o escrito.
fn buffer_do_texto(valor: Option<Json>) -> alloc::vec::Vec<u8> {
    alloc::vec![0u8; valor.map_or(0, |b| b.0.len())]
}

/// Escreve a resposta de um lote feito: cada operação com o caminho, a
/// versão e o tamanho do destino.
fn feito(w: &mut JsonWriter, caminhos: &[&str], feitas: &[crate::armazem::Feita]) -> fmt::Result {
    w.field_bool("ok", true)?;
    if let ([caminho], [f]) = (caminhos, feitas) {
        w.field_str("path", caminho)?;
        w.field_u64("version", f.versao)?;
        w.field_u64("size", f.tamanho)?;
    } else {
        w.key("results")?;
        w.begin_array()?;
        for (c, f) in caminhos.iter().zip(feitas) {
            w.begin_object()?;
            w.field_str("path", c)?;
            w.field_u64("version", f.versao)?;
            w.field_u64("size", f.tamanho)?;
            w.end_object()?;
        }
        w.end_array()?;
    }
    // Só há sucesso confirmado: o armazém não muda só em memória.
    w.field_bool("durable", true)?;
    w.end_object()
}

/// Faz um lote e escreve a resposta. `caminhos` é o destino de cada
/// operação, para a resposta e para a recusa.
fn mutar(w: &mut JsonWriter, pedidos: &[crate::armazem::Pedido], caminhos: &[&str]) -> fmt::Result {
    match crate::armazem::mudar(pedidos) {
        Ok(feitas) => feito(w, caminhos, &feitas),
        Err((i, f)) => {
            if pedidos.len() > 1 {
                w.field_u64("op", i as u64)?;
            }
            recusa_do_armazem(w, caminhos.get(i).copied().unwrap_or(""), f)
        }
    }
}

/// Uma recusa de um pedido que não chegou ao armazém: o conteúdo que não se
/// entende, um lote malformado — gravada como o resultado do comando.
fn invalido(w: &mut JsonWriter, caminho: &str, motivo: &'static str) -> fmt::Result {
    let f = crate::armazem::Falha::Caminho(motivo);
    crate::autorizacao::auditar_execucao(caminho, f.codigo(), f.motivo());
    recusa_do_armazem(w, caminho, f)
}

/// A versão esperada do pedido. Ausente, nenhuma versão confere — mas o
/// registro já recusou: o parâmetro é obrigatório.
fn versao_esperada(valor: Option<Json>) -> u64 {
    valor.and_then(|v| v.as_u64()).unwrap_or(u64::MAX)
}

/// O conteúdo de uma gravação: `content` (texto, desescapado em `buffer`),
/// `draft` (um rascunho), ou o anexo — exatamente um. `Err` com o motivo.
fn fonte<'b>(
    texto: Option<Json<'b>>,
    rascunho: Option<Json>,
    buffer: &'b mut alloc::vec::Vec<u8>,
    anexo: &'b [u8],
) -> Result<crate::armazem::Fonte<'b>, &'static str> {
    use crate::armazem::Fonte;
    let quantos = usize::from(texto.is_some())
        + usize::from(rascunho.is_some())
        + usize::from(!anexo.is_empty());
    if quantos != 1 {
        return Err("o conteudo vem de exatamente um: content, draft ou o anexo");
    }
    if let Some(t) = texto {
        *buffer = buffer_do_texto(Some(t));
        return t
            .desescapar_em(buffer)
            .map(|c| Fonte::Bytes(c.as_bytes()))
            .ok_or("o conteudo nao e texto");
    }
    if let Some(r) = rascunho {
        return r
            .as_u64()
            .map(Fonte::Rascunho)
            .ok_or("o rascunho nao e um numero");
    }
    Ok(Fonte::Bytes(anexo))
}

fn fs_write(params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    let caminho = params.member("path").and_then(|v| v.as_str()).unwrap_or("");
    let esperada = versao_esperada(params.member("expect_version"));
    let mut anexo = crate::autorizacao::tirar_anexo();
    let mut buffer = alloc::vec::Vec::new();
    let fonte = anexo_declarado(params.member("attachment"), &anexo).and_then(|()| {
        fonte(
            params.member("content"),
            params.member("draft"),
            &mut buffer,
            &anexo,
        )
    });
    let r = match fonte {
        Ok(fonte) => mutar(
            w,
            &[crate::armazem::Pedido::Gravar {
                caminho,
                esperada,
                fonte,
            }],
            &[caminho],
        ),
        Err(m) => invalido(w, caminho, m),
    };
    politica::sigiloso::zerar_bloco(&mut buffer);
    politica::sigiloso::zerar_bloco(&mut anexo);
    r
}

fn fs_append(params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    let caminho = params.member("path").and_then(|v| v.as_str()).unwrap_or("");
    let esperada = versao_esperada(params.member("expect_version"));
    let mut anexo = crate::autorizacao::tirar_anexo();
    let mut buffer = alloc::vec::Vec::new();
    let fonte = anexo_declarado(params.member("attachment"), &anexo)
        .and_then(|()| fonte(params.member("content"), None, &mut buffer, &anexo));
    let r = match fonte {
        Ok(crate::armazem::Fonte::Bytes(mais)) => mutar(
            w,
            &[crate::armazem::Pedido::Acrescentar {
                caminho,
                esperada,
                mais,
            }],
            &[caminho],
        ),
        Ok(_) => invalido(w, caminho, "um acrescimo nao vem de um rascunho"),
        Err(m) => invalido(w, caminho, m),
    };
    politica::sigiloso::zerar_bloco(&mut buffer);
    politica::sigiloso::zerar_bloco(&mut anexo);
    r
}

fn fs_delete(params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    let caminho = params.member("path").and_then(|v| v.as_str()).unwrap_or("");
    let esperada = versao_esperada(params.member("expect_version"));
    mutar(
        w,
        &[crate::armazem::Pedido::Apagar { caminho, esperada }],
        &[caminho],
    )
}

fn fs_mkdir(params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    let caminho = params.member("path").and_then(|v| v.as_str()).unwrap_or("");
    mutar(
        w,
        &[crate::armazem::Pedido::CriarDiretorio { caminho }],
        &[caminho],
    )
}

fn fs_rmdir(params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    let caminho = params.member("path").and_then(|v| v.as_str()).unwrap_or("");
    let esperada = versao_esperada(params.member("expect_version"));
    mutar(
        w,
        &[crate::armazem::Pedido::RemoverDiretorio { caminho, esperada }],
        &[caminho],
    )
}

fn fs_rename(params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    let de = params.member("path").and_then(|v| v.as_str()).unwrap_or("");
    let para = params.member("to").and_then(|v| v.as_str()).unwrap_or("");
    let esperada = versao_esperada(params.member("expect_version"));
    mutar(
        w,
        &[crate::armazem::Pedido::Renomear { de, para, esperada }],
        &[para],
    )
}

/// O conteúdo de uma operação de um lote: o texto (desescapado em
/// `buffer`), o rascunho, ou um pedaço do anexo.
fn fonte_do_item<'a>(
    o: &Json,
    buffer: &'a mut [u8],
    anexo: &'a [u8],
) -> Result<crate::armazem::Fonte<'a>, &'static str> {
    use crate::armazem::Fonte;
    if let Some(t) = o.member("content") {
        return t
            .desescapar_em(buffer)
            .map(|c| Fonte::Bytes(c.as_bytes()))
            .ok_or("o conteudo nao e texto");
    }
    if let Some(r) = o.member("draft") {
        return r
            .as_u64()
            .map(Fonte::Rascunho)
            .ok_or("o rascunho nao e numero");
    }
    let de = o.member("offset").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
    let n = o.member("length").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
    de.checked_add(n)
        .and_then(|ate| anexo.get(de..ate))
        .map(Fonte::Bytes)
        .ok_or("o pedaco do anexo nao esta no anexo")
}

/// `fs.batch`: as operações de `ops`, num lote só. O conteúdo de cada
/// gravação vem de `content`, de `draft`, ou de `offset`/`length` no anexo
/// do pedido.
fn fs_batch(params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    let mut anexo = crate::autorizacao::tirar_anexo();
    let lista: alloc::vec::Vec<Json> = params
        .member("ops")
        .map(|l| {
            (0..=crate::autorizacao::MAIS_OPS_POR_LOTE)
                .map_while(|i| l.item(i))
                .collect()
        })
        .unwrap_or_default();
    let primeiro = lista.first().map_or("", caminho_do_item);
    let declarado = anexo_declarado(params.member("attachment"), &anexo);
    if lista.is_empty() || lista.len() > crate::autorizacao::MAIS_OPS_POR_LOTE {
        politica::sigiloso::zerar_bloco(&mut anexo);
        return invalido(w, primeiro, "um lote tem de 1 a 32 operacoes");
    }
    if let Err(m) = declarado {
        politica::sigiloso::zerar_bloco(&mut anexo);
        return invalido(w, primeiro, m);
    }
    // Os textos desescapados, cada um no seu buffer — zerados no fim.
    let mut buffers: alloc::vec::Vec<alloc::vec::Vec<u8>> =
        lista.iter().map(buffer_do_item).collect();
    let mut caminhos: alloc::vec::Vec<&str> = alloc::vec::Vec::with_capacity(lista.len());
    let mut pedidos: alloc::vec::Vec<crate::armazem::Pedido> =
        alloc::vec::Vec::with_capacity(lista.len());
    let mut motivo: Option<&'static str> = None;
    for (o, buffer) in lista.iter().zip(buffers.iter_mut()) {
        match pedido_do_item(o, buffer, &anexo) {
            Ok((p, destino)) => {
                caminhos.push(destino);
                pedidos.push(p);
            }
            Err(m) => {
                motivo = Some(m);
                break;
            }
        }
    }
    let r = match motivo {
        Some(m) => {
            w.field_u64("op", pedidos.len() as u64)?;
            invalido(w, primeiro, m)
        }
        None => mutar(w, &pedidos, &caminhos),
    };
    drop(pedidos);
    for b in &mut buffers {
        politica::sigiloso::zerar_bloco(b);
    }
    politica::sigiloso::zerar_bloco(&mut anexo);
    r
}

/// O caminho de uma operação de um lote — os campos de cada operação são
/// dela, e não do pedido: o lote declara só `ops` e `attachment`.
fn caminho_do_item<'a>(o: &Json<'a>) -> &'a str {
    o.member("path").and_then(|v| v.as_str()).unwrap_or("")
}

/// O buffer onde o texto de uma operação de um lote é desescapado.
fn buffer_do_item(o: &Json) -> alloc::vec::Vec<u8> {
    buffer_do_texto(o.member("content"))
}

/// Uma operação de um lote, e o caminho de destino dela — o de um rename
/// é o `to`.
fn pedido_do_item<'a>(
    o: &Json<'a>,
    buffer: &'a mut [u8],
    anexo: &'a [u8],
) -> Result<(crate::armazem::Pedido<'a>, &'a str), &'static str> {
    use crate::armazem::{Fonte, Pedido};
    let caminho = caminho_do_item(o);
    let para = o.member("to").and_then(|v| v.as_str()).unwrap_or("");
    let esperada = versao_esperada(o.member("expect_version"));
    let op = o.member("op").and_then(|v| v.as_str()).unwrap_or("");
    let pedido = match op {
        "write" => Pedido::Gravar {
            caminho,
            esperada,
            fonte: fonte_do_item(o, buffer, anexo)?,
        },
        "append" => match fonte_do_item(o, buffer, anexo)? {
            Fonte::Bytes(mais) => Pedido::Acrescentar {
                caminho,
                esperada,
                mais,
            },
            Fonte::Rascunho(_) => return Err("um acrescimo nao vem de um rascunho"),
        },
        "delete" => Pedido::Apagar { caminho, esperada },
        "mkdir" => Pedido::CriarDiretorio { caminho },
        "rmdir" => Pedido::RemoverDiretorio { caminho, esperada },
        "rename" => {
            return Ok((
                Pedido::Renomear {
                    de: caminho,
                    para,
                    esperada,
                },
                para,
            ));
        }
        _ => return Err("operacao desconhecida num lote"),
    };
    Ok((pedido, caminho))
}

/// O `attachment` que o pedido declara confere com o anexo que chegou. No
/// canal do agente a sessão já conferiu antes do gate; aqui é a mesma regra
/// do lado de quem usa o anexo — e um processo, que manda o anexo pela
/// chamada de sistema, não o declara.
fn anexo_declarado(declarado: Option<Json>, anexo: &[u8]) -> Result<(), &'static str> {
    match declarado.map(|v| v.as_u64()) {
        None => Ok(()),
        Some(Some(n)) if n == anexo.len() as u64 => Ok(()),
        Some(_) => Err("o anexo nao confere com attachment"),
    }
}

/// `fs.draft`: o anexo — ou `content` — vai para um rascunho do caminho.
fn fs_draft(params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    let caminho = params.member("path").and_then(|v| v.as_str()).unwrap_or("");
    let numero = params.member("draft").and_then(|v| v.as_u64());
    let mut anexo = crate::autorizacao::tirar_anexo();
    let mut buffer = buffer_do_texto(params.member("content"));
    let dados: Result<&[u8], &'static str> = match params.member("content") {
        _ if anexo_declarado(params.member("attachment"), &anexo).is_err() => {
            Err("o anexo nao confere com attachment")
        }
        Some(_) if !anexo.is_empty() => Err("o conteudo vem do anexo ou de content, nao dos dois"),
        Some(t) => t
            .desescapar_em(&mut buffer)
            .map(str::as_bytes)
            .ok_or("o conteudo nao e texto"),
        None => Ok(&anexo),
    };
    let r = match dados {
        Err(m) => invalido(w, caminho, m),
        Ok(d) => match crate::armazem::rascunho(caminho, numero, d) {
            Ok((n, tamanho)) => {
                w.field_bool("ok", true)?;
                w.field_u64("draft", n)?;
                w.field_u64("size", tamanho)?;
                w.end_object()
            }
            Err(f) => recusa_do_armazem(w, caminho, f),
        },
    };
    politica::sigiloso::zerar_bloco(&mut buffer);
    politica::sigiloso::zerar_bloco(&mut anexo);
    r
}

fn fs_discard(params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    let caminho = params.member("path").and_then(|v| v.as_str()).unwrap_or("");
    let numero = params.member("draft").and_then(|v| v.as_u64()).unwrap_or(0);
    match crate::armazem::descartar(numero) {
        Ok(()) => {
            w.field_bool("ok", true)?;
            w.end_object()
        }
        Err(f) => recusa_do_armazem(w, caminho, f),
    }
}

fn fs_stat(params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    let caminho = params.member("path").and_then(|v| v.as_str()).unwrap_or("");
    let Some((normal, s)) = crate::armazem::situacao(caminho) else {
        w.field_bool("ok", false)?;
        w.field_str("code", politica::Codigo::InvalidArgument.nome())?;
        w.field_str("error", "o caminho nao e do armazem")?;
        return w.end_object();
    };
    w.field_bool("ok", true)?;
    w.field_str("path", &normal)?;
    w.field_str(
        "type",
        match s.tipo {
            Some(::armazem::Tipo::Arquivo) => "file",
            Some(::armazem::Tipo::Diretorio) => "dir",
            None => "none",
        },
    )?;
    w.field_u64("version", s.versao)?;
    w.field_u64("size", s.tamanho)?;
    if let Some(d) = &s.dono {
        w.field_str("owner", d)?;
    }
    if let Some(a) = s.arrendamento {
        w.key("lease")?;
        escrever_arrendamento(w, &a)?;
    }
    // O que é de quem pergunta: o uso e a cota dele no armazém.
    if let Some((uso, cota, rascunhos)) = crate::armazem::uso_de_quem_pede() {
        w.key("quota")?;
        w.begin_object()?;
        w.field_u64("used_bytes", uso.bytes)?;
        w.field_u64("used_objects", uso.objetos)?;
        w.field_u64("draft_bytes", rascunhos)?;
        w.field_u64("max_bytes", cota.bytes)?;
        w.field_u64("max_objects", cota.objetos)?;
        w.end_object()?;
    }
    if let Some((total, livres)) = crate::volume::ocupacao() {
        w.field_u64("volume_free_blocks", livres)?;
        w.field_u64("volume_blocks", total)?;
    }
    w.end_object()
}

fn fs_claim(params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    let caminho = params.member("path").and_then(|v| v.as_str()).unwrap_or("");
    let prazo = params
        .member("ttl_ms")
        .and_then(|v| v.as_u64())
        .unwrap_or(crate::coordenacao::PRAZO_PADRAO_MS);
    match crate::armazem::arrendar(caminho, prazo) {
        Ok(a) => {
            w.field_bool("ok", true)?;
            w.key("lease")?;
            escrever_arrendamento(w, &a)?;
        }
        Err((codigo, motivo)) => {
            w.field_bool("ok", false)?;
            w.field_str("code", codigo.nome())?;
            if codigo == politica::Codigo::Conflict {
                w.field_str("conflict", "lease")?;
                if let Some((_, s)) = crate::armazem::situacao(caminho)
                    && let Some(a) = s.arrendamento
                {
                    w.key("lease")?;
                    escrever_arrendamento(w, &a)?;
                }
            }
            w.field_str("error", motivo)?;
            explicar_falha(w, codigo, motivo)?;
        }
    }
    w.end_object()
}

fn fs_release(params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    let caminho = params.member("path").and_then(|v| v.as_str()).unwrap_or("");
    match crate::armazem::soltar(caminho) {
        Ok(()) => w.field_bool("ok", true)?,
        Err((codigo, motivo)) => {
            w.field_bool("ok", false)?;
            w.field_str("code", codigo.nome())?;
            w.field_str("error", motivo)?;
            explicar_falha(w, codigo, motivo)?;
        }
    }
    w.end_object()
}

/// Quantos caracteres uma leitura de teclado devolve por padrão, e no máximo.
///
/// O teto é o tamanho da fila do teclado: pedir mais do que cabe nela não
/// devolveria mais, e o número serve para quem lê saber que uma resposta
/// cheia pode ter deixado algo para trás.
const TECLAS_PADRAO: u64 = 64;
const TECLAS_MAX: u64 = 64;

/// O que foi digitado, e o suficiente para saber se falta alguma coisa.
///
/// # O que este comando lê, e o que ele não lê
///
/// Lê o **histórico**, e não a fila que o interpretador consome. As duas são
/// escritas juntas, e a distinção existe porque o teclado tem dono: quem está
/// na frente da máquina. Um comando que tirasse da fila do interpretador não
/// observaria o que foi digitado — roubaria. Ver a nota em
/// [`crate::teclado`].
///
/// Tira do histórico em vez de espiar porque um teclado é um fluxo, e espiar
/// sem consumir faria a próxima leitura devolver as mesmas teclas. O preço é
/// que a resposta é a única cópia; por isso os contadores vêm junto —
/// `dropped` diz se houve perda, o que nenhuma releitura revelaria.
/// Quantos caminhos ilegíveis a resposta de `fs.verify` lista: o resto é
/// a contagem, e o log tem cada um.
const MAIS_ILEGIVEIS_NA_RESPOSTA: usize = 32;

fn fs_verify(params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    let caminho = params.member("path").and_then(|v| v.as_str()).unwrap_or("");
    let relativo =
        if politica::caminho::normalizar(caminho).as_deref() == Some(crate::armazem::RAIZ) {
            Some(alloc::string::String::new())
        } else {
            crate::armazem::relativo(caminho).map(|(_, r)| r)
        };
    let Some(relativo) = relativo else {
        w.field_str("error", "o caminho nao e do armazem")?;
        return w.end_object();
    };
    match crate::armazem::verificar(&relativo) {
        Ok(v) => {
            w.field_str("path", caminho)?;
            w.field_u64("files", v.arquivos)?;
            w.field_u64("blocks", v.blocos)?;
            w.field_u64("bytes", v.bytes)?;
            w.key("unreadable")?;
            w.begin_array()?;
            for c in v.ilegiveis.iter().take(MAIS_ILEGIVEIS_NA_RESPOSTA) {
                w.str_value(&alloc::format!("{}/{}", crate::armazem::RAIZ, c))?;
            }
            w.end_array()?;
            w.field_u64("unreadable_count", v.ilegiveis.len() as u64)?;
            w.field_u64("changed", v.mudaram)?;
            w.field_u64("live_blocks_free_in_map", v.soltos)?;
            w.field_bool("ok", v.ilegiveis.is_empty() && v.soltos == 0)?;
        }
        Err(motivo) => w.field_str("error", motivo)?,
    }
    w.end_object()
}

/// `fs.backup`: faz a cópia de segurança de `path` num rascunho de quem
/// pede — ou, com `copy`, devolve um pedaço dela, ou a descarta. Ver
/// [`crate::copia`].
fn fs_backup(params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    let caminho = params.member("path").and_then(|v| v.as_str()).unwrap_or("");
    let numero = params.member("copy").and_then(|v| v.as_u64());
    let descartar = params
        .member("discard")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    match (numero, descartar) {
        (None, true) => invalido(w, caminho, "discard pede `copy`"),
        (None, false) => match crate::copia::fazer(caminho) {
            Ok(f) => {
                w.field_bool("ok", true)?;
                w.field_str("path", caminho)?;
                w.field_u64("copy", f.numero)?;
                w.field_u64("size", f.tamanho)?;
                w.field_str("id", &crate::copia::hex(&f.id))?;
                w.field_u64("captured_version", f.versao)?;
                w.field_u64("directories", f.totais.diretorios)?;
                w.field_u64("files", f.totais.arquivos)?;
                w.field_u64("bytes", f.totais.bytes)?;
                w.end_object()
            }
            Err(f) => recusa_do_armazem(w, caminho, f),
        },
        (Some(n), true) => match crate::copia::descartar(caminho, n) {
            Ok(()) => {
                w.field_bool("ok", true)?;
                w.end_object()
            }
            Err(f) => recusa_do_armazem(w, caminho, f),
        },
        (Some(n), false) => {
            let de = params
                .member("offset")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let max = params
                .member("max")
                .and_then(|v| v.as_u64())
                .unwrap_or(crate::copia::MAIOR_LEITURA)
                .clamp(1, crate::copia::MAIOR_LEITURA);
            match crate::copia::ler(caminho, n, de, max) {
                Ok((mut bytes, tamanho)) => {
                    w.field_bool("ok", true)?;
                    w.field_u64("copy", n)?;
                    w.field_u64("size", tamanho)?;
                    w.field_u64("offset", de)?;
                    w.field_u64("returned", bytes.len() as u64)?;
                    w.field_str("encoding", "base64")?;
                    w.key("content")?;
                    w.begin_str()?;
                    let escrito = em_base64(&bytes, |c| w.push_str(c));
                    politica::sigiloso::zerar_bloco(&mut bytes);
                    escrito?;
                    w.end_str()?;
                    w.end_object()
                }
                Err(f) => recusa_do_armazem(w, caminho, f),
            }
        }
    }
}

/// `fs.restore`: troca `path` pela cópia de segurança do rascunho `draft`.
/// Ver [`crate::copia`].
fn fs_restore(params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    let caminho = params.member("path").and_then(|v| v.as_str()).unwrap_or("");
    let numero = params.member("draft").and_then(|v| v.as_u64()).unwrap_or(0);
    let esperada = versao_esperada(params.member("expect_version"));
    match crate::copia::restaurar(caminho, numero, esperada) {
        Ok(r) => {
            w.field_bool("ok", true)?;
            w.field_str("path", caminho)?;
            w.field_u64("version", r.versao)?;
            w.field_str("copy_id", &crate::copia::hex(&r.id))?;
            w.field_u64("captured_version", r.versao_da_copia)?;
            w.field_u64("removed", r.removidos)?;
            w.field_u64("directories", r.totais.diretorios)?;
            w.field_u64("files", r.totais.arquivos)?;
            w.field_u64("bytes", r.totais.bytes)?;
            // Só há sucesso confirmado: o armazém não muda só em memória.
            w.field_bool("durable", true)?;
            w.end_object()
        }
        Err(f) => recusa_do_armazem(w, caminho, f),
    }
}

fn keyboard_read(params: Json, w: &mut JsonWriter) -> fmt::Result {
    let max = params
        .member("max")
        .and_then(|v| v.as_u64())
        .unwrap_or(TECLAS_PADRAO)
        .clamp(1, TECLAS_MAX);

    // As contas das teclas, retidas enquanto um console pede uma senha —
    // ver `contas_do_teclado`.
    let contas = contas_do_teclado();
    w.begin_object()?;
    w.field_bool("held", crate::rastro::retidos())?;
    w.field_u64("pressed", contas.pressionadas)?;
    w.field_u64("dropped", contas.descartadas)?;

    // O texto sai como string escrita aos pedaços: um caractere por vez, sem
    // um buffer intermediário. Montar a string antes exigiria um array do
    // tamanho do teto e, com ele, um truncamento que nada reportaria.
    //
    // Cada leitor tem o seu cursor no histórico — a autoridade de quem pede
    // é o leitor —: dois agentes lendo não roubam um do outro, e cada um lê
    // tudo o que foi digitado desde a última leitura dele.
    //
    // A tecla do console físico está no histórico quando o console a
    // consome, e não quando ela chega — com a senha pedida, nem então: ver
    // `teclado::HISTORICO`, que diz o que isso muda para quem lê aqui.
    w.key("text")?;
    w.begin_str()?;
    let mut lidos = 0;
    let mut escrita = Ok(());
    let leitura =
        crate::teclado::ler_para(crate::autorizacao::autoridade_atual(), max as usize, |c| {
            if escrita.is_ok() {
                escrita = w.push_char(c);
                lidos += 1;
            }
        });
    escrita?;
    w.end_str()?;

    w.field_u64("read", lidos)?;
    // Depois da leitura, e não antes: é o que sobrou, que é a pergunta útil.
    w.field_u64("waiting", leitura.esperando)?;
    // O que saiu do anel antes de este leitor ler.
    w.field_u64("missed", leitura.perdidas)?;

    // Quantos eventos o dispositivo entregou, onde há um que os conte.
    // Separa "ninguem digitou" de "chegou e nao virou caractere" — um codigo
    // que a tabela nao conhece, uma tecla estendida — e essa distincao e a
    // primeira pergunta de quem esta depurando um teclado mudo.
    if let Some(eventos) = contas.eventos_do_dispositivo {
        w.field_u64("device_events", eventos)?;
    }
    w.field_u64("usb_reports", contas.relatorios_usb)?;

    w.end_object()
}

/// As contas das teclas que o `keyboard.read` mostra.
struct ContasDoTeclado {
    pressionadas: u64,
    descartadas: u64,
    eventos_do_dispositivo: Option<u64>,
    relatorios_usb: u64,
}

/// As contas das teclas, como o `keyboard.read` as mostra: retidas enquanto
/// algum console pede uma senha, pelo mesmo [`crate::rastro::mostrado`] dos
/// relatórios do `system.read` (a DT-1, a 3(c)).
///
/// O histórico do `keyboard.read` deixa a senha de fora de propósito — uma
/// senha digitada não é diagnóstico de ninguém —, e a conta das teclas dava
/// ao mesmo leitor, o `sistema`, o comprimento e o ritmo dela, ao vivo: cada
/// tecla que vira caractere anda o `pressed` na interrupção, e a do
/// dispositivo anda o `device_events` ou o `usb_reports` (o A4 do adversário
/// do sub-lote (d)). Retidas, só andam no Enter, com o total da linha.
///
/// Fica à parte do `keyboard_read` para a semeadura do boot
/// ([`semear_o_rastro`]), que não lê o histórico: o cursor de um leitor não
/// anda sem ele pedir.
fn contas_do_teclado() -> ContasDoTeclado {
    ContasDoTeclado {
        pressionadas: crate::rastro::mostrado(
            "keyboard.read.pressed",
            0,
            crate::teclado::pressionadas(),
        ),
        descartadas: crate::rastro::mostrado(
            "keyboard.read.dropped",
            0,
            crate::teclado::descartados(),
        ),
        eventos_do_dispositivo: crate::virtio::teclado::recebidos()
            .map(|n| crate::rastro::mostrado("keyboard.read.device_events", 0, n)),
        relatorios_usb: crate::rastro::mostrado(
            "keyboard.read.usb_reports",
            0,
            crate::usb::hid::relatorios(),
        ),
    }
}

/// Uma escrita que não vai a lugar nenhum: a da semeadura do rastro, que só
/// quer o efeito de cada relatório na tabela, e não o texto.
struct Descarte;

impl fmt::Write for Descarte {
    fn write_str(&mut self, _: &str) -> fmt::Result {
        Ok(())
    }
}

/// Semeia a tabela do rastro no fim do boot, antes de o primeiro console
/// abrir: lê uma vez cada contador retido, pelos próprios relatórios, com o
/// texto descartado. Sem ela, um contador que ninguém tinha lido desde o
/// boot — ou uma lista que ninguém tinha lido — se fixava, durante uma
/// linha secreta, no valor da primeira leitura dentro dela, na hora que o
/// leitor escolhesse: um ponto da conta das teclas da senha por relatório
/// (o A5 do adversário do sub-lote (d) da DT-1). Ver [`crate::rastro`].
///
/// Não é um pedido de ninguém, e não passa pelo gate: nada sai daqui — o
/// texto vai para o [`Descarte`] —, e o que muda é só o último valor que
/// cada contador mostrou, o mesmo que uma leitura autorizada mudaria. O
/// `keyboard.read` entra só pelas contas, sem o histórico; o `system.info`,
/// só pelo contador retido, sem a identidade.
///
/// Os relatórios da lista são os mesmos dos casos da suíte que conferem a
/// retenção: um contador retido novo, num relatório novo, entra aqui.
pub fn semear_o_rastro() {
    const SEM_PARAMETROS: &[u8] = b"{}";
    let relatorios: [fn(Json, &mut JsonWriter) -> fmt::Result; 7] = [
        heap_stats,
        irq_stats,
        tasks_stats,
        user_stats,
        threads_stats,
        threads_list,
        process_list,
    ];
    for relatorio in relatorios {
        let mut descarte = Descarte;
        let mut w = JsonWriter::new(&mut descarte);
        let _ = relatorio(Json(SEM_PARAMETROS), &mut w);
    }
    let _ = cutucoes_mostradas();
    let _ = contas_do_teclado();
    crate::rastro::marcar_semeada();
}

/// A pilha gráfica, como o agente a enxerga.
///
/// # Por que o último dano, e não uma captura
///
/// Porque é a pergunta que um agente faz de verdade depois de mandar
/// desenhar: "o que mudou?". Responder com uma captura da tela inteira obriga
/// quem pergunta a comparar dois quadros para achar a diferença — que é
/// exatamente o que o compositor já sabe e está jogando fora. Aqui ele diz.
///
/// `video.sample` continua existindo para quando a pergunta é outra: "o que
/// está na tela?".
fn display_info(_params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    let Some(r) = crate::grafico::relatorio() else {
        // Sem pilha gráfica não é erro: a máquina pode não ter tela.
        w.field_bool("present", false)?;
        return w.end_object();
    };

    w.field_bool("present", true)?;
    w.field_str("adapter", r.adaptador)?;

    w.key("displays")?;
    w.begin_array()?;
    for tela in 0..r.telas {
        w.begin_object()?;
        w.field_u64("id", tela as u64)?;
        if tela == 0
            && let Some((largura, altura)) = r.tamanho
        {
            w.field_u64("width", largura as u64)?;
            w.field_u64("height", altura as u64)?;
        }
        w.end_object()?;
    }
    w.end_array()?;

    // As camadas do compositor, de baixo para cima: o console primeiro. A
    // posição é a da camada, que pode passar da tela.
    w.key("layers")?;
    w.begin_array()?;
    let mut resultado = Ok(());
    crate::grafico::camadas(|c| {
        if resultado.is_ok() {
            resultado = (|| {
                w.begin_object()?;
                w.field_u64("id", c.id as u64)?;
                w.field_str("name", c.nome)?;
                w.field_i64("x", c.x as i64)?;
                w.field_i64("y", c.y as i64)?;
                w.field_u64("width", c.largura as u64)?;
                w.field_u64("height", c.altura as u64)?;
                w.field_str("blend", c.mistura.nome())?;
                w.field_u64("opacity", c.opacidade as u64)?;
                w.end_object()
            })();
        }
    });
    resultado?;
    w.end_array()?;

    // O ponteiro: onde está, e quanto já se mexeu e clicou. Zero e zero numa
    // máquina sem mouse, ou num que ninguém tocou.
    let (x, y) = crate::ponteiro::posicao();
    let (cliques, movimentos) = crate::ponteiro::contadores();
    w.key("pointer")?;
    w.begin_object()?;
    w.field_u64("x", x as u64)?;
    w.field_u64("y", y as u64)?;
    w.field_u64("clicks", cliques)?;
    w.field_u64("moves", movimentos)?;
    // Quantos relatórios o mouse USB entregou: numa máquina com o PS/2 e o
    // USB, é o que diz por qual dos dois o ponteiro andou.
    w.field_u64("usb_reports", crate::usb::hid::relatorios_do_mouse())?;
    // Quantos eventos foram para o servidor de janelas, em vez de virar
    // clique do kernel: é o que diz que o ponteiro chegou às janelas.
    w.field_u64("to_windows", crate::ponteiro::para_as_janelas_contados())?;
    w.end_object()?;

    w.field_u64("surfaces", r.superficies)?;
    w.field_u64("surface_bytes", r.bytes_em_superficies)?;

    // As superfícies de processos: quantas estão vivas, quantas já foram
    // criadas e quantas o coletor tirou da tela porque o dono morreu. A
    // terceira é a que diz se um processo está morrendo com janelas abertas.
    let (vivas, criadas, recolhidas) = crate::superficies::estatisticas();
    w.key("process_surfaces")?;
    w.begin_object()?;
    w.field_u64("live", vivas)?;
    w.field_u64("created", criadas)?;
    w.field_u64("reclaimed", recolhidas)?;
    w.end_object()?;

    // Os pseudo-terminais: quem tem cada um aberto, quantos avisos de saída
    // foram entregues, e quantos bytes da saída saíram de um anel sem
    // ninguém lê-los. O último é o que diz se um Terminal está perdendo o
    // que o console dele imprime.
    //
    // Quantas teclas eles digitaram não vai: a conta crescia um por
    // caractere, também os da senha digitada num Terminal, e dava a quem lê
    // este relatório — `system.read` — o tamanho e o ritmo dela. Este
    // relatório não dá a conta dos caracteres de uma senha; os que andavam
    // com cada tecla — o `scheduled` do fio do Terminal em `threads.list`,
    // a linha do teclado em `irq.stats` — ficam retidos enquanto um console
    // pede uma senha (a DT-1, a 3(c); ver `crate::rastro`).
    let (perdidos, avisos) = crate::pseudoterminal::estatisticas();
    w.key("terminal")?;
    w.begin_object()?;
    w.key("owners")?;
    w.begin_array()?;
    for dono in crate::pseudoterminal::donos() {
        match dono {
            Some(fio) => w.u64_value(fio)?,
            None => w.null_value()?,
        }
    }
    w.end_array()?;
    w.field_u64("notices", avisos)?;
    w.field_u64("dropped", perdidos)?;
    w.end_object()?;
    w.field_u64("updates", r.atualizacoes)?;

    w.key("last_damage")?;
    match r.ultimo_dano {
        Some(d) => {
            w.begin_object()?;
            w.field_u64("x", d.x as u64)?;
            w.field_u64("y", d.y as u64)?;
            w.field_u64("width", d.largura as u64)?;
            w.field_u64("height", d.altura as u64)?;
            w.end_object()?;
        }
        None => w.null_value()?,
    }

    // Num adaptador que só mostra o que se manda, a diferença entre "o
    // kernel desenhou" e "o monitor mostra" é o que foi mandado. Os três
    // números dizem se está sendo: comandos, descargas e recusas. Nulo num
    // framebuffer linear, onde a pergunta não existe.
    w.key("device")?;
    match r.dispositivo {
        Some((comandos, descargas, recusas)) => {
            w.begin_object()?;
            w.field_u64("commands", comandos)?;
            w.field_u64("flushes", descargas)?;
            w.field_u64("rejected", recusas)?;
            // O último retângulo que atravessou para o dispositivo. Ao lado
            // de `last_damage`, que é o que a pilha pediu, é o que de fato
            // foi — e numa tela de console, o que o console acabou de sujar.
            let t = crate::virtio::gpu::ultima_transferencia();
            w.key("last_transfer")?;
            w.begin_object()?;
            w.field_u64("x", t.x as u64)?;
            w.field_u64("y", t.y as u64)?;
            w.field_u64("width", t.largura as u64)?;
            w.field_u64("height", t.altura as u64)?;
            w.end_object()?;
            w.end_object()?;
        }
        None => w.null_value()?,
    }

    w.end_object()
}

// ---------------------------------------------------------------------------
// ui.*
// ---------------------------------------------------------------------------

/// Escreve a moldura de um elemento.
fn escrever_moldura(w: &mut JsonWriter, m: crate::ui::Moldura) -> fmt::Result {
    w.key("frame")?;
    w.begin_object()?;
    w.field_u64("x", m.x as u64)?;
    w.field_u64("y", m.y as u64)?;
    w.field_u64("width", m.largura as u64)?;
    w.field_u64("height", m.altura as u64)?;
    w.end_object()
}

/// Escreve a lista de ações que um elemento aceita.
fn escrever_acoes(w: &mut JsonWriter, id: u32) -> fmt::Result {
    w.key("actions")?;
    w.begin_array()?;
    for acao in crate::ui::acoes_de(id) {
        w.str_value(acao.nome())?;
    }
    w.end_array()
}

/// O texto do console, linha por linha, como está na tela.
///
/// As células vazias no meio de uma linha viram espaço; as do fim da linha e
/// as linhas vazias do fim da tela somem. É o texto que uma pessoa leria, e
/// não uma grade com lacunas.
fn escrever_texto_do_console(
    w: &mut JsonWriter,
    g: &crate::tela::console::Geometria,
) -> fmt::Result {
    use crate::tela::console::caractere;

    let ultima_linha = (0..g.linhas)
        .rev()
        .find(|&l| (0..g.colunas).any(|c| caractere(c, l).is_some()));
    w.begin_str()?;
    if let Some(ultima_linha) = ultima_linha {
        for linha in 0..=ultima_linha {
            if linha > 0 {
                w.push_char('\n')?;
            }
            let fim = (0..g.colunas)
                .rev()
                .find(|&c| caractere(c, linha).is_some())
                .map_or(0, |c| c + 1);
            for coluna in 0..fim {
                w.push_char(caractere(coluna, linha).unwrap_or(' '))?;
            }
        }
    }
    w.end_str()
}

/// A árvore semântica.
///
/// # Por que ela, e não `video.sample`
///
/// Porque a amostra responde "que cores estão onde", e o agente quase nunca
/// quer saber isso. Ele quer saber o que está escrito, o que é editável e o
/// que dá para fazer — e a amostra obriga a adivinhar as três coisas a
/// partir de pixels. A árvore as diz. A amostra continua existindo para a
/// pergunta que só os pixels respondem: se o desenho saiu.
///
/// Sem tela, `root` é nulo, e não um erro: a máquina pode legitimamente não
/// ter uma.
fn ui_tree(_params: Json, w: &mut JsonWriter) -> fmt::Result {
    use crate::ui;

    w.begin_object()?;
    w.field_u64("revision", ui::revisao())?;
    w.key("root")?;
    let (Some(tela), Some(g)) = (ui::moldura_da_tela(), crate::tela::console::geometria()) else {
        w.null_value()?;
        return w.end_object();
    };

    w.begin_object()?;
    w.field_u64("id", ui::ID_DA_TELA as u64)?;
    w.field_str("role", ui::Papel::Tela.nome())?;
    w.field_str("label", "tela")?;
    escrever_moldura(w, tela)?;
    escrever_acoes(w, ui::ID_DA_TELA)?;
    w.key("children")?;
    w.begin_array()?;

    // O console.
    w.begin_object()?;
    w.field_u64("id", ui::ID_DO_CONSOLE as u64)?;
    w.field_str("role", ui::Papel::AreaDeTexto.nome())?;
    w.field_str("label", "console")?;
    if let Some(m) = ui::moldura_do_console() {
        escrever_moldura(w, m)?;
    }
    w.key("value")?;
    escrever_texto_do_console(w, &g)?;
    // Numa tela maior que a grade, o texto guardado é parte do desenhado. O
    // campo existe para que um texto cortado não se passe por inteiro.
    w.field_bool("value_complete", crate::tela::console::texto_completo())?;
    escrever_acoes(w, ui::ID_DO_CONSOLE)?;
    w.key("children")?;
    w.begin_array()?;

    // A linha de comando, se o interpretador estiver atendendo.
    if ui::existe(ui::ID_DA_LINHA_DE_COMANDO) {
        w.begin_object()?;
        w.field_u64("id", ui::ID_DA_LINHA_DE_COMANDO as u64)?;
        w.field_str("role", ui::Papel::CampoDeTexto.nome())?;
        w.field_str("label", "linha de comando")?;
        if let Some(m) = ui::moldura_da_linha_de_comando() {
            escrever_moldura(w, m)?;
        }
        w.key("value")?;
        crate::interpretador::com_valor(|v| w.str_value(v))?;
        escrever_coordenacao(w, ui::ID_DA_LINHA_DE_COMANDO)?;
        // É o único elemento que recebe texto, e é para ele que o teclado vai.
        w.field_bool("focused", true)?;
        escrever_acoes(w, ui::ID_DA_LINHA_DE_COMANDO)?;
        w.key("children")?;
        w.begin_array()?;
        w.end_array()?;
        w.end_object()?;
    }

    w.end_array()?;
    w.end_object()?;

    // A barra superior, com o que há nela.
    if let Some(m) = crate::barra::moldura() {
        escrever_barra(w, m)?;
    }

    // As camadas acima do console, na ordem em que estão empilhadas: a
    // última é a que está por cima. A moldura é a parte que cai na tela. A
    // da barra fica de fora — ela já está acima, com o papel dela —, e as
    // invisíveis também: ver `ui::e_janela`.
    let mut resultado = Ok(());
    crate::grafico::camadas(|c| {
        if !ui::e_janela(&c) || resultado.is_err() {
            return;
        }
        resultado = escrever_camada(w, c);
    });
    resultado?;

    w.end_array()?;
    w.end_object()?;
    w.end_object()
}

/// A barra superior e o que há nela: o nome, o botão e o relógio.
fn escrever_barra(w: &mut JsonWriter, moldura: crate::ui::Moldura) -> fmt::Result {
    use crate::ui;

    // Um elemento sem filhos, com rótulo, moldura e, se houver, valor.
    let folha = |w: &mut JsonWriter,
                 id: u32,
                 papel: ui::Papel,
                 rotulo: &str,
                 moldura: Option<ui::Moldura>,
                 valor: Option<&str>|
     -> fmt::Result {
        w.begin_object()?;
        w.field_u64("id", id as u64)?;
        w.field_str("role", papel.nome())?;
        w.field_str("label", rotulo)?;
        if let Some(m) = moldura {
            escrever_moldura(w, m)?;
        }
        if let Some(v) = valor {
            w.field_str("value", v)?;
        }
        escrever_acoes(w, id)?;
        w.key("children")?;
        w.begin_array()?;
        w.end_array()?;
        w.end_object()
    };

    w.begin_object()?;
    w.field_u64("id", ui::ID_DA_BARRA as u64)?;
    w.field_str("role", ui::Papel::BarraSuperior.nome())?;
    w.field_str("label", "barra superior")?;
    escrever_moldura(w, moldura)?;
    escrever_acoes(w, ui::ID_DA_BARRA)?;
    w.key("children")?;
    w.begin_array()?;
    folha(
        w,
        ui::ID_DO_NOME,
        ui::Papel::Texto,
        "nome",
        crate::barra::moldura_do_nome(),
        Some(crate::barra::NOME),
    )?;
    folha(
        w,
        ui::ID_DO_BOTAO_LIMPAR,
        ui::Papel::Botao,
        crate::barra::ROTULO_DO_BOTAO,
        crate::barra::moldura_do_botao(),
        None,
    )?;
    folha(
        w,
        ui::ID_DO_BOTAO_SOBRE,
        ui::Papel::Botao,
        crate::barra::ROTULO_DO_SOBRE,
        crate::barra::moldura_do_sobre(),
        None,
    )?;
    folha(
        w,
        ui::ID_DO_BOTAO_TERMINAL,
        ui::Papel::Botao,
        crate::barra::ROTULO_DO_TERMINAL,
        crate::barra::moldura_do_terminal(),
        None,
    )?;
    if let Some((m, texto)) = crate::barra::dono_do_foco_na_tela() {
        folha(
            w,
            ui::ID_DO_DONO_DO_FOCO,
            ui::Papel::Texto,
            "dono do foco",
            Some(m),
            Some(&texto),
        )?;
    }
    if let Some((m, texto)) = crate::barra::indicador_na_tela() {
        folha(
            w,
            ui::ID_DO_INDICADOR,
            ui::Papel::Texto,
            "agentes",
            Some(m),
            Some(&texto),
        )?;
    }
    if let Some((m, texto)) = crate::barra::relogio_na_tela() {
        folha(
            w,
            ui::ID_DO_RELOGIO,
            ui::Papel::Texto,
            "tempo ligado",
            Some(m),
            Some(&texto),
        )?;
    }
    w.end_array()?;
    w.end_object()
}

/// Uma camada do compositor, como elemento da árvore.
fn escrever_camada(w: &mut JsonWriter, c: crate::grafico::compositor::InfoCamada) -> fmt::Result {
    use crate::ui;

    let id = ui::id_da_camada(c.id);
    // A descrição que o processo dono deu, se é uma janela de processo e
    // ele a descreveu. Copiada para fora da tranca das superfícies: a
    // escrita da resposta não é coisa para se fazer com ela na mão.
    let descricao = crate::superficies::com_descricao(c.id, Clone::clone);
    w.begin_object()?;
    w.field_u64("id", id as u64)?;
    w.field_str("role", ui::Papel::Janela.nome())?;
    w.field_str(
        "label",
        descricao.as_ref().map_or(c.nome, |d| d.titulo.as_str()),
    )?;
    let tela = ui::moldura_da_tela();
    // Um retângulo da camada, levado à tela e recortado a ela.
    let na_tela = |x: u32, y: u32, largura: u32, altura: u32| {
        let tela = tela?;
        let d = crate::grafico::compositor::InfoCamada {
            x: c.x.saturating_add_unsigned(x),
            y: c.y.saturating_add_unsigned(y),
            largura,
            altura,
            ..c
        }
        .na_tela(tela.largura, tela.altura);
        Some(ui::Moldura {
            x: d.x,
            y: d.y,
            largura: d.largura,
            altura: d.altura,
        })
    };
    if let Some(m) = na_tela(0, 0, c.largura, c.altura) {
        escrever_moldura(w, m)?;
    }
    escrever_acoes(w, id)?;
    w.key("children")?;
    w.begin_array()?;
    for (i, e) in descricao
        .iter()
        .flat_map(|d| d.elementos.iter().enumerate())
    {
        let Some(id) = ui::id_do_elemento(c.id, i) else {
            continue;
        };
        w.begin_object()?;
        w.field_u64("id", id as u64)?;
        let papel = match e.tipo {
            crate::superficies::Tipo::Botao => ui::Papel::Botao,
            crate::superficies::Tipo::Texto => ui::Papel::Texto,
            crate::superficies::Tipo::Campo => ui::Papel::CampoDeTexto,
            crate::superficies::Tipo::Area => ui::Papel::AreaDeTexto,
        };
        w.field_str("role", papel.nome())?;
        w.field_str("label", &e.rotulo)?;
        if let Some(m) = na_tela(
            e.moldura.x,
            e.moldura.y,
            e.moldura.largura,
            e.moldura.altura,
        ) {
            escrever_moldura(w, m)?;
        }
        if let Some(v) = &e.valor {
            w.field_str("value", v)?;
        }
        if e.tipo == crate::superficies::Tipo::Campo {
            escrever_coordenacao(w, id)?;
        }
        escrever_acoes(w, id)?;
        w.key("children")?;
        w.begin_array()?;
        w.end_array()?;
        w.end_object()?;
    }
    w.end_array()?;
    w.end_object()
}

/// Age sobre um elemento da árvore.
///
/// # Por que o erro vem no corpo
///
/// Pela mesma razão de `fs.list`: um elemento que não existe mais, ou uma
/// ação que ele não aceita, é uma resposta legítima a um pedido bem formado —
/// a árvore que o agente leu pode ter mudado desde então. `-32602` fica para
/// o pedido que o registro recusa.
/// De onde vem uma ação pedida por `ui.act`, para o log e para o programa
/// que a recebe: o agente do canal que pediu, ou a pessoa que pediu no
/// interpretador. `None` para quem não é nenhum dos dois — a autoridade
/// local —: a origem de uma ação é um agente ou uma pessoa, e uma origem
/// inventada viraria, no Terminal, o Enter de alguém.
///
/// Um processo não tem origem: a origem diz ao programa dono do campo **quem**
/// agiu — o Terminal confirma a linha de uma pessoa ou de um agente pela
/// origem —, e um processo que agisse com a origem de quem o lançou
/// confirmaria em nome dele uma linha que ele não viu. Até haver uma origem
/// de programa, com o dono do campo sabendo o que fazer com ela, a ação na
/// interface não é da interface nativa. Ver `docs/INTERFACE.md`.
fn origem_do_comando() -> Option<crate::ui::Origem> {
    use crate::autorizacao::Pedinte;
    match crate::autorizacao::pedinte()? {
        Pedinte::Canal(s) => Some(crate::ui::Origem::Agente(s)),
        Pedinte::Pessoa => Some(crate::ui::Origem::Pessoa),
        Pedinte::Processo(_) | Pedinte::Enlace | Pedinte::Kernel => None,
    }
}

fn ui_act(params: Json, w: &mut JsonWriter) -> fmt::Result {
    let id = params.member("id").and_then(|v| v.as_u64()).unwrap_or(0);
    let nome = params
        .member("action")
        .and_then(|v| v.as_str())
        .unwrap_or("");

    w.begin_object()?;
    w.field_u64("id", id)?;
    w.field_str("action", nome)?;

    let Some(acao) = crate::ui::Acao::de_nome(nome) else {
        w.field_bool("ok", false)?;
        w.field_str(
            "error",
            "acao desconhecida; as que existem: press, confirm, cancel, set_value",
        )?;
        return w.end_object();
    };

    // O valor chega como string JSON, e uma linha de comando carrega JSON
    // nos parâmetros: as aspas vêm escapadas e precisam ser resolvidas. Do
    // tamanho do maior valor de um campo de janela: o da linha de comando é
    // menor, e ela confere o dela.
    let mut buffer = [0u8; protocolo::usuario::descricao::MAIOR_TEXTO];
    let valor = match params.member("value") {
        None => None,
        Some(v) => match v.desescapar_em(&mut buffer) {
            Some(texto) => Some(texto),
            None => {
                w.field_bool("ok", false)?;
                w.field_str(
                    "error",
                    "o valor e grande demais, ou tem um escape invalido",
                )?;
                return w.end_object();
            }
        },
    };

    let id = u32::try_from(id).unwrap_or(0);
    let esperada = params.member("expect_version").and_then(|v| v.as_u64());
    let Some(origem) = origem_do_comando() else {
        w.field_bool("ok", false)?;
        w.field_str(
            "error",
            "a acao na interface e de um agente ou de uma pessoa, e quem pediu nao e nenhum dos dois",
        )?;
        return w.end_object();
    };
    match crate::ui::agir_com_versao(
        id,
        acao,
        valor,
        origem,
        crate::coordenacao::titular_da_autoridade(crate::autorizacao::autoridade_atual()),
        esperada,
    ) {
        Ok(efeito) => {
            w.field_bool("ok", true)?;
            if let crate::ui::Efeito::Executado(comando) = efeito {
                w.field_str("executed", &comando)?;
            }
        }
        Err(recusa) => {
            w.field_bool("ok", false)?;
            if let Some(codigo) = recusa.codigo {
                w.field_str("code", codigo.nome())?;
                explicar_falha(w, codigo, recusa.motivo)?;
            }
            w.field_str("error", recusa.motivo)?;
        }
    }
    // A versão do campo depois da ação: a que o próximo `expect_version`
    // diz.
    if crate::ui::e_campo(id) {
        w.field_u64(
            "version",
            crate::coordenacao::estado(&crate::coordenacao::recurso(id)).versao,
        )?;
    }
    // Depois da ação: é a revisão da árvore que o agente precisa ler de novo.
    w.field_u64("revision", crate::ui::revisao())?;
    w.end_object()
}

fn video_sample(params: Json, w: &mut JsonWriter) -> fmt::Result {
    // A amostra é do que o monitor mostra: o que outro núcleo compôs e o
    // primeiro ainda não levou à tela vai antes — ver
    // `grafico::apresentar_pendente`.
    crate::grafico::apresentar_pendente();
    let colunas = params
        .member("columns")
        .and_then(|v| v.as_u64())
        .unwrap_or(COLUNAS_PADRAO)
        .clamp(1, MAX_GRADE) as u32;
    let linhas = params
        .member("rows")
        .and_then(|v| v.as_u64())
        .unwrap_or(LINHAS_PADRAO)
        .clamp(1, MAX_GRADE) as u32;

    w.begin_object()?;

    // A tela física: o que o monitor mostra, depois do compositor. É contra
    // ela que a fumaça compara a fotografia do hospedeiro.
    let Some(tela) = crate::tela::tela_fisica() else {
        w.field_bool("present", false)?;
        return w.end_object();
    };

    w.field_bool("present", true)?;
    w.field_u64("width", tela.largura as u64)?;
    w.field_u64("height", tela.altura as u64)?;
    w.field_u64("columns", colunas as u64)?;
    w.field_u64("rows", linhas as u64)?;

    w.key("grid")?;
    w.begin_array()?;
    for linha in 0..linhas {
        // O centro de cada celula, e nao o canto: um ponto no canto de uma
        // grade grosseira cai exatamente na borda entre duas regioes, e
        // reportaria ora uma ora outra conforme o arredondamento.
        let y = (linha * 2 + 1) * tela.altura / (linhas * 2);

        w.begin_str()?;
        for coluna in 0..colunas {
            let x = (coluna * 2 + 1) * tela.largura / (colunas * 2);
            if coluna > 0 {
                w.push_char(' ')?;
            }
            match tela.ler_pixel(x, y) {
                Some(cor) => {
                    escrever_byte_hex(w, cor.r)?;
                    escrever_byte_hex(w, cor.g)?;
                    escrever_byte_hex(w, cor.b)?;
                }
                None => w.push_str("......")?,
            }
        }
        w.end_str()?;
    }
    w.end_array()?;

    w.end_object()
}

// ---------------------------------------------------------------------------
// irq.*
// ---------------------------------------------------------------------------

fn pci_list(_params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    w.field_str("mechanism", crate::arch::pci::MECANISMO)?;
    w.field_u64("count", crate::pci::total() as u64)?;
    // Os barramentos percorridos: o zero e o de trás de cada ponte que o
    // firmware numerou.
    w.field_u64("buses", crate::pci::barramentos() as u64)?;

    // O teto do inventário vai na resposta porque `count` pode ser maior que o
    // que a lista traz: um agente precisa distinguir "só há isto" de "isto é o
    // que coube".
    w.field_u64("capacity", crate::pci::MAX_DISPOSITIVOS as u64)?;

    w.key("devices")?;
    w.begin_array()?;
    let mut erro = Ok(());
    crate::pci::com_dispositivos(|d| {
        if erro.is_err() {
            return;
        }
        erro = (|| {
            w.begin_object()?;
            w.field_u64("bus", d.barramento as u64)?;
            w.field_u64("device", d.dispositivo as u64)?;
            w.field_u64("function", d.funcao as u64)?;
            w.field_u64("vendor", d.fabricante as u64)?;
            w.field_u64("model", d.modelo as u64)?;
            w.field_u64("class", d.classe as u64)?;
            w.field_u64("subclass", d.subclasse as u64)?;
            w.field_u64("interface", d.interface as u64)?;
            w.field_u64("revision", d.revisao as u64)?;
            w.field_str("role", d.o_que_faz())?;
            match d.primeira_regiao() {
                Some(regiao) => {
                    w.field_u64("mmio_base", regiao.base)?;
                    w.field_u64("mmio_size", regiao.tamanho)?;
                }
                None => {
                    w.key("mmio_base")?;
                    w.null_value()?;
                }
            }
            w.end_object()
        })();
    });
    erro?;
    w.end_array()?;
    w.end_object()
}

// ---------------------------------------------------------------------------
// disk.*
// ---------------------------------------------------------------------------

/// Quantos bytes de um setor o `disk.read` mostra quando ninguém pede um
/// número.
///
/// Sessenta e quatro porque é o que cabe numa tela de terminal sem rolar e o
/// suficiente para reconhecer uma assinatura, que é o uso real: confirmar que
/// o setor lido é o setor esperado. Quem quiser o resto pede.
const BYTES_MOSTRADOS_POR_PADRAO: u64 = 64;

fn disk_info(_params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    let estado = crate::bloco::com_o_disco(|disco| {
        (
            disco.capacidade(),
            disco.driver(),
            disco.duravel(),
            disco.vivo(),
            disco.leituras(),
            disco.contadores(),
            disco.erros(),
        )
    });
    match estado {
        Some((setores, driver, duravel, vivo, leituras, (escritas, descargas), erros)) => {
            w.field_bool("present", true)?;
            // Qual driver dirige o disco do sistema: virtio-blk ou nvme.
            w.field_str("driver", driver)?;
            w.field_bool("durable", duravel)?;
            // Um disco que não respondeu a tempo, ou respondeu outro pedido,
            // foi desligado pelo driver: segue presente, e nada mais passa.
            w.field_bool("alive", vivo)?;
            w.field_u64("sectors", setores)?;
            w.field_u64("sector_size", crate::bloco::TAMANHO_DO_SETOR as u64)?;
            w.field_u64("bytes", setores * crate::bloco::TAMANHO_DO_SETOR as u64)?;
            // O que o dispositivo confirmou e o que ele devolveu com erro,
            // desde o boot — ver `crate::bloco::Erros`.
            w.field_u64("reads", leituras)?;
            w.field_u64("writes", escritas)?;
            w.field_u64("flushes", descargas)?;
            w.key("errors")?;
            w.begin_object()?;
            w.field_u64("read", erros.leitura)?;
            w.field_u64("write", erros.escrita)?;
            w.field_u64("flush", erros.descarga)?;
            match erros.ultimo {
                Some(motivo) => w.field_str("last", motivo)?,
                None => {
                    w.key("last")?;
                    w.null_value()?;
                }
            }
            w.end_object()?;
        }
        // Ausência não é erro. A máquina pode legitimamente não ter disco, e
        // dizer isso é mais útil ao agente que um código de falha que ele
        // teria de distinguir de um disco quebrado.
        None => w.field_bool("present", false)?,
    }
    w.end_object()
}

fn disk_read(params: Json, w: &mut JsonWriter) -> fmt::Result {
    let setor = params
        .member("sector")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let mostrados = params
        .member("length")
        .and_then(|v| v.as_u64())
        .unwrap_or(BYTES_MOSTRADOS_POR_PADRAO)
        .min(crate::bloco::TAMANHO_DO_SETOR as u64) as usize;

    let mut buffer = [0u8; crate::bloco::TAMANHO_DO_SETOR];
    let resultado = crate::bloco::com_o_disco(|disco| disco.ler_setor(setor, &mut buffer));

    w.begin_object()?;
    w.field_u64("sector", setor)?;

    match resultado {
        None => {
            w.field_bool("ok", false)?;
            w.field_str("error", "nao ha disco nesta maquina")?;
        }
        Some(Err(motivo)) => {
            w.field_bool("ok", false)?;
            w.field_str("error", motivo)?;
        }
        Some(Ok(())) => {
            w.field_bool("ok", true)?;
            w.field_u64("length", mostrados as u64)?;

            // Hexadecimal e ASCII lado a lado, que é o formato em que um
            // despejo de setor se lê. O ASCII é o que deixa uma assinatura
            // saltar aos olhos; o hexadecimal é o que permite conferir os
            // bytes que não são texto.
            w.key("hex")?;
            escrever_hex(w, &buffer[..mostrados])?;
            w.key("ascii")?;
            escrever_ascii(w, &buffer[..mostrados])?;
        }
    }

    w.end_object()
}

/// Escreve os bytes como uma string hexadecimal, sem separadores.
///
/// Byte a byte, e não montando uma `String` antes, porque o escritor JSON já
/// é um fluxo: acumular 1 KiB de texto num `Vec` para escrevê-lo em seguida
/// seria alocar para nada.
fn escrever_hex(w: &mut JsonWriter, bytes: &[u8]) -> fmt::Result {
    w.begin_str()?;
    for &byte in bytes {
        escrever_byte_hex(w, byte)?;
    }
    w.end_str()
}

/// Escreve um byte como dois dígitos hexadecimais, dentro de uma string aberta.
fn escrever_byte_hex(w: &mut JsonWriter, byte: u8) -> fmt::Result {
    const DIGITOS: &[u8; 16] = b"0123456789abcdef";
    w.push_char(DIGITOS[(byte >> 4) as usize] as char)?;
    w.push_char(DIGITOS[(byte & 0xF) as usize] as char)
}

/// Escreve os bytes como texto, trocando o que não for imprimível por ponto.
fn escrever_ascii(w: &mut JsonWriter, bytes: &[u8]) -> fmt::Result {
    w.begin_str()?;
    for &byte in bytes {
        // O intervalo é o dos caracteres ASCII imprimíveis. Tudo fora dele
        // vira ponto — inclusive as aspas e a barra invertida, que exigiriam
        // escape no JSON e que ninguém procura num despejo de setor.
        let visivel = (0x20..0x7F).contains(&byte) && byte != b'"' && byte != b'\\';
        w.push_char(if visivel { byte as char } else { '.' })?;
    }
    w.end_str()
}

fn irq_stats(_params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    // A linha do teclado anda com cada tecla, e o total com ela: enquanto
    // um console pede uma senha, os contadores ficam retidos — ver
    // `crate::rastro` (a DT-1, a 3(c)).
    w.field_bool("held", crate::rastro::retidos())?;
    w.field_u64(
        "total",
        crate::rastro::mostrado("irq.stats.total", 0, crate::irq::total()),
    )?;
    // O total conta toda interrupcao; as linhas so contam as que cabem no
    // teto. Sem este campo a diferenca entre os dois seria um numero que nao
    // fecha e nao se explica.
    w.field_u64(
        "beyond_line_limit",
        crate::rastro::mostrado("irq.stats.beyond_line_limit", 0, crate::irq::fora_do_teto()),
    )?;

    // Os dispositivos virtio aparecem em separado porque uma linha de PCI e
    // compartilhada: no x86 o disco e a rede caem os dois na IRQ 11, e o
    // contador daquela linha nao diz qual dos dois interrompeu. Este e o
    // unico lugar onde a resposta existe.
    w.key("virtio")?;
    w.begin_array()?;
    let mut erro = Ok(());
    // Pela ordem: dois dispositivos podem dividir a linha.
    let mut i = 0u64;
    crate::virtio::com_interrupcoes(|nome, linha, avisos| {
        if erro.is_err() {
            return;
        }
        i += 1;
        erro = (|| {
            w.begin_object()?;
            w.field_str("device", nome)?;
            w.field_u64("line", linha as u64)?;
            w.field_u64(
                "count",
                crate::rastro::mostrado("irq.stats.virtio", i, avisos),
            )?;
            w.end_object()
        })();
    });
    erro?;
    w.end_array()?;

    w.key("lines")?;
    w.begin_array()?;
    let mut erro: Option<fmt::Error> = None;
    // Uma linha aparece quando dispara pela primeira vez: retida, a que não
    // aparecia fica de fora — ver `crate::rastro::mostrado_na_lista`.
    let primeira = crate::rastro::ler_a_lista("irq.stats.lines");
    crate::irq::com_contadores(|linha, nome, total| {
        if erro.is_some() {
            return;
        }
        let Some(conta) =
            crate::rastro::mostrado_na_lista("irq.stats.lines", linha as u64, total, primeira)
        else {
            return;
        };
        let resultado = (|| -> fmt::Result {
            w.begin_object()?;
            w.field_u64("line", linha as u64)?;
            w.field_str("name", nome)?;
            w.field_u64("count", conta)?;
            w.end_object()
        })();
        if let Err(e) = resultado {
            erro = Some(e);
        }
    });
    w.end_array()?;
    w.end_object()?;

    match erro {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

// ---------------------------------------------------------------------------
// tasks.*
// ---------------------------------------------------------------------------

fn tasks_stats(_params: Json, w: &mut JsonWriter) -> fmt::Result {
    let e = crate::tarefas::executor::estatisticas();
    let (ocupacao, capacidade, descartados) = crate::tarefas::entrada::estatisticas();

    w.begin_object()?;
    // A tarefa do console acorda com cada tecla: enquanto um console pede
    // uma senha, os contadores ficam retidos — ver `crate::rastro` (a DT-1,
    // a 3(c)).
    w.field_bool("held", crate::rastro::retidos())?;
    w.field_u64("spawned", e.lancadas)?;
    w.field_u64("completed", e.concluidas)?;
    w.field_u64("alive", e.lancadas.saturating_sub(e.concluidas))?;
    // Quantas vezes uma tarefa foi efetivamente avancada. A razao entre isto
    // e `wakes` diz se o executor esta trabalhando ou girando: com wakers
    // funcionando, os dois numeros andam juntos.
    w.field_u64(
        "polls",
        crate::rastro::mostrado("tasks.stats.polls", 0, e.avancos),
    )?;
    w.field_u64(
        "wakes",
        crate::rastro::mostrado("tasks.stats.wakes", 0, e.despertares),
    )?;
    // Despertares que encontraram a tarefa ja enfileirada. Nao sao perda: sao
    // trabalho que nao precisou ser feito, e sao a explicacao para a distancia
    // entre `wakes` e `polls`.
    w.field_u64(
        "wakes_coalesced",
        crate::rastro::mostrado("tasks.stats.wakes_coalesced", 0, e.despertares_juntados),
    )?;

    // A tabela de adormecidos. Quando ela lota, quem nao cabe nao dorme: pede
    // para ser acordado na hora e volta a rodar em espera ativa. Nada se
    // perde, mas o nucleo gira em vez de dormir -- e sem este numero a unica
    // prova disso era um aviso num anel de log que da a volta.
    let (dormindo, vagas) = crate::tarefas::relogio::ocupacao();
    w.key("sleepers")?;
    w.begin_object()?;
    w.field_u64("waiting", dormindo as u64)?;
    w.field_u64("capacity", vagas as u64)?;
    w.field_u64("without_slot", crate::tarefas::relogio::sem_vaga())?;
    w.end_object()?;
    // Tarefas que existem e nao rodam, porque a entrada delas nao coube na
    // fila de prontas — no lancamento ou num despertar. Diferente de zero aqui
    // explica uma tarefa parada que de outra forma pareceria apenas ociosa, e
    // sobrevive a volta do anel de log, que e onde a evidencia ficava antes.
    w.field_u64("never_scheduled", e.nunca_agendadas)?;

    w.key("input")?;
    w.begin_object()?;
    w.field_u64(
        "queued",
        crate::rastro::mostrado("tasks.stats.input.queued", 0, ocupacao as u64),
    )?;
    w.field_u64("capacity", capacidade as u64)?;
    // Byte descartado e requisicao corrompida. Um valor diferente de zero
    // aqui explica um erro de JSON que de outra forma pareceria inexplicavel.
    w.field_u64(
        "dropped",
        crate::rastro::mostrado("tasks.stats.input.dropped", 0, descartados),
    )?;
    // Perda de outra natureza: bytes que chegaram antes de o canal existir, e
    // que a subida da porta jogou fora. Publicado aqui porque no ARM o aviso
    // equivalente no log nao tem onde ser lido -- a unica serial e este canal.
    w.field_u64(
        "dropped_before_ready",
        crate::tarefas::entrada::descartados_no_boot(),
    )?;
    w.end_object()?;

    w.end_object()
}

fn tasks_list(_params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    // O teto do inventario e quantas tarefas ficaram de fora dele, pela mesma
    // razao de `pci.list`: a lista pode ser mais curta que a verdade, e quem
    // le precisa distinguir "so ha isto" de "isto e o que coube".
    w.field_u64(
        "capacity",
        crate::tarefas::executor::capacidade_do_inventario() as u64,
    )?;
    w.field_u64(
        "omitted",
        crate::tarefas::executor::estatisticas().fora_do_inventario,
    )?;
    w.key("tasks")?;
    w.begin_array()?;

    let mut erro: Option<fmt::Error> = None;
    crate::tarefas::executor::com_inventario(|inscricao| {
        if erro.is_some() {
            return;
        }
        let resultado = (|| -> fmt::Result {
            w.begin_object()?;
            w.field_u64("id", inscricao.id)?;
            w.field_str("name", inscricao.nome)?;
            w.field_bool("alive", inscricao.viva)?;
            w.end_object()
        })();
        if let Err(e) = resultado {
            erro = Some(e);
        }
    });

    w.end_array()?;
    w.end_object()?;

    match erro {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

// ---------------------------------------------------------------------------
// user.*
// ---------------------------------------------------------------------------

fn user_run(params: Json, w: &mut JsonWriter) -> fmt::Result {
    let caminho = params.member("path").and_then(|v| v.as_str());

    w.begin_object()?;
    // O caminho e devolvido junto com a resposta: o lancamento nao espera o
    // processo, entao quem perguntar depois precisa saber a qual programa o
    // `last_exit` se refere.
    w.field_str("program", caminho.unwrap_or("<exemplo embutido>"))?;
    // Com a autoridade de quem pediu: o processo de um agente abre e executa
    // o que o papel do agente alcança — ver [`crate::autorizacao`]. O código
    // de fora da imagem, só com o selo de um editor em que o papel confia —
    // ver `usuario::codigo`.
    match crate::usuario::lancar_conferido(caminho, crate::autorizacao::autoridade_atual()) {
        Ok(id) => {
            w.field_bool("launched", true)?;
            w.field_u64("thread_id", id)?;
        }
        // O gate deixou o caminho, e o arquivo não prova de onde veio: o
        // código do que falta, e a explicação. A recusa já está na
        // auditoria, como execução da decisão.
        Err(crate::usuario::NaoLancou::Codigo(crate::usuario::codigo::Recusa::Procedencia(
            falta,
            motivo,
        ))) => {
            w.field_bool("launched", false)?;
            w.field_str("code", falta.resposta())?;
            w.field_str("error", &motivo)?;
            explicar_falha(w, politica::Codigo::DenyPolicy, &motivo)?;
        }
        // O gate recusou, depois de decidir o comando, no pedido decidido de
        // novo no nascimento — quem pediu foi contido, saiu ou foi revogado
        // no meio, ou a política mudou —, ou na confiança no editor do
        // código, perguntada de novo ali. O código e o motivo da recusa de
        // verdade, já gravada, e a explicação: é a decisão do comando, feita
        // de novo.
        Err(crate::usuario::NaoLancou::Recusado(codigo, motivo)) => {
            w.field_bool("launched", false)?;
            w.field_str("code", codigo.nome())?;
            w.field_str("error", motivo)?;
            explicar_falha(w, codigo, motivo)?;
        }
        // O gate recusou nas perguntas sobre quem pede um processo — o
        // journal recusado, quem pede encerrado ou contido, o editor em quem
        // o papel não confia, o papel que falta, a cota esgotada, também a
        // contada de novo ao nascer —: o código e o motivo de verdade, já
        // gravados — a recusa do gate, e o desfecho deste comando, a execução
        // da decisão dele com o mesmo código e o detalhe que o gate gravou,
        // abreviado como todo detalhe acima do teto quando a citação da
        // decisão o alonga; na última palavra, só o desfecho —, e nenhuma
        // explicação. A explicação lê a decisão do comando — o papel e a
        // permissão com que o gate o decidiu —, e estas recusas não são
        // ela: a cota sairia "o seu
        // papel não permite process.run", a sessão que acabou com o papel
        // de antes, o encerrado com "um administrador pode liberá-la". Ver
        // `usuario::NaoLancou::PorQuemPede`.
        Err(crate::usuario::NaoLancou::PorQuemPede(codigo, motivo)) => {
            w.field_bool("launched", false)?;
            w.field_str("code", codigo.nome())?;
            w.field_str("error", motivo)?;
        }
        // O arquivo que não se lê, a imagem que não se carrega — não é um
        // ELF deste processador, um segmento fora do lugar, o manifesto que
        // não se lê —, o fio que não nasce: o motivo, já gravado como o
        // desfecho do comando.
        Err(outro) => {
            w.field_bool("launched", false)?;
            w.field_str("error", outro.motivo())?;
        }
    }
    w.end_object()
}

fn user_stats(_params: Json, w: &mut JsonWriter) -> fmt::Result {
    let (chamadas, recusadas, bytes) = crate::usuario::estatisticas();
    let (bifurcacoes, trocas, saidas) = crate::usuario::estatisticas_de_processo();
    let (aberturas, leituras, bytes_lidos) = crate::usuario::estatisticas_de_arquivo();

    w.begin_object()?;
    // As chamadas do Terminal andam com cada tecla: enquanto um console pede
    // uma senha, os contadores ficam retidos — ver `crate::rastro` (a DT-1,
    // a 3(c)).
    w.field_bool("held", crate::rastro::retidos())?;
    w.field_u64(
        "syscalls",
        crate::rastro::mostrado("user.stats.syscalls", 0, chamadas),
    )?;
    w.field_u64("forks", bifurcacoes)?;
    w.field_u64("execs", trocas)?;
    w.field_u64("exits", saidas)?;
    // Recusadas sao pedidos que o kernel se negou a atender: numero de chamada
    // desconhecido, ou um ponteiro que nao pertence ao processo. Um valor que
    // sobe sozinho denuncia um processo tentando alcancar o que nao e dele.
    w.field_u64(
        "rejected",
        crate::rastro::mostrado("user.stats.rejected", 0, recusadas),
    )?;
    w.field_u64(
        "bytes_written",
        crate::rastro::mostrado("user.stats.bytes_written", 0, bytes),
    )?;
    // A interface nativa: pedidos ao registro atendidos, e os que nem
    // chegaram a um comando — JSON quebrado, método ou parâmetro errado.
    let (pedidos, invalidos) = crate::nativo::estatisticas();
    w.field_u64(
        "native_requests",
        crate::rastro::mostrado("user.stats.native_requests", 0, pedidos),
    )?;
    w.field_u64(
        "native_invalid",
        crate::rastro::mostrado("user.stats.native_invalid", 0, invalidos),
    )?;
    // Arquivos: quantos descritores foram abertos, quantas leituras
    // aconteceram por eles e quantos bytes vieram. `opens` sem `reads` e um
    // programa que abriu e desistiu; `reads` sem `bytes_read` e um arquivo
    // que acabou.
    w.field_u64(
        "opens",
        crate::rastro::mostrado("user.stats.opens", 0, aberturas),
    )?;
    w.field_u64(
        "reads",
        crate::rastro::mostrado("user.stats.reads", 0, leituras),
    )?;
    w.field_u64(
        "bytes_read",
        crate::rastro::mostrado("user.stats.bytes_read", 0, bytes_lidos),
    )?;
    // Memoria nova que os processos pediram por `mapear`: quantas chamadas
    // deram certo e quantas paginas elas deram, desde o boot. Paginas sem
    // mapeamentos nao existem; mapeamentos que crescem sem parar sao um
    // processo pedindo memoria que nao devolve.
    let (mapeamentos, paginas) = crate::usuario::estatisticas_de_memoria();
    w.field_u64(
        "maps",
        crate::rastro::mostrado("user.stats.maps", 0, mapeamentos),
    )?;
    w.field_u64(
        "pages_mapped",
        crate::rastro::mostrado("user.stats.pages_mapped", 0, paginas),
    )?;
    // Quantos descritores o fio que atende este comando tem abertos. E o do
    // canal do agente, nao o de um processo -- ele mostra os tres padrao, que
    // e o que todo fio recebe.
    w.field_u64(
        "descriptors_open",
        crate::fios::com_descritores(|t| t.abertos()).unwrap_or(0) as u64,
    )?;

    w.key("last_exit")?;
    match crate::usuario::ultima_saida() {
        Some(codigo) => w.i64_value(codigo)?,
        None => w.null_value()?,
    }

    w.field_u64("user_base", crate::usuario::BASE)?;
    w.field_u64("user_top", crate::usuario::TETO)?;
    // O codigo que o programa de exemplo devolve. Publicado para que quem
    // chama `user.run` possa conferir que o `last_exit` veio dele, e nao de
    // um processo anterior ou de uma falha.
    w.field_u64(
        "example_exit_code",
        crate::usuario::exemplo::CODIGO_DE_SAIDA as u64,
    )?;
    w.end_object()
}

// ---------------------------------------------------------------------------
// threads.*
// ---------------------------------------------------------------------------

fn threads_stats(_params: Json, w: &mut JsonWriter) -> fmt::Result {
    let (vivos, trocas, quanta_vencidos) = crate::fios::estatisticas();

    w.begin_object()?;
    // As trocas andam com cada tecla: enquanto um console pede uma senha,
    // ficam retidas — ver `crate::rastro` (a DT-1, a 3(c)).
    w.field_bool("held", crate::rastro::retidos())?;
    w.field_u64("alive", vivos as u64)?;
    w.field_u64(
        "context_switches",
        crate::rastro::mostrado("threads.stats.context_switches", 0, trocas),
    )?;
    // Um quantum vence sem gerar troca quando nao ha outro fio pronto, entao
    // comparar os dois numeros diz se o sistema tem concorrencia de verdade ou
    // um fio so. Muitas trocas e poucos vencimentos significa que os fios
    // cedem sozinhos; o contrario, que alguem segura a CPU ate o timer tira-la.
    w.field_u64(
        "quantum_expirations",
        crate::rastro::mostrado("threads.stats.quantum_expirations", 0, quanta_vencidos),
    )?;
    w.field_u64("quantum_ticks", crate::fios::QUANTUM_EM_TIQUES as u64)?;
    w.field_u64("max_threads", crate::fios::MAX_FIOS as u64)?;
    // Quantos fios mortos ja foram desmontados. Comparado com `alive` e com
    // `max_threads`, e o que distingue "o sistema esta parado" de "o sistema
    // criou e recolheu centenas de fios" — duas situacoes que um retrato
    // instantaneo da tabela mostra identicas.
    w.field_u64("reaped", crate::fios::recolhidos())?;
    // E os dois numeros do parentesco. `harvested` conta as colheitas de
    // `esperar`; `zombies` e quantos filhos ja terminaram e ainda guardam o
    // codigo de saida para um pai que nao perguntou.
    //
    // Um `zombies` que so cresce e o sintoma de um processo que bifurca e
    // nao espera: cada filho retem uma das vagas de fio ate o pai morrer. E
    // a unica forma de ver isso de fora, porque um retrato da tabela mostra
    // "done" para o que ja foi e para o que ainda vai ser recolhido.
    let (colhidos, zumbis) = crate::fios::colheita();
    w.field_u64("harvested", colhidos)?;
    w.field_u64("zombies", zumbis as u64)?;
    // Os termos de `process.terminate`: os pedidos que ainda esperam um
    // ponto seguro, e os processos que ja morreram por um. Um pendente que
    // nao baixa e um processo que nao volta de uma chamada.
    let (pendentes, terminados) = crate::fios::terminos();
    w.field_u64("terminate_pending", pendentes as u64)?;
    w.field_u64("terminated", terminados)?;
    w.end_object()
}

fn threads_list(_params: Json, w: &mut JsonWriter) -> fmt::Result {
    // O `scheduled` do fio do Terminal, e o do ocioso do núcleo que ele
    // acorda, andam com cada tecla: enquanto um console pede uma senha,
    // ficam retidos — ver `crate::rastro` (a DT-1, a 3(c)).
    let _ = crate::rastro::ler_a_lista("threads.list.scheduled");
    w.begin_object()?;
    w.field_bool("held", crate::rastro::retidos())?;
    w.key("threads")?;
    w.begin_array()?;

    let mut erro: Option<fmt::Error> = None;
    // Os números que o retrato mostrou, para o rastro tirar da tabela os
    // fios que morreram — ver `crate::rastro::podar_a_lista`.
    let mut vistos = alloc::vec::Vec::with_capacity(crate::fios::MAX_FIOS);
    crate::fios::com_inscricoes(|inscricao| {
        vistos.push(inscricao.id);
        if erro.is_some() {
            return;
        }
        let resultado = (|| -> fmt::Result {
            w.begin_object()?;
            w.field_u64("id", inscricao.id)?;
            w.field_str("name", inscricao.nome)?;
            w.field_str("state", inscricao.estado)?;
            w.field_u64(
                "scheduled",
                crate::rastro::mostrado_desde_o_nascimento(
                    "threads.list.scheduled",
                    inscricao.id,
                    inscricao.escalonamentos,
                ),
            )?;
            // Em que núcleo ele está agora, e a qual está preso, se a algum.
            w.key("core")?;
            match inscricao.nucleo {
                Some(n) => w.u64_value(n as u64)?,
                None => w.null_value()?,
            }
            w.key("pinned")?;
            match inscricao.fixo {
                Some(n) => w.u64_value(n as u64)?,
                None => w.null_value()?,
            }
            w.end_object()
        })();
        if let Err(e) = resultado {
            erro = Some(e);
        }
    });
    crate::rastro::podar_a_lista("threads.list.scheduled", &mut vistos);

    w.end_array()?;
    w.end_object()?;

    match erro {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

// ---------------------------------------------------------------------------
// memory.*
// ---------------------------------------------------------------------------

fn memory_stats(_params: Json, w: &mut JsonWriter) -> fmt::Result {
    let mem = crate::machine::estatisticas();

    w.begin_object()?;
    w.field_u64("usable_bytes", mem.utilizavel)?;
    // RAM de verdade, que o bootloader retem e que um dia se recupera.
    w.field_u64("bootloader_bytes", mem.bootloader)?;
    // A soma do mapa inteiro, e nao quanta memoria a maquina tem: o mapa
    // descreve espaco de enderecamento, e o buraco de MMIO de uma maquina de
    // 128 MiB chega a doze gibibytes. O campo se chamava `total_bytes` e era
    // lido como memoria instalada — plausivel, e errado por duas ordens de
    // grandeza.
    w.field_u64("described_bytes", mem.descrito)?;
    w.field_u64("region_count", mem.regioes as u64)?;
    // Se o mapa não coube na tabela, dizemos — um agente não tem como
    // desconfiar sozinho de um número que parece plausível.
    w.field_u64(
        "dropped_regions",
        crate::machine::regioes_descartadas() as u64,
    )?;
    // Quanto espaco virtual ja foi entregue a registradores de dispositivo.
    // Nao sai da RAM utilizavel — e uma faixa propria —, mas e o unico numero
    // que revela um driver mapeando mais do que devia.
    w.field_u64("device_mapped_bytes", crate::mmio::reservado())?;
    w.end_object()
}

fn memory_regions(params: Json, w: &mut JsonWriter) -> fmt::Result {
    let limite = params
        .member("limit")
        .and_then(|v| v.as_u64())
        .unwrap_or(u64::MAX);
    let so_utilizaveis = params
        .member("usable_only")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    w.begin_object()?;
    w.key("regions")?;
    w.begin_array()?;

    // `com_regioes` empresta cada região só durante a chamada, então
    // serializamos na hora em vez de copiar para uma lista intermediária —
    // que exigiria a alocação que ainda não temos.
    let mut emitidas = 0u64;
    let mut erro: Option<fmt::Error> = None;

    crate::machine::com_regioes(|regiao| {
        if erro.is_some() || emitidas >= limite {
            return;
        }
        if so_utilizaveis && regiao.tipo != crate::machine::TipoRegiao::Utilizavel {
            return;
        }

        let resultado = (|| -> fmt::Result {
            w.begin_object()?;
            w.field_u64("start", regiao.inicio)?;
            w.field_u64("end", regiao.fim)?;
            w.field_u64("size", regiao.tamanho())?;
            w.field_str("kind", regiao.tipo.nome())?;
            w.end_object()
        })();

        match resultado {
            Ok(()) => emitidas += 1,
            Err(e) => erro = Some(e),
        }
    });

    w.end_array()?;
    w.field_u64("count", emitidas)?;
    w.end_object()?;

    match erro {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

// ---------------------------------------------------------------------------
// traps.* e debug.*
// ---------------------------------------------------------------------------

fn traps_stats(_params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    w.field_u64("total", crate::traps::total())?;
    // Diferente de zero significa que uma excecao aconteceu dentro de uma
    // secao critica de `traps`: o total esta certo, mas `by_type` e `last`
    // perderam essa falha. Aparece aqui para nao sumir em silencio.
    w.field_u64("details_lost", crate::traps::detalhes_perdidos())?;
    // E a outra forma de `by_type` deixar de somar `total`: a tabela de tipos
    // encheu. A trava foi obtida, a vaga e que faltou — causa diferente, efeito
    // igual para quem le, numero proprio.
    w.field_u64("types_lost", crate::traps::tipos_perdidos())?;
    // Os `#DB` do passo que chegaram ao anel 0 e voltaram: o passo que o
    // `mov ss` de um processo adia ate depois da `syscall` (o cenario do
    // CVE-2018-8897). Nao e falha — o processo morre do passo na volta, e e
    // essa morte que `by_type` conta —, e e zero no ARM.
    w.field_u64("kernel_single_steps", crate::traps::passos_do_anel_0())?;

    w.key("by_type")?;
    w.begin_array()?;
    let mut erro: Option<fmt::Error> = None;
    crate::traps::com_contadores(|nome, total| {
        if erro.is_some() {
            return;
        }
        let resultado = (|| -> fmt::Result {
            w.begin_object()?;
            w.field_str("name", nome)?;
            w.field_u64("count", total)?;
            w.end_object()
        })();
        if let Err(e) = resultado {
            erro = Some(e);
        }
    });
    w.end_array()?;

    w.key("last")?;
    match crate::traps::ultima() {
        Some(falha) => {
            w.begin_object()?;
            w.field_u64("seq", falha.seq)?;
            w.field_str("name", falha.nome)?;
            w.field_u64("pc", falha.pc)?;
            w.key("address")?;
            match falha.endereco {
                Some(endereco) => w.u64_value(endereco)?,
                None => w.null_value()?,
            }
            // O código de erro vai cru: qualquer decodificação nossa perderia
            // bits que podem importar, e o agente tem o manual da arquitetura.
            w.field_u64("raw_code", falha.codigo)?;
            w.end_object()?;
        }
        None => w.null_value()?,
    }

    w.end_object()?;

    match erro {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

fn debug_trigger(params: Json, w: &mut JsonWriter) -> fmt::Result {
    // `kind` é obrigatório e já foi validado como texto pelo registro, mas o
    // *valor* ainda pode ser qualquer coisa — validação de domínio é do
    // handler.
    let tipo = params.member("kind").and_then(|v| v.as_str()).unwrap_or("");

    w.begin_object()?;
    match tipo {
        "breakpoint" => {
            let antes = crate::traps::total();

            // Se o tratamento de exceções estiver quebrado, o kernel morre
            // nesta linha e o agente recebe um timeout em vez de resposta —
            // que também é um resultado informativo.
            crate::arch::disparar_breakpoint();

            w.field_str("triggered", "breakpoint")?;
            // Chegar aqui é a prova: o handler rodou e devolveu o controle.
            w.field_bool("survived", true)?;
            w.field_u64("traps_before", antes)?;
            w.field_u64("traps_after", crate::traps::total())?;
        }
        "fatal" => {
            // Uma falha *de verdade*, da qual nao se volta.
            //
            // Existe porque o modo post-mortem era a unica parte do kernel sem
            // forma de ser exercitada de fora: ate aqui, provoca-lo exigia
            // recompilar com um defeito plantado a mao. E e o caminho que
            // fecha o ciclo com `cargo xtask simbolo`, traduzindo em arquivo e
            // linha o `pc` que `traps.stats` passa a reportar.
            //
            // Agendamos em vez de falhar aqui. A serializacao e em streaming:
            // neste ponto o envelope JSON-RPC esta aberto e o `\n` que fecha o
            // quadro ainda nao saiu. Falhar agora deixaria o cliente esperando
            // para sempre por uma linha que nunca se completa. O laco dispara
            // a falha depois de a resposta estar inteira no fio.
            super::agendar_falha(super::Falha::Fatal);

            w.field_str("scheduled", "fatal")?;
            w.field_bool("survived", false)?;
            w.field_str(
                "warning",
                "o kernel falha logo apos esta resposta e entra em modo post-mortem",
            )?;
        }
        "stack_overflow" => {
            // Um estouro *de verdade* da pilha em que um handler de exceção
            // roda — no ARM, a pilha de exceção do núcleo; no x86, a de
            // kernel do fio, com a falha dupla na IST. Agendado como o
            // `fatal`, e pelo mesmo motivo.
            //
            // Existe porque o desfecho de um estouro é o que só se vê
            // estourando: no ARM, sem a conferência da entrada dos vetores,
            // o quadro descia pela guarda até a pilha de exceção de outro
            // núcleo antes de qualquer relatório.
            super::agendar_falha(super::Falha::Estouro);

            w.field_str("scheduled", "stack_overflow")?;
            w.field_bool("survived", false)?;
            w.field_str(
                "warning",
                "o kernel estoura a pilha de excecao logo apos esta resposta e entra em modo post-mortem",
            )?;
        }
        #[cfg(target_arch = "aarch64")]
        "stack_overflow_edge" => {
            // O mesmo estouro, na borda da guarda: o `sp` nos 272 bytes de
            // baixo dela, onde o quadro do aninhamento seguinte começaria na
            // vaga vizinha. A recursão do `stack_overflow` chega à guarda
            // pelo alto e não passa por aqui. Só no ARM, que é onde a entrada
            // dos vetores empilha o quadro.
            super::agendar_falha(super::Falha::EstouroNaBorda);

            w.field_str("scheduled", "stack_overflow_edge")?;
            w.field_bool("survived", false)?;
            w.field_str(
                "warning",
                "o kernel estoura a pilha de excecao logo apos esta resposta e entra em modo post-mortem",
            )?;
        }
        "hang_core" => {
            // Um núcleo travado de propósito, com as interrupções
            // desligadas — ver `nucleos::travar`. Pela mesma permissão dos
            // outros tipos, e com o tipo como recurso: uma política pode dar
            // `breakpoint` sem dar isto.
            let nucleo = params.member("core").and_then(|v| v.as_u64());
            let ms = params.member("ms").and_then(|v| v.as_u64()).unwrap_or(0);
            w.field_bool("survived", true)?;
            match nucleo {
                None => w.field_str("error", "hang_core exige `core`")?,
                Some(n) => match crate::nucleos::travar(n as usize, ms) {
                    Ok(fio) => {
                        w.field_str("triggered", "hang_core")?;
                        w.field_u64("core", n)?;
                        w.field_u64("ms", ms)?;
                        w.field_bool("forever", ms == 0)?;
                        w.field_u64("thread", fio)?;
                    }
                    Err(motivo) => w.field_str("error", motivo)?,
                },
            }
        }
        outro => {
            w.field_bool("survived", true)?;
            w.field_str("error", "tipo de excecao nao suportado")?;
            w.field_str("requested", outro)?;
            #[cfg(target_arch = "aarch64")]
            let suportados = "breakpoint, fatal, stack_overflow, stack_overflow_edge, hang_core";
            #[cfg(not(target_arch = "aarch64"))]
            let suportados = "breakpoint, fatal, stack_overflow, hang_core";
            w.field_str("supported", suportados)?;
        }
    }
    w.end_object()
}

// ---------------------------------------------------------------------------
// log.*
// ---------------------------------------------------------------------------

fn log_tail(params: Json, w: &mut JsonWriter) -> fmt::Result {
    let quantidade = params
        .member("count")
        .and_then(|v| v.as_u64())
        .unwrap_or(32)
        .min(u32::MAX as u64) as usize;

    let nivel_minimo = params
        .member("min_level")
        .and_then(|v| v.as_str())
        .and_then(crate::log::Level::de_nome)
        .unwrap_or(crate::log::Level::Trace);

    w.begin_object()?;
    w.key("records")?;
    w.begin_array()?;

    let mut erro: Option<fmt::Error> = None;
    crate::log::ultimos(quantidade, nivel_minimo, |registro| {
        if erro.is_some() {
            return;
        }
        let resultado = (|| -> fmt::Result {
            w.begin_object()?;
            w.field_u64("seq", registro.seq)?;
            w.field_u64("uptime_ms", registro.uptime_ms)?;
            w.field_str("level", registro.level.nome())?;
            w.field_str("subsystem", registro.subsistema)?;
            w.field_str("message", registro.mensagem())?;
            // Quantos bytes da mensagem nao couberam. Zero na esmagadora maioria;
            // diferente de zero e a diferenca entre ler um fato e ler metade dele.
            if registro.perdidos() > 0 {
                w.field_u64("truncated_bytes", registro.perdidos() as u64)?;
            }
            w.end_object()
        })();
        if let Err(e) = resultado {
            erro = Some(e);
        }
    });

    w.end_array()?;
    w.field_u64("total_emitted", crate::log::total_emitidos())?;
    w.end_object()?;

    match erro {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// A versão de um campo e quem o tem arrendado agora — `null` se ninguém.
/// É o que um agente lê antes de editar: a versão vai no `expect_version`,
/// e o arrendamento diz se o campo é de outro.
fn escrever_coordenacao(w: &mut JsonWriter, id: u32) -> fmt::Result {
    let e = crate::coordenacao::estado(&crate::coordenacao::recurso(id));
    w.field_u64("version", e.versao)?;
    w.key("lease")?;
    match &e.arrendamento {
        Some(a) => escrever_arrendamento(w, a),
        None => w.null_value(),
    }
}

/// O arrendamento de um campo, como o relatório o escreve.
fn escrever_arrendamento(
    w: &mut JsonWriter,
    a: &politica::arrendamento::Arrendamento,
) -> fmt::Result {
    let (tipo, quem) = crate::coordenacao::descrever(&a.titular);
    w.begin_object()?;
    w.field_str("holder", tipo)?;
    w.field_str("by", &quem)?;
    w.field_u64("since_ms", a.desde_ms)?;
    w.field_u64("expires_ms", a.expira_ms)?;
    w.end_object()
}

/// O campo de `ui.claim` e `ui.release`: o elemento, se é um campo.
fn campo_do_pedido(id: Option<u64>) -> Option<u32> {
    let id = u32::try_from(id?).ok()?;
    (crate::ui::existe(id) && crate::ui::e_campo(id)).then_some(id)
}

fn ui_claim(params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    let Some(id) = campo_do_pedido(params.member("id").and_then(|v| v.as_u64())) else {
        w.field_bool("ok", false)?;
        return w
            .field_str("error", "nao ha campo com este id")
            .and_then(|()| w.end_object());
    };
    let Some(titular) =
        crate::coordenacao::titular_da_autoridade(crate::autorizacao::autoridade_atual())
    else {
        w.field_bool("ok", false)?;
        return w
            .field_str("error", "quem pediu nao tem titular de arrendamento")
            .and_then(|()| w.end_object());
    };
    let prazo = params
        .member("ttl_ms")
        .and_then(|v| v.as_u64())
        .unwrap_or(crate::coordenacao::PRAZO_PADRAO_MS);
    let recurso = crate::coordenacao::recurso(id);
    // A linha de credencial de um console — o nome, uma senha, um passo da
    // cerimônia — é da Pessoa no teclado dele: ninguém a arrenda pela
    // árvore. Recusada e gravada pela coordenação (a DT-1, a 3(a)).
    // E a do físico com o console por cima, depois da sequência de atenção
    // (a C4 (a)).
    if let Some(motivo) =
        crate::ui::console_da_linha(id).and_then(crate::interpretador::claim_recusado)
    {
        let codigo =
            crate::coordenacao::recusar_na_credencial(&recurso, titular, "ui.claim", motivo);
        w.field_bool("ok", false)?;
        w.field_str("code", codigo.nome())?;
        w.field_str("error", motivo)?;
        explicar_falha(w, codigo, motivo)?;
        w.field_u64("version", crate::coordenacao::estado(&recurso).versao)?;
        return w.end_object();
    }
    match crate::coordenacao::tomar(&recurso, titular, prazo) {
        Ok(a) => {
            w.field_bool("ok", true)?;
            w.key("lease")?;
            escrever_arrendamento(w, &a)?;
        }
        Err(codigo) => {
            w.field_bool("ok", false)?;
            w.field_str("code", codigo.nome())?;
            w.field_str("error", "outro titular tem o arrendamento")?;
            explicar_falha(w, codigo, "outro titular tem o arrendamento")?;
            if let Some(a) = crate::coordenacao::estado(&recurso).arrendamento {
                w.key("lease")?;
                escrever_arrendamento(w, &a)?;
            }
        }
    }
    w.field_u64("version", crate::coordenacao::estado(&recurso).versao)?;
    w.end_object()
}

fn ui_release(params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    let Some(id) = campo_do_pedido(params.member("id").and_then(|v| v.as_u64())) else {
        w.field_bool("ok", false)?;
        return w
            .field_str("error", "nao ha campo com este id")
            .and_then(|()| w.end_object());
    };
    let Some(titular) =
        crate::coordenacao::titular_da_autoridade(crate::autorizacao::autoridade_atual())
    else {
        w.field_bool("ok", false)?;
        return w
            .field_str("error", "quem pediu nao tem titular de arrendamento")
            .and_then(|()| w.end_object());
    };
    match crate::coordenacao::soltar(&crate::coordenacao::recurso(id), titular) {
        Ok(()) => w.field_bool("ok", true)?,
        Err(codigo) => {
            w.field_bool("ok", false)?;
            w.field_str("code", codigo.nome())?;
            w.field_str("error", "o arrendamento nao e seu")?;
            explicar_falha(w, codigo, "o arrendamento nao e seu")?;
        }
    }
    w.end_object()
}

// ---------------------------------------------------------------------------
// Mensagens: ver crate::mensagens. Cada handler age pelo titular da sessão
// que pediu — nunca por um parâmetro — e o de `message.send`, sobre o
// destinatário que a decisão resolveu.
// ---------------------------------------------------------------------------

/// Escreve a recusa de uma operação de mensagem.
fn recusa_de_mensagem(w: &mut JsonWriter, codigo: politica::Codigo, motivo: &str) -> fmt::Result {
    w.field_bool("ok", false)?;
    w.field_str("code", codigo.nome())?;
    w.field_str("error", motivo)?;
    explicar_falha(w, codigo, motivo)?;
    w.end_object()
}

/// O titular da sessão, ou a recusa escrita.
fn titular_de_mensagens(w: &mut JsonWriter) -> Result<crate::mensagens::Remetente, fmt::Result> {
    crate::mensagens::Remetente::da_sessao().ok_or_else(|| {
        recusa_de_mensagem(
            w,
            politica::Codigo::DenyNotAuthenticated,
            "a sessao nao tem titular de mensagens",
        )
    })
}

fn message_send(params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    let remetente = match titular_de_mensagens(w) {
        Ok(r) => r,
        Err(r) => return r,
    };
    // O destinatário é o que a decisão viu: o handler não o resolve de novo.
    // E confere que é o do pedido — a licença e os parâmetros são do mesmo
    // comando; se um dia não forem, nada é mandado.
    let pedido = params.member("to").and_then(|v| v.as_str());
    let Some(destino) =
        crate::autorizacao::destino_decidido().filter(|d| Some(d.texto.as_str()) == pedido)
    else {
        return recusa_de_mensagem(
            w,
            politica::Codigo::DenyResource,
            "sem destinatario decidido",
        );
    };
    let nonce = params.member("nonce").and_then(|v| v.as_u64()).unwrap_or(0);
    let prazo = params.member("ttl_ms").and_then(|v| v.as_u64());
    // O corpo desescapado nunca é maior que o escrito: um buffer do tamanho
    // do escrito sempre cabe, e o teto é conta da tabela, gravada lá.
    let bruto = params.member("body");
    let mut buffer = alloc::vec![0u8; bruto.map_or(0, |b| b.0.len())];
    let Some(corpo) = bruto.and_then(|b| b.desescapar_em(&mut buffer)) else {
        crate::autorizacao::auditar_mensagem(
            crate::autorizacao::AtorDeMensagem::Autoridade(crate::autorizacao::autoridade_atual()),
            "message.send",
            &destino.texto,
            politica::Codigo::InvalidArgument,
            "o corpo nao e texto",
        );
        return recusa_de_mensagem(w, politica::Codigo::InvalidArgument, "o corpo nao e texto");
    };
    let (resultado, duravel) = crate::mensagens::enviar(&remetente, &destino, corpo, nonce, prazo);
    match resultado {
        Ok((id, e)) => {
            w.field_bool("ok", true)?;
            w.field_str("id", &id)?;
            w.field_u64("version", e.versao)?;
            w.field_bool("duplicate", e.duplicata)?;
            w.field_str("to", &destino.texto)?;
            escrever_duravel(w, duravel)?;
            w.end_object()
        }
        Err(r) => recusa_de_mensagem(w, r.codigo(), r.motivo()),
    }
}

/// Se o que a operação mudou está no journal. `durable: true` é uma
/// promessa: a mudança está escrita, descarregada e ancorada, e não volta
/// atrás num reboot. `false` diz que ela vale só em memória, e por quê.
pub(crate) fn escrever_duravel(
    w: &mut JsonWriter,
    duravel: crate::mensagens::Duravel,
) -> fmt::Result {
    w.field_bool("durable", duravel.is_ok())?;
    if let Err(motivo) = duravel {
        w.field_str("memory_only", motivo)?;
    }
    Ok(())
}

/// O remetente de uma mensagem, como a leitura o escreve: o tipo e quem.
fn escrever_remetente(w: &mut JsonWriter, dono: politica::mensagens::Dono) -> fmt::Result {
    let (tipo, quem) = crate::mensagens::descrever(dono);
    w.key("from")?;
    w.begin_object()?;
    w.field_str("type", tipo)?;
    if let Some((campo, valor)) = quem {
        w.field_str(campo, &valor)?;
    }
    if let politica::mensagens::Dono::Agente(k) | politica::mensagens::Dono::Administrador(k) = dono
    {
        w.field_str("key", &sigilo::hex(&k))?;
    }
    w.end_object()
}

/// A leitura da caixa de `remetente`, escrita em `w` — pela sessão, aqui, e
/// pela operação administrativa, com a prova.
pub(crate) fn escrever_caixa(
    w: &mut JsonWriter,
    remetente: &crate::mensagens::Remetente,
    apos: Option<&str>,
    max: Option<u64>,
) -> Result<(), (politica::Codigo, &'static str)> {
    let max = max
        .unwrap_or(8)
        .clamp(1, politica::mensagens::TETO_POR_CAIXA as u64) as usize;
    let (lidas, duravel) = crate::mensagens::ler(remetente, apos, max);
    let (epoca, lidas) = lidas.map_err(|r| (r.codigo(), r.motivo()))?;
    let escrever = |w: &mut JsonWriter| -> fmt::Result {
        escrever_duravel(w, duravel)?;
        w.field_str("epoch", &epoca)?;
        w.key("messages")?;
        w.begin_array()?;
        for (id, l) in &lidas {
            w.begin_object()?;
            w.field_str("id", id)?;
            escrever_remetente(w, l.de)?;
            w.field_str("body", &l.corpo)?;
            w.field_u64("sent_ms", l.criada_ms)?;
            w.field_u64("expires_ms", l.expira_ms)?;
            w.field_str("state", l.estado.nome())?;
            w.field_u64("version", l.versao)?;
            w.end_object()?;
        }
        w.end_array()
    };
    escrever(w).map_err(|_| (politica::Codigo::Error, "a resposta nao foi escrita"))
}

fn message_read(params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    let remetente = match titular_de_mensagens(w) {
        Ok(r) => r,
        Err(r) => return r,
    };
    let apos = params.member("after").and_then(|v| v.as_str());
    let max = params.member("max").and_then(|v| v.as_u64());
    match escrever_caixa(w, &remetente, apos, max) {
        Ok(()) => {
            w.field_bool("ok", true)?;
            w.end_object()
        }
        Err((codigo, motivo)) => recusa_de_mensagem(w, codigo, motivo),
    }
}

/// Uma transição pedida por id, e a resposta: o estado novo, ou a recusa.
fn responder_transicao(
    w: &mut JsonWriter,
    (r, duravel): (
        Result<politica::mensagens::Transicao, politica::mensagens::Recusa>,
        crate::mensagens::Duravel,
    ),
) -> fmt::Result {
    match r {
        Ok(t) => {
            w.field_bool("ok", true)?;
            w.field_str("state", t.estado.nome())?;
            w.field_u64("version", t.versao)?;
            escrever_duravel(w, duravel)?;
            w.end_object()
        }
        Err(r) => recusa_de_mensagem(w, r.codigo(), r.motivo()),
    }
}

fn message_ack(params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    let remetente = match titular_de_mensagens(w) {
        Ok(r) => r,
        Err(r) => return r,
    };
    let id = params.member("id").and_then(|v| v.as_str()).unwrap_or("");
    let esperada = params.member("expect_version").and_then(|v| v.as_u64());
    responder_transicao(w, crate::mensagens::confirmar(&remetente, id, esperada))
}

fn message_cancel(params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    let remetente = match titular_de_mensagens(w) {
        Ok(r) => r,
        Err(r) => return r,
    };
    let id = params.member("id").and_then(|v| v.as_str()).unwrap_or("");
    let esperada = params.member("expect_version").and_then(|v| v.as_u64());
    responder_transicao(w, crate::mensagens::cancelar(&remetente, id, esperada))
}

fn message_status(params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    let remetente = match titular_de_mensagens(w) {
        Ok(r) => r,
        Err(r) => return r,
    };
    let id = params.member("id").and_then(|v| v.as_str()).unwrap_or("");
    let (resultado, duravel) = crate::mensagens::estado(&remetente, id);
    match resultado {
        Ok((estado, versao)) => {
            w.field_bool("ok", true)?;
            w.field_str("state", estado.nome())?;
            w.field_u64("version", versao)?;
            escrever_duravel(w, duravel)?;
            w.end_object()
        }
        Err(r) => recusa_de_mensagem(w, r.codigo(), r.motivo()),
    }
}

// ---------------------------------------------------------------------------
// fabric.* — a malha
// ---------------------------------------------------------------------------
//
// Quem pede vem do comando — o processo e o programa que o kernel carregou,
// a sessão —, nunca dos parâmetros; a intenção, o endpoint e a entrega
// foram decididos pelo gate, e a malha confere que age sobre o que foi
// decidido. Ver `crate::malha`.

/// Quem pede na malha, ou a recusa escrita.
fn ator_da_malha(w: &mut JsonWriter) -> Result<crate::malha::Ator, fmt::Result> {
    crate::malha::Ator::do_comando().ok_or_else(|| {
        let f = crate::malha::Falha::SemTitular;
        recusa_de_mensagem(w, f.codigo(), f.motivo())
    })
}

fn falha_da_malha(w: &mut JsonWriter, f: crate::malha::Falha) -> fmt::Result {
    recusa_de_mensagem(w, f.codigo(), f.motivo())
}

/// Um programa como a malha o mostra: o nome do manifesto, o resumo da
/// imagem e, se veio de fora dela, quem a selou.
fn escrever_programa(w: &mut JsonWriter, p: &politica::malha::Programa) -> fmt::Result {
    w.field_str("program", &p.nome)?;
    w.field_str("digest", &sigilo::hex(&p.resumo))?;
    if let Some(e) = &p.editor {
        w.field_str("publisher", &sigilo::hex(e))?;
    }
    Ok(())
}

/// Um texto do pedido, desescapado em `buffer`. `Ok(None)` sem o campo;
/// `Err` quando ele não é texto.
fn texto_desescapado<'b>(
    valor: Option<Json>,
    buffer: &'b mut alloc::vec::Vec<u8>,
) -> Result<Option<&'b str>, ()> {
    let Some(v) = valor else {
        return Ok(None);
    };
    // O desescapado nunca é maior que o escrito: um buffer do tamanho do
    // escrito sempre cabe, e o teto é conta da tabela.
    buffer.resize(v.0.len(), 0);
    v.desescapar_em(buffer).map(Some).ok_or(())
}

fn fabric_offer(params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    let ator = match ator_da_malha(w) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let intencao = params
        .member("intent")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let aviso = match crate::aviso::canal_do_pedido(params.member("notify")) {
        Ok(c) => c,
        Err(m) => return recusa_do_aviso(w, &alloc::format!("intencao:{intencao}"), m),
    };
    match crate::malha::oferecer(&ator, intencao) {
        Ok((endpoint, novo)) => {
            if let (Some(c), Some(n)) = (aviso, politica::aviso::numero_do_id(&endpoint)) {
                crate::aviso::designar_endpoint(n, c);
                auditar_o_aviso(&alloc::format!("endpoint:{endpoint}"), c);
            }
            w.field_bool("ok", true)?;
            w.field_str("endpoint", &endpoint)?;
            w.field_str("intent", intencao)?;
            w.field_bool("created", novo)?;
            w.end_object()
        }
        Err(f) => falha_da_malha(w, f),
    }
}

fn fabric_withdraw(params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    let ator = match ator_da_malha(w) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let endpoint = params
        .member("endpoint")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    match crate::malha::retirar(&ator, endpoint) {
        Ok(anuladas) => {
            w.field_bool("ok", true)?;
            w.field_str("endpoint", endpoint)?;
            w.field_u64("voided", anuladas as u64)?;
            w.end_object()
        }
        Err(f) => falha_da_malha(w, f),
    }
}

fn fabric_discover(params: Json, w: &mut JsonWriter) -> fmt::Result {
    // A outro dispositivo: o enlace leva, e a malha de lá decide de novo.
    if params.member("device").is_some() {
        return crate::enlace::pelo_enlace("fabric.discover", params, w);
    }
    w.begin_object()?;
    let ator = match ator_da_malha(w) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let intencao = params
        .member("intent")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    match crate::malha::descobrir(&ator, intencao) {
        Ok(vistos) => {
            w.field_bool("ok", true)?;
            w.field_str("intent", intencao)?;
            w.key("endpoints")?;
            w.begin_array()?;
            for (id, e) in &vistos {
                w.begin_object()?;
                w.field_str("endpoint", id)?;
                escrever_programa(w, &e.programa)?;
                w.field_u64("since_ms", e.desde_ms)?;
                w.end_object()?;
            }
            w.end_array()?;
            w.end_object()
        }
        Err(f) => falha_da_malha(w, f),
    }
}

fn fabric_send(params: Json, w: &mut JsonWriter) -> fmt::Result {
    // A outro dispositivo: o enlace leva, e a malha de lá decide de novo.
    if params.member("device").is_some() {
        return crate::enlace::pelo_enlace("fabric.send", params, w);
    }
    w.begin_object()?;
    let ator = match ator_da_malha(w) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let endpoint = params
        .member("endpoint")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let intencao = params
        .member("intent")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let nonce = params.member("nonce").and_then(|v| v.as_u64()).unwrap_or(0);
    let prazo = params.member("ttl_ms").and_then(|v| v.as_u64());
    let mut buffer = alloc::vec::Vec::new();
    let Ok(Some(corpo)) = texto_desescapado(params.member("body"), &mut buffer) else {
        crate::autorizacao::auditar_execucao(
            &alloc::format!("intencao:{intencao}"),
            politica::Codigo::InvalidArgument,
            "o corpo nao e texto",
        );
        return recusa_de_mensagem(w, politica::Codigo::InvalidArgument, "o corpo nao e texto");
    };
    match crate::malha::enviar(&ator, endpoint, intencao, corpo, nonce, prazo) {
        Ok((id, e)) => {
            w.field_bool("ok", true)?;
            w.field_str("id", &id)?;
            w.field_u64("version", e.versao)?;
            w.field_bool("duplicate", e.duplicata)?;
            w.end_object()
        }
        Err(f) => falha_da_malha(w, f),
    }
}

/// Arma a espera de um `fabric.recv` no endpoint `endpoint` do processo que
/// pede e suspende o comando — ver `rede::espera`. `Ok(true)` suspenso;
/// `Ok(false)` quando há o que ler agora, ou o endpoint não é do processo —
/// e a resposta de sempre diz o quê. `Err` com o motivo de não esperar.
fn suspender_na_malha(endpoint: &str, ms: u64) -> Result<bool, &'static str> {
    let Some(ator) = crate::malha::Ator::do_comando() else {
        return Ok(false);
    };
    let Some(n) = crate::malha::endpoint_do_processo(&ator, endpoint) else {
        return Ok(false);
    };
    let Some(espera) = crate::rede::espera::Espera::pela_malha(n, ms)? else {
        return Ok(false);
    };
    // Não pode suspender afinal: a espera volta, e largá-la a desarma.
    Ok(crate::autorizacao::suspender(espera).is_ok())
}

fn fabric_recv(params: Json, w: &mut JsonWriter) -> fmt::Result {
    let endpoint = params
        .member("endpoint")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    // A espera antes de qualquer escrita: o comando que suspende não
    // responde agora — ver `rede::espera`.
    let espera_recusada = match params.member("wait").and_then(|v| v.as_u64()) {
        Some(ms) if ms > 0 && crate::autorizacao::pode_suspender() => {
            match suspender_na_malha(endpoint, ms) {
                Ok(true) => return Ok(()),
                Ok(false) => None,
                Err(motivo) => Some(motivo),
            }
        }
        _ => None,
    };
    w.begin_object()?;
    let ator = match ator_da_malha(w) {
        Ok(a) => a,
        Err(r) => return r,
    };
    if let Some(motivo) = espera_recusada {
        return recusa_de_mensagem(w, politica::Codigo::Conflict, motivo);
    }
    let apos = params.member("after").and_then(|v| v.as_str());
    let max = params
        .member("max")
        .and_then(|v| v.as_u64())
        .unwrap_or(8)
        .clamp(1, politica::malha::MAIOR_LEITURA as u64) as usize;
    match crate::malha::receber(&ator, endpoint, apos, max) {
        Ok(lidas) => {
            w.field_bool("ok", true)?;
            w.field_str("endpoint", endpoint)?;
            w.key("deliveries")?;
            w.begin_array()?;
            for (id, l) in &lidas {
                w.begin_object()?;
                w.field_str("id", id)?;
                w.field_str("intent", &l.intencao)?;
                // De outro dispositivo: o nome que o registro daqui dá a
                // ele. O programa de lá não é conferido aqui, e não vai.
                if let politica::malha::Canal::Remoto { dispositivo, .. } = l.canal {
                    let nome = crate::dispositivos::dispositivo(&dispositivo)
                        .map(|d| {
                            alloc::format!(
                                "{}{}",
                                politica::arquivo::PREFIXO_DE_DISPOSITIVO,
                                d.nome
                            )
                        })
                        .unwrap_or_default();
                    w.field_str("device", &nome)?;
                }
                w.key("from")?;
                match &l.de {
                    Some(p) => {
                        w.begin_object()?;
                        escrever_programa(w, p)?;
                        w.end_object()?;
                    }
                    // Mandada pela sessão do titular, sem programa.
                    None => w.null_value()?,
                }
                w.field_str("body", &l.corpo)?;
                w.field_u64("sent_ms", l.criada_ms)?;
                w.field_u64("expires_ms", l.vence_ms)?;
                w.field_str("state", l.estado.nome())?;
                w.field_u64("version", l.versao)?;
                w.end_object()?;
            }
            w.end_array()?;
            w.end_object()
        }
        Err(f) => falha_da_malha(w, f),
    }
}

fn fabric_ack(params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    let ator = match ator_da_malha(w) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let id = params.member("id").and_then(|v| v.as_str()).unwrap_or("");
    let esperada = params.member("expect_version").and_then(|v| v.as_u64());
    let mut buffer = alloc::vec::Vec::new();
    let Ok(resposta) = texto_desescapado(params.member("reply"), &mut buffer) else {
        crate::autorizacao::auditar_execucao(
            &alloc::format!("entrega:{id}"),
            politica::Codigo::InvalidArgument,
            "a resposta nao e texto",
        );
        return recusa_de_mensagem(
            w,
            politica::Codigo::InvalidArgument,
            "a resposta nao e texto",
        );
    };
    match crate::malha::confirmar(&ator, id, resposta, esperada) {
        Ok(t) => {
            w.field_bool("ok", true)?;
            w.field_str("id", id)?;
            w.field_str("state", t.estado.nome())?;
            w.field_u64("version", t.versao)?;
            w.end_object()
        }
        Err(f) => falha_da_malha(w, f),
    }
}

fn fabric_cancel(params: Json, w: &mut JsonWriter) -> fmt::Result {
    // A outro dispositivo: o enlace leva, e a malha de lá decide de novo.
    if params.member("device").is_some() {
        return crate::enlace::pelo_enlace("fabric.cancel", params, w);
    }
    w.begin_object()?;
    let ator = match ator_da_malha(w) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let id = params.member("id").and_then(|v| v.as_str()).unwrap_or("");
    let esperada = params.member("expect_version").and_then(|v| v.as_u64());
    match crate::malha::cancelar(&ator, id, esperada) {
        Ok(t) => {
            w.field_bool("ok", true)?;
            w.field_str("id", id)?;
            w.field_str("state", t.estado.nome())?;
            w.field_u64("version", t.versao)?;
            w.end_object()
        }
        Err(f) => falha_da_malha(w, f),
    }
}

fn fabric_status(params: Json, w: &mut JsonWriter) -> fmt::Result {
    // A outro dispositivo: o enlace leva, e a malha de lá decide de novo.
    if params.member("device").is_some() {
        return crate::enlace::pelo_enlace("fabric.status", params, w);
    }
    w.begin_object()?;
    let ator = match ator_da_malha(w) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let id = params.member("id").and_then(|v| v.as_str()).unwrap_or("");
    match crate::malha::estado(&ator, id) {
        Ok(v) => {
            w.field_bool("ok", true)?;
            w.field_str("id", id)?;
            w.field_str("intent", &v.intencao)?;
            w.field_str("state", v.estado.nome())?;
            w.field_u64("version", v.versao)?;
            if let Some(r) = &v.resposta {
                w.field_str("reply", r)?;
            }
            w.end_object()
        }
        Err(f) => falha_da_malha(w, f),
    }
}

// ---------------------------------------------------------------------------
// stream.*: o fluxo da malha
// ---------------------------------------------------------------------------

/// Quem pede no fluxo, ou a recusa escrita.
fn ator_do_fluxo(w: &mut JsonWriter) -> Result<crate::fluxo::Ator, fmt::Result> {
    crate::fluxo::Ator::do_comando().ok_or_else(|| {
        let f = crate::fluxo::Falha::SemTitular;
        recusa_de_mensagem(w, f.codigo(), f.motivo())
    })
}

fn falha_do_fluxo(w: &mut JsonWriter, f: crate::fluxo::Falha) -> fmt::Result {
    recusa_de_mensagem(w, f.codigo(), f.motivo())
}

/// O `notify` do pedido não é um canal que o processo escuta: o comando
/// falha antes de criar o objeto, e a falha vai à auditoria como a execução
/// da decisão.
fn recusa_do_aviso(w: &mut JsonWriter, recurso: &str, motivo: &str) -> fmt::Result {
    crate::autorizacao::auditar_execucao(recurso, politica::Codigo::InvalidArgument, motivo);
    recusa_de_mensagem(w, politica::Codigo::InvalidArgument, motivo)
}

/// A designação do aviso da malha, no registro da execução da decisão que a
/// criou: o objeto e o canal. Os avisos não têm registro próprio.
fn auditar_o_aviso(recurso: &str, canal: crate::aviso::Canal) {
    crate::autorizacao::auditar_execucao(
        recurso,
        politica::Codigo::Allow,
        &alloc::format!("aviso no canal {}", crate::aviso::nome_do_canal(canal)),
    );
}

/// Arma a espera `aguardo` e suspende o comando — ver `rede::espera`.
/// `Ok(true)` suspenso; `Ok(false)` quando há o que fazer agora; `Err` com
/// o motivo de não esperar.
fn suspender_no_fluxo(
    aguardo: Option<crate::fluxo::Aguardo>,
    ms: u64,
) -> Result<bool, &'static str> {
    let Some(aguardo) = aguardo else {
        return Ok(false);
    };
    let Some(espera) = crate::rede::espera::Espera::pelo_fluxo(aguardo, ms)? else {
        return Ok(false);
    };
    // Não pode suspender afinal: a espera volta, e largá-la a desarma.
    Ok(crate::autorizacao::suspender(espera).is_ok())
}

/// A espera de um comando do fluxo, antes de qualquer escrita, pelo `wait`
/// dele: `Ok(true)` se suspendeu, e o comando não responde agora;
/// `Ok(false)` se segue; `Err` com o motivo de não esperar.
fn esperar_no_fluxo(
    wait: Option<u64>,
    aguardo: impl FnOnce() -> Option<crate::fluxo::Aguardo>,
) -> Result<bool, &'static str> {
    match wait {
        Some(ms) if ms > 0 && crate::autorizacao::pode_suspender() => {
            suspender_no_fluxo(aguardo(), ms)
        }
        _ => Ok(false),
    }
}

fn stream_open(params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    let ator = match ator_do_fluxo(w) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let endpoint = params
        .member("endpoint")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let intencao = params
        .member("intent")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let aviso = match crate::aviso::canal_do_pedido(params.member("notify")) {
        Ok(c) => c,
        Err(m) => return recusa_do_aviso(w, &alloc::format!("intencao:{intencao}"), m),
    };
    let fixado = match fixado_do_pedido(
        params.member("expect_key"),
        params.member("expect_relation"),
        params.member("device").is_some(),
    ) {
        Ok(f) => f,
        Err(m) => {
            let recurso = alloc::format!("intencao:{intencao}");
            crate::autorizacao::auditar_execucao(&recurso, politica::Codigo::InvalidArgument, m);
            return recusa_de_mensagem(w, politica::Codigo::InvalidArgument, m);
        }
    };
    let r = if params.member("device").is_some() {
        crate::fluxo::abrir_no_par(&ator, endpoint, intencao, fixado)
    } else {
        crate::fluxo::abrir(&ator, endpoint, intencao)
    };
    match r {
        Ok(id) => {
            if let (Some(c), Some(n)) = (aviso, politica::aviso::numero_do_id(&id)) {
                crate::aviso::designar_ponta(n, c, true);
                auditar_o_aviso(&alloc::format!("fluxo:{id}"), c);
            }
            w.field_bool("ok", true)?;
            w.field_str("stream", &id)?;
            w.field_str("intent", intencao)?;
            w.field_str("state", "pending")?;
            w.end_object()
        }
        Err(f) => falha_do_fluxo(w, f),
    }
}

/// A chave do dispositivo e o identificador da relação que um pedido fixou.
type Fixado = ([u8; 32], [u8; 16]);

/// O dispositivo e a relação que quem abre um fluxo a outro Duke fixou
/// (`expect_key` e `expect_relation`): os dois, ou nenhum, e só com
/// `device`. A forma errada é recusada, nunca ignorada (DS-2).
fn fixado_do_pedido(
    chave: Option<Json>,
    relacao: Option<Json>,
    com_dispositivo: bool,
) -> Result<Option<Fixado>, &'static str> {
    let (chave, relacao) = match (chave, relacao) {
        (None, None) => return Ok(None),
        (Some(c), Some(r)) => (c.as_str().unwrap_or(""), r.as_str().unwrap_or("")),
        _ => return Err("expect_key e expect_relation vao juntos"),
    };
    if !com_dispositivo {
        return Err("expect_key e expect_relation so com device");
    }
    // Só a forma canônica — 64 dígitos minúsculos, como o kernel a escreve
    // na resposta —: o `+` e as maiúsculas, que a leitura do número
    // aceitaria, são forma errada (DS-2).
    let chave = sigilo::de_hex_fixo::<32>(chave)
        .filter(|c| sigilo::hex(c) == chave)
        .ok_or("expect_key nao e uma chave em hex minusculo")?;
    let relacao = politica::dispositivos::ler_id(relacao)
        .ok_or("expect_relation nao e o identificador inteiro de uma relacao")?;
    Ok(Some((chave, relacao)))
}

fn stream_accept(params: Json, w: &mut JsonWriter) -> fmt::Result {
    let endpoint = params
        .member("endpoint")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    // O canal do aviso antes da espera: um `notify` que não é do processo
    // recusa já, sem esperar por nada.
    let aviso = crate::aviso::canal_do_pedido(params.member("notify"));
    let wait = params.member("wait").and_then(|v| v.as_u64());
    let espera = if aviso.is_ok() {
        esperar_no_fluxo(wait, || crate::fluxo::aguardo_do_aceite(endpoint))
    } else {
        Ok(false)
    };
    if espera == Ok(true) {
        return Ok(());
    }
    w.begin_object()?;
    let ator = match ator_do_fluxo(w) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let aviso = match aviso {
        Ok(c) => c,
        Err(m) => return recusa_do_aviso(w, &alloc::format!("endpoint:{endpoint}"), m),
    };
    if let Err(motivo) = espera {
        return recusa_de_mensagem(w, politica::Codigo::Conflict, motivo);
    }
    match crate::fluxo::aceitar(&ator, endpoint) {
        Ok(Some((id, aceito))) => {
            if let (Some(c), Some(n)) = (aviso, politica::aviso::numero_do_id(&id)) {
                crate::aviso::designar_ponta(n, c, false);
                auditar_o_aviso(&alloc::format!("fluxo:{id}"), c);
            }
            w.field_bool("ok", true)?;
            w.field_str("stream", &id)?;
            w.field_str("intent", &aceito.intencao)?;
            w.key("from")?;
            crate::fluxo::escrever_ponta(w, &aceito.abridor)?;
            w.field_u64("version", aceito.versao)?;
            w.end_object()
        }
        Ok(None) => {
            w.field_bool("ok", true)?;
            w.key("stream")?;
            w.null_value()?;
            w.end_object()
        }
        Err(f) => falha_do_fluxo(w, f),
    }
}

fn stream_write(params: Json, w: &mut JsonWriter) -> fmt::Result {
    let mut anexo = crate::autorizacao::tirar_anexo();
    let id = params
        .member("stream")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let declarado = anexo_declarado(params.member("attachment"), &anexo);
    // A espera antes de qualquer escrita, como a do `net.send`: só um
    // pedido que escreveria algo espera. O anexo tirado aqui se apaga;
    // quem despachou guarda o dele para a reexecução.
    let escreveria = declarado.is_ok()
        && !(params.member("content").is_some() && !anexo.is_empty())
        && anexo.len() <= politica::fluxo::MAIOR_ESCRITA;
    let wait = params.member("wait").and_then(|v| v.as_u64());
    let espera = if escreveria {
        esperar_no_fluxo(wait, || crate::fluxo::aguardo_do_pedido(id, true))
    } else {
        Ok(false)
    };
    if espera == Ok(true) {
        politica::sigiloso::zerar_bloco(&mut anexo);
        return Ok(());
    }
    w.begin_object()?;
    let mut buffer = buffer_do_texto(params.member("content"));
    let r = stream_write_com(params, id, declarado, espera, w, &anexo, &mut buffer);
    politica::sigiloso::zerar_bloco(&mut buffer);
    politica::sigiloso::zerar_bloco(&mut anexo);
    r
}

fn stream_write_com(
    params: Json,
    id: &str,
    declarado: Result<(), &'static str>,
    espera: Result<bool, &'static str>,
    w: &mut JsonWriter,
    anexo: &[u8],
    buffer: &mut [u8],
) -> fmt::Result {
    let ator = match ator_do_fluxo(w) {
        Ok(a) => a,
        Err(r) => return r,
    };
    if let Err(motivo) = espera {
        return recusa_de_mensagem(w, politica::Codigo::Conflict, motivo);
    }
    let dados: Result<&[u8], &'static str> = match params.member("content") {
        _ if declarado.is_err() => Err("o anexo nao confere com attachment"),
        Some(_) if !anexo.is_empty() => Err("os dados vem do anexo ou de content, nao dos dois"),
        Some(t) => t
            .desescapar_em(buffer)
            .map(str::as_bytes)
            .ok_or("o conteudo nao e texto"),
        None => Ok(anexo),
    };
    let dados = match dados {
        Ok(d) => d,
        Err(m) => {
            crate::autorizacao::auditar_execucao(
                &alloc::format!("fluxo:{id}"),
                politica::Codigo::InvalidArgument,
                m,
            );
            return recusa_de_mensagem(w, politica::Codigo::InvalidArgument, m);
        }
    };
    match crate::fluxo::escrever(&ator, id, dados) {
        Ok(n) => {
            w.field_bool("ok", true)?;
            w.field_str("stream", id)?;
            w.field_u64("written", n as u64)?;
            w.end_object()
        }
        Err(f) => falha_do_fluxo(w, f),
    }
}

fn stream_read(params: Json, w: &mut JsonWriter) -> fmt::Result {
    let id = params
        .member("stream")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let wait = params.member("wait").and_then(|v| v.as_u64());
    let espera = esperar_no_fluxo(wait, || crate::fluxo::aguardo_do_pedido(id, false));
    if espera == Ok(true) {
        return Ok(());
    }
    w.begin_object()?;
    let ator = match ator_do_fluxo(w) {
        Ok(a) => a,
        Err(r) => return r,
    };
    if let Err(motivo) = espera {
        return recusa_de_mensagem(w, politica::Codigo::Conflict, motivo);
    }
    let max = params
        .member("max")
        .and_then(|v| v.as_u64())
        .map_or(politica::fluxo::MAIOR_LEITURA, |m| {
            (m as usize).min(politica::fluxo::MAIOR_LEITURA)
        });
    match crate::fluxo::ler(&ator, id, max) {
        Ok(lida) => {
            w.field_bool("ok", true)?;
            w.field_str("stream", id)?;
            w.field_u64("returned", lida.dados.len() as u64)?;
            // Base64, sempre: os bytes de um fluxo são opacos, e nada aqui
            // os lê como texto.
            w.field_str("encoding", "base64")?;
            w.key("content")?;
            w.begin_str()?;
            em_base64(&lida.dados, |c| w.push_str(c))?;
            w.end_str()?;
            w.field_bool("end", lida.fim)?;
            w.end_object()
        }
        Err(f) => falha_do_fluxo(w, f),
    }
}

fn stream_finish(params: Json, w: &mut JsonWriter) -> fmt::Result {
    let id = params
        .member("stream")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    stream_fecho(id, w, false)
}

fn stream_close(params: Json, w: &mut JsonWriter) -> fmt::Result {
    let id = params
        .member("stream")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    stream_fecho(id, w, true)
}

fn stream_fecho(id: &str, w: &mut JsonWriter, fechar: bool) -> fmt::Result {
    w.begin_object()?;
    let ator = match ator_do_fluxo(w) {
        Ok(a) => a,
        Err(r) => return r,
    };
    match crate::fluxo::terminar_ou_fechar(&ator, id, fechar) {
        Ok(()) => {
            w.field_bool("ok", true)?;
            w.field_str("stream", id)?;
            w.field_bool(if fechar { "closed" } else { "finished" }, true)?;
            w.end_object()
        }
        Err(f) => falha_do_fluxo(w, f),
    }
}

fn stream_status(params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    let ator = match ator_do_fluxo(w) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let id = params
        .member("stream")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    match crate::fluxo::estado(&ator, id) {
        Ok(v) => {
            w.field_bool("ok", true)?;
            w.field_str("stream", id)?;
            w.field_str("intent", &v.intencao)?;
            w.field_str("state", v.estado)?;
            if let Some(m) = &v.motivo {
                w.field_str("reason", m)?;
            }
            if let Some(e) = v.escrita {
                w.field_str("sending", e.nome())?;
            }
            if let Some(l) = v.leitura {
                w.field_str("receiving", l.nome())?;
            }
            w.field_u64("written", v.escritos)?;
            w.field_u64("read", v.lidos)?;
            if let Some(p) = &v.outra {
                w.key("peer")?;
                crate::fluxo::escrever_ponta(w, p)?;
            }
            w.field_u64("version", v.versao)?;
            w.end_object()
        }
        Err(f) => falha_do_fluxo(w, f),
    }
}

// ---------------------------------------------------------------------------
// net.observe, net.block, net.unblock, net.rules
// ---------------------------------------------------------------------------

/// O destino `texto`, na forma normal, se é o que o gate decidiu.
fn destino_decidido(
    texto: Option<&str>,
    w: &mut JsonWriter,
) -> Result<Option<politica::endereco::Destino>, fmt::Error> {
    let Some(destino) = politica::endereco::ler(texto.unwrap_or("")) else {
        w.field_str(
            "error",
            "destino invalido: so `tcp:<ipv4>:<porta>` ou `udp:<ipv4>:<porta>`, na forma normal",
        )?;
        return Ok(None);
    };
    if !crate::autorizacao::endereco_decidido(&destino.texto()) {
        w.field_str("error", "o destino nao e o que foi decidido")?;
        return Ok(None);
    }
    Ok(Some(destino))
}

fn net_observe(params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    let to = params.member("to").and_then(|v| v.as_str());
    let Some(destino) = destino_decidido(to, w)? else {
        return w.end_object();
    };
    let depois = params.member("after").and_then(|v| v.as_u64()).unwrap_or(0);
    let max = params
        .member("max")
        .and_then(|v| v.as_u64())
        .unwrap_or(8)
        .min(16) as usize;
    let datagramas = crate::rede::captura::depois_de(&destino, depois, max);
    w.key("records")?;
    w.begin_array()?;
    for d in &datagramas {
        w.begin_object()?;
        w.field_u64("seq", d.seq)?;
        w.field_u64("ts_ms", d.ts_ms)?;
        w.field_u64("after_record", d.registro)?;
        w.field_u64("connection", d.conexao)?;
        w.field_str("owner", &d.dono)?;
        w.field_str("to", &d.destino.texto())?;
        w.field_str("direction", if d.saida { "out" } else { "in" })?;
        w.field_u64("size", d.dados.len() as u64)?;
        w.key("data")?;
        w.begin_str()?;
        em_base64(&d.dados, |c| w.push_str(c))?;
        w.end_str()?;
        w.end_object()?;
    }
    w.end_array()?;
    w.field_u64("last", crate::rede::captura::ultimo())?;
    w.end_object()
}

/// O escopo de `owner`, ou o erro.
fn escopo_do_pedido(
    owner: Option<&str>,
    w: &mut JsonWriter,
) -> Result<Option<seguranca::firewall::Escopo>, fmt::Error> {
    match seguranca::firewall::Escopo::ler(owner) {
        Some(e) => Ok(Some(e)),
        None => {
            w.field_str(
                "error",
                "owner invalido: `agent:<chave>`, `person:<sessao>`, `process:<fio>` ou `serial`",
            )?;
            Ok(None)
        }
    }
}

fn net_block(params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    let to = params.member("to").and_then(|v| v.as_str());
    let owner = params.member("owner").and_then(|v| v.as_str());
    let Some(destino) = destino_decidido(to, w)? else {
        return w.end_object();
    };
    let Some(escopo) = escopo_do_pedido(owner, w)? else {
        return w.end_object();
    };
    let (Some(decisao), Some(autor)) = (
        crate::autorizacao::decisao_atual(),
        crate::autorizacao::quem_decidiu(),
    ) else {
        w.field_str("error", "fora de um comando autorizado")?;
        return w.end_object();
    };
    match crate::rede::pilha::bloquear(destino, escopo, decisao, &autor) {
        Ok(crate::rede::pilha::Bloqueio {
            regra,
            nova,
            derrubadas,
            sessoes_derrubadas,
        }) => {
            // Cada conexão que a regra derrubou, em nome de quem a pôs.
            for (id, d) in &derrubadas {
                crate::autorizacao::auditar_execucao(
                    &d.texto(),
                    politica::Codigo::Allow,
                    &alloc::format!("conexao {id} derrubada pelo bloqueio"),
                );
            }
            // E cada sessão do canal do agente por TCP: a conexão dela é
            // um fluxo como os outros.
            for (sessao, d) in &sessoes_derrubadas {
                crate::autorizacao::auditar_execucao(
                    &d.texto(),
                    politica::Codigo::Allow,
                    &alloc::format!("sessao {sessao} do canal derrubada pelo bloqueio"),
                );
            }
            if nova {
                crate::autorizacao::auditar_execucao(
                    &destino.texto(),
                    politica::Codigo::Allow,
                    &alloc::format!("regra {regra} posta"),
                );
            }
            w.field_u64("rule", regra)?;
            w.field_bool("new", nova)?;
            w.field_str("to", &destino.texto())?;
            w.field_str("owner", &escopo.texto())?;
            w.field_u64(
                "dropped",
                (derrubadas.len() + sessoes_derrubadas.len()) as u64,
            )?;
            w.key("sessions_dropped")?;
            w.begin_array()?;
            for (sessao, _) in &sessoes_derrubadas {
                w.u64_value(u64::from(*sessao))?;
            }
            w.end_array()?;
        }
        Err(motivo) => w.field_str("error", motivo)?,
    }
    w.end_object()
}

fn net_unblock(params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    let to = params.member("to").and_then(|v| v.as_str());
    let owner = params.member("owner").and_then(|v| v.as_str());
    let Some(destino) = destino_decidido(to, w)? else {
        return w.end_object();
    };
    let Some(escopo) = escopo_do_pedido(owner, w)? else {
        return w.end_object();
    };
    match crate::rede::pilha::desbloquear(&destino, &escopo) {
        Some(regra) => {
            crate::autorizacao::auditar_execucao(
                &destino.texto(),
                politica::Codigo::Allow,
                &alloc::format!("regra {regra} tirada"),
            );
            w.field_u64("rule", regra)?;
            w.field_str("to", &destino.texto())?;
            w.field_str("owner", &escopo.texto())?;
        }
        None => w.field_str("error", "nenhuma regra para este destino e este dono")?,
    }
    w.end_object()
}

// ---------------------------------------------------------------------------
// As contenções reversíveis — ver `crate::contencao`. O gate decidiu o alvo
// pelo papel dele; o handler lê o alvo do pedido, confere que é o decidido,
// e contém ou solta. Cada conexão que cai vai para a auditoria em nome da
// decisão; os arrendamentos soltos, pela coordenação.
// ---------------------------------------------------------------------------

/// O `explain` de uma falha depois do gate — o mesmo de uma recusa dele,
/// com a razão, se adianta repetir e o que fazer: um conflito de versão
/// não é uma recusa da política, e o agente não precisa adivinhar isso.
fn explicar_falha(w: &mut JsonWriter, codigo: politica::Codigo, motivo: &str) -> fmt::Result {
    if let Some(r) = crate::autorizacao::recusa_da_execucao(codigo, motivo) {
        w.key("explain")?;
        r.escrever(w)?;
    }
    Ok(())
}

/// Uma chave de agente, em hex, de um parâmetro.
fn chave_do_parametro(v: Option<Json>) -> Option<[u8; 32]> {
    v.and_then(|v| v.as_str()).and_then(sigilo::de_hex_fixo)
}

/// Contém ou solta `alvo`, se é o que o gate decidiu, e escreve o desfecho:
/// o alvo, se ficou contido, se mudou, e o estado em uma palavra —
/// `isolated`, `already_isolated`, `released`, `not_isolated`, e os
/// equivalentes de suspensão.
fn conter_ou_soltar(
    alvo: Option<crate::contencao::Alvo>,
    conter: bool,
    w: &mut JsonWriter,
) -> fmt::Result {
    w.begin_object()?;
    let Some(alvo) = alvo else {
        w.field_str("error", "alvo invalido")?;
        return w.end_object();
    };
    let texto = alvo.texto();
    if !crate::autorizacao::alvo_decidido(&texto) {
        w.field_str("error", "o alvo nao e o que foi decidido")?;
        return w.end_object();
    }
    let feito = if conter {
        match crate::contencao::conter(&alvo) {
            Ok(f) => f,
            Err(motivo) => {
                crate::autorizacao::auditar_execucao(&texto, politica::Codigo::Error, motivo);
                w.field_str("error", motivo)?;
                return w.end_object();
            }
        }
    } else {
        crate::contencao::soltar(&alvo)
    };
    for (id, d) in &feito.derrubadas {
        crate::autorizacao::auditar_execucao(
            &d.texto(),
            politica::Codigo::Allow,
            &alloc::format!("conexao {id} derrubada pela contencao"),
        );
    }
    let estado = crate::contencao::desfecho(&alvo, conter, feito.mudou);
    crate::autorizacao::auditar_execucao(&texto, politica::Codigo::Allow, estado);
    w.field_str("target", &texto)?;
    w.field_bool("contained", crate::contencao::contido(&alvo))?;
    w.field_bool("changed", feito.mudou)?;
    w.field_str("state", estado)?;
    w.field_u64("dropped", feito.derrubadas.len() as u64)?;
    w.end_object()
}

/// O `core_wakeups_sent` do `system.info`, retido — ver [`crate::rastro`]:
/// à parte, para a semeadura do boot ([`semear_o_rastro`]) não pedir o
/// resto do relatório, a identidade e a imagem.
fn cutucoes_mostradas() -> u64 {
    crate::rastro::mostrado(
        "system.info.core_wakeups_sent",
        0,
        crate::nucleos::cutucoes(),
    )
}

/// Por quem um processo age, numa palavra: a autoridade local, uma sessão
/// do canal, uma pessoa ou um serviço. Sem a chave nem a pessoa: quem é
/// quem a auditoria diz, a quem a lê.
fn especie_da_autoridade(a: crate::autorizacao::Autoridade) -> &'static str {
    use crate::autorizacao::Autoridade;
    match a {
        Autoridade::Sistema => "system",
        Autoridade::Sessao { .. } => "agent",
        Autoridade::Pessoa { .. } => "person",
        Autoridade::Servico(_) => "service",
        Autoridade::Remoto { .. } => "device",
    }
}

fn process_list(_params: Json, w: &mut JsonWriter) -> fmt::Result {
    // O retrato primeiro, de uma vez; o papel e a contenção de cada um
    // depois, fora da trava do escalonador.
    let mut processos = alloc::vec::Vec::new();
    crate::fios::com_processos(|p| processos.push(p));

    // O `scheduled` do Terminal anda com cada tecla: enquanto um console
    // pede uma senha, fica retido — ver `crate::rastro` (a DT-1, a 3(c)).
    let _ = crate::rastro::ler_a_lista("process.list.scheduled");
    let mut vistos: alloc::vec::Vec<u64> = processos.iter().map(|p| p.id).collect();
    crate::rastro::podar_a_lista("process.list.scheduled", &mut vistos);
    w.begin_object()?;
    w.field_bool("held", crate::rastro::retidos())?;
    w.key("processes")?;
    w.begin_array()?;
    for p in &processos {
        w.begin_object()?;
        w.field_u64("id", p.id)?;
        w.field_str("program", &p.programa.descricao())?;
        w.key("parent")?;
        match p.pai {
            Some(pai) => w.u64_value(pai)?,
            None => w.null_value()?,
        }
        w.field_str("state", p.estado)?;
        w.field_str("authority", especie_da_autoridade(p.autoridade))?;
        w.key("role")?;
        match crate::autorizacao::papel_da_autoridade(p.autoridade) {
            Some(papel) => w.str_value(&papel)?,
            None => w.null_value()?,
        }
        w.field_bool(
            "isolated",
            crate::contencao::contido(&crate::contencao::Alvo::Processo(p.id)),
        )?;
        w.field_u64(
            "scheduled",
            crate::rastro::mostrado_desde_o_nascimento(
                "process.list.scheduled",
                p.id,
                p.escalonamentos,
            ),
        )?;
        w.key("core")?;
        match p.nucleo {
            Some(n) => w.u64_value(n as u64)?,
            None => w.null_value()?,
        }
        w.field_u64("descriptors", p.descritores as u64)?;
        w.end_object()?;
    }
    w.end_array()?;
    w.field_u64("count", processos.len() as u64)?;
    w.end_object()
}

fn process_isolate(params: Json, w: &mut JsonWriter) -> fmt::Result {
    let alvo = params
        .member("process")
        .and_then(|v| v.as_u64())
        .map(crate::contencao::Alvo::Processo);
    conter_ou_soltar(alvo, true, w)
}

fn process_release(params: Json, w: &mut JsonWriter) -> fmt::Result {
    let alvo = params
        .member("process")
        .and_then(|v| v.as_u64())
        .map(crate::contencao::Alvo::Processo);
    conter_ou_soltar(alvo, false, w)
}

/// Encerra o processo, se é o que o gate decidiu: isola, pede o fim, e
/// escreve o desfecho — ver [`crate::contencao::encerrar_processo`]. Cada
/// conexão que caiu vai para a auditoria em nome da decisão, e o pedido de
/// fim também.
fn process_terminate(params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    let Some(fio) = params.member("process").and_then(|v| v.as_u64()) else {
        w.field_str("error", "alvo invalido")?;
        return w.end_object();
    };
    let alvo = crate::contencao::Alvo::Processo(fio);
    let texto = alvo.texto();
    if !crate::autorizacao::alvo_decidido(&texto) {
        w.field_str("error", "o alvo nao e o que foi decidido")?;
        return w.end_object();
    }
    match crate::contencao::encerrar_processo(fio) {
        Ok(feito) => {
            for (id, d) in &feito.isolamento.derrubadas {
                crate::autorizacao::auditar_execucao(
                    &d.texto(),
                    politica::Codigo::Allow,
                    &alloc::format!("conexao {id} derrubada pelo termino"),
                );
            }
            crate::autorizacao::auditar_execucao(
                &texto,
                politica::Codigo::Allow,
                &alloc::format!("termino pedido; estava {}", feito.estava),
            );
            w.field_str("target", &texto)?;
            w.field_str("state", "terminating")?;
            w.field_str("was", feito.estava)?;
            w.field_bool("isolated", crate::contencao::contido(&alvo))?;
            w.field_u64("dropped", feito.isolamento.derrubadas.len() as u64)?;
        }
        Err(motivo) => {
            crate::autorizacao::auditar_execucao(&texto, politica::Codigo::Error, motivo);
            w.field_str("error", motivo)?;
        }
    }
    w.end_object()
}

fn agent_suspend(params: Json, w: &mut JsonWriter) -> fmt::Result {
    let alvo = chave_do_parametro(params.member("key")).map(crate::contencao::Alvo::Agente);
    conter_ou_soltar(alvo, true, w)
}

fn agent_resume(params: Json, w: &mut JsonWriter) -> fmt::Result {
    let alvo = chave_do_parametro(params.member("key")).map(crate::contencao::Alvo::Agente);
    conter_ou_soltar(alvo, false, w)
}

/// Suspende — ou retoma — o dispositivo `dispositivo:<nome>` que o gate
/// decidiu: o nome resolvido aqui, depois da decisão, para a chave.
fn conter_dispositivo(alvo: Option<Json>, conter: bool, w: &mut JsonWriter) -> fmt::Result {
    let texto = alvo.and_then(|v| v.as_str()).unwrap_or("");
    if !crate::autorizacao::alvo_decidido(texto) {
        w.begin_object()?;
        w.field_str("error", "o dispositivo nao e o que foi decidido")?;
        return w.end_object();
    }
    let Some(d) =
        politica::arquivo::nome_de_dispositivo(texto).and_then(crate::dispositivos::por_nome)
    else {
        crate::autorizacao::auditar_execucao(
            texto,
            politica::Codigo::DenyResource,
            "dispositivo desconhecido",
        );
        w.begin_object()?;
        w.field_str("error", "dispositivo desconhecido")?;
        w.field_str("code", politica::Codigo::DenyResource.nome())?;
        return w.end_object();
    };
    let alvo = crate::contencao::Alvo::Dispositivo(d.chave);
    let feito = if conter {
        match crate::contencao::conter(&alvo) {
            Ok(f) => f,
            Err(motivo) => {
                crate::autorizacao::auditar_execucao(texto, politica::Codigo::Error, motivo);
                w.begin_object()?;
                w.field_str("error", motivo)?;
                return w.end_object();
            }
        }
    } else {
        crate::contencao::soltar(&alvo)
    };
    // Suspenso, os enlaces dele caem, o que ele mandou e esperava é anulado,
    // e nada daqui vai a ele.
    if conter {
        crate::enlace::dispositivo_saiu(
            &d.chave,
            politica::Codigo::DenyCredential,
            "dispositivo suspenso",
        );
    }
    let estado = crate::contencao::desfecho(&alvo, conter, feito.mudou);
    crate::autorizacao::auditar_execucao(texto, politica::Codigo::Allow, estado);
    w.begin_object()?;
    w.field_str("target", &alvo.texto())?;
    w.field_str("device", &d.nome)?;
    w.field_bool("contained", crate::contencao::contido(&alvo))?;
    w.field_bool("changed", feito.mudou)?;
    w.field_str("state", estado)?;
    w.end_object()
}

fn device_suspend(params: Json, w: &mut JsonWriter) -> fmt::Result {
    conter_dispositivo(params.member("device"), true, w)
}

fn device_resume(params: Json, w: &mut JsonWriter) -> fmt::Result {
    conter_dispositivo(params.member("device"), false, w)
}

/// `device.forget`: a relação da pessoa de quem pede com o dispositivo sai —
/// ver [`crate::pareamento::esquecer_pelo_comando`].
fn device_forget(params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    let recurso = texto_de(params.member("device"));
    match crate::pareamento::esquecer_pelo_comando(recurso) {
        Ok(e) => {
            let id = politica::dispositivos::id_texto(&e.relacao);
            let registro = crate::autorizacao::auditar_execucao(
                recurso,
                politica::Codigo::Allow,
                &alloc::format!(
                    "relacao {} desfeita; {} entregas anuladas",
                    &id[..8],
                    e.anuladas
                ),
            );
            w.field_bool("forgotten", true)?;
            w.field_str("device", recurso)?;
            w.field_str("key", &crate::identidade::impressao(&e.chave))?;
            w.field_str("relation", &id)?;
            w.field_bool("device_left", e.dispositivo_saiu)?;
            w.field_u64("annulled", e.anuladas as u64)?;
            w.field_u64("record", registro)?;
            if let Some(d) = crate::autorizacao::decisao_atual() {
                w.field_u64("decision", d)?;
            }
            w.end_object()
        }
        Err((codigo, motivo)) => falha_de_chave(w, "forgotten", recurso, codigo, motivo),
    }
}

/// O alvo de `credential.*`: a pessoa ou a chave — um dos dois.
fn credencial_do_pedido(
    pessoa: Option<Json>,
    chave: Option<Json>,
) -> Option<crate::contencao::Alvo> {
    use crate::contencao::Alvo;
    match (pessoa, chave) {
        (Some(p), None) => p
            .as_str()
            .and_then(sigilo::pessoas::IdPessoa::ler)
            .map(Alvo::Pessoa),
        (None, k @ Some(_)) => chave_do_parametro(k).map(Alvo::ChaveDeAgente),
        _ => None,
    }
}

fn credential_suspend(params: Json, w: &mut JsonWriter) -> fmt::Result {
    let alvo = credencial_do_pedido(params.member("person"), params.member("key"));
    conter_ou_soltar(alvo, true, w)
}

fn credential_resume(params: Json, w: &mut JsonWriter) -> fmt::Result {
    let alvo = credencial_do_pedido(params.member("person"), params.member("key"));
    conter_ou_soltar(alvo, false, w)
}

fn containment_list(_params: Json, w: &mut JsonWriter) -> fmt::Result {
    w.begin_object()?;
    w.key("contained")?;
    w.begin_array()?;
    for (especie, alvo) in crate::contencao::lista() {
        w.begin_object()?;
        w.field_str("kind", especie)?;
        w.field_str("target", &alvo)?;
        w.end_object()?;
    }
    w.end_array()?;
    w.field_str(
        "note",
        "volatil: uma contencao nao sobrevive a um boot; a revogacao e o definitivo",
    )?;
    w.end_object()
}

fn net_rules(_params: Json, w: &mut JsonWriter) -> fmt::Result {
    let regras = crate::rede::pilha::regras();
    let d = crate::rede::pilha::descartes();
    w.begin_object()?;
    w.key("rules")?;
    w.begin_array()?;
    for r in &regras {
        w.begin_object()?;
        w.field_u64("id", r.id)?;
        w.field_str("to", &r.destino.texto())?;
        w.field_str("owner", &r.escopo.texto())?;
        w.field_u64("decision", r.decisao)?;
        w.field_str("by", &r.autor)?;
        w.end_object()?;
    }
    w.end_array()?;
    w.key("dropped")?;
    w.begin_object()?;
    w.field_u64("out_without_flow", d.saida_sem_fluxo)?;
    w.field_u64("in_without_flow", d.entrada_sem_fluxo)?;
    w.field_u64("out_blocked", d.saida_barrada)?;
    w.field_u64("in_blocked", d.entrada_barrada)?;
    w.field_u64("out_protocol", d.saida_protocolo)?;
    w.field_u64("in_protocol", d.entrada_protocolo)?;
    w.end_object()?;
    w.end_object()
}

// ---------------------------------------------------------------------------
// security.*
// ---------------------------------------------------------------------------

/// Escreve o que o tecido de segurança responde: o texto é montado com o
/// motor travado, e escrito aqui, com a trava solta.
fn consulta(
    w: &mut JsonWriter,
    f: impl FnOnce(&seguranca::Motor, &mut JsonWriter) -> fmt::Result,
) -> fmt::Result {
    match crate::seguranca::consultar(f) {
        Ok(texto) => w.raw_value(&texto),
        Err(motivo) => {
            w.begin_object()?;
            w.field_str("error", motivo)?;
            w.end_object()
        }
    }
}

fn security_status(_params: Json, w: &mut JsonWriter) -> fmt::Result {
    consulta(w, seguranca::relatorio::status)
}

fn security_incidents(params: Json, w: &mut JsonWriter) -> fmt::Result {
    match params.member("id").and_then(|v| v.as_u64()) {
        Some(id) => consulta(w, |m, w| seguranca::relatorio::incidente(m, id, w)),
        None => consulta(w, seguranca::relatorio::incidentes),
    }
}

fn security_events(params: Json, w: &mut JsonWriter) -> fmt::Result {
    let principal = params.member("principal").and_then(|v| v.as_str());
    let incidente = params.member("incident").and_then(|v| v.as_u64());
    let max = params
        .member("max")
        .and_then(|v| v.as_u64())
        .unwrap_or(32)
        .min(128) as usize;
    consulta(w, |m, w| {
        seguranca::relatorio::eventos(m, principal, incidente, max, w)
    })
}

fn security_explain(params: Json, w: &mut JsonWriter) -> fmt::Result {
    let seq = params.member("seq").and_then(|v| v.as_u64()).unwrap_or(0);
    consulta(w, |m, w| seguranca::relatorio::explicar(m, seq, w))
}

fn security_provenance(params: Json, w: &mut JsonWriter) -> fmt::Result {
    let fio = params
        .member("process")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let boot = params
        .member("boot")
        .and_then(|v| v.as_u64())
        .and_then(|b| u32::try_from(b).ok());
    consulta(w, |m, w| {
        seguranca::relatorio::proveniencia(m, boot.unwrap_or(m.epoca), fio, w)
    })
}

fn security_risk(params: Json, w: &mut JsonWriter) -> fmt::Result {
    let principal = params
        .member("principal")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    consulta(w, |m, w| seguranca::relatorio::risco(m, principal, w))
}

fn security_verify(_params: Json, w: &mut JsonWriter) -> fmt::Result {
    consulta(w, seguranca::relatorio::verificar)
}

/// Uma medida, `{"samples","avg","max"}`; a dos ciclos, em nanossegundos.
fn escrever_medida(
    w: &mut JsonWriter,
    nome: &str,
    medida: &crate::metricas::Medida,
    em_ciclos: bool,
) -> fmt::Result {
    let (amostras, media, maior) = medida.ler();
    let valor = |v| {
        if em_ciclos {
            crate::metricas::nanos(v)
        } else {
            v
        }
    };
    w.key(nome)?;
    w.begin_object()?;
    w.field_u64("samples", amostras)?;
    w.field_u64("avg", valor(media))?;
    w.field_u64("max", valor(maior))?;
    w.end_object()
}

/// O custo da segurança, e o efeito dela, desde o boot: as medidas do
/// kernel (`crate::metricas`) e as contas do motor do NSF. Só lê
/// contadores — nada daqui volta a uma decisão.
fn security_metrics(_params: Json, w: &mut JsonWriter) -> fmt::Result {
    use crate::metricas as m;
    w.begin_object()?;
    w.field_u64("window_ms", m::janela_ms())?;
    // O gate: as decisões, as recusas por código, e o tempo do pedido à
    // decisão.
    let (decisoes, _, _) = m::GATE.ler();
    let recusas = decisoes.saturating_sub(m::decisoes_de(politica::Codigo::Allow));
    w.key("gate")?;
    w.begin_object()?;
    w.field_u64("decisions", decisoes)?;
    w.field_u64("denials", recusas)?;
    w.field_u64(
        "denial_permille",
        (recusas * 1000).checked_div(decisoes).unwrap_or(0),
    )?;
    escrever_medida(w, "latency_ns", &m::GATE, true)?;
    w.key("by_code")?;
    w.begin_object()?;
    for c in politica::Codigo::TODOS {
        let n = m::decisoes_de(c);
        if n > 0 {
            w.field_u64(c.nome(), n)?;
        }
    }
    w.end_object()?;
    w.end_object()?;
    // A política sozinha, e a auditoria: cada registro, e a parte do
    // tempo da máquina que eles tomaram.
    w.key("policy")?;
    w.begin_object()?;
    escrever_medida(w, "latency_ns", &m::POLITICA, true)?;
    w.end_object()?;
    w.key("audit")?;
    w.begin_object()?;
    escrever_medida(w, "latency_ns", &m::AUDITORIA, true)?;
    w.field_u64("cpu_ppm", m::ppm_do_tempo(m::AUDITORIA.soma()))?;
    w.end_object()?;
    // O tecido: as voltas, o tempo de máquina delas, e as contas do motor —
    // a memória, os falsos positivos, as contenções desfeitas, as recusas
    // repetidas.
    w.key("nsf")?;
    w.begin_object()?;
    escrever_medida(w, "round_ns", &m::VOLTA_DO_NSF, true)?;
    escrever_medida(w, "records_per_round", &m::REGISTROS_DO_NSF, false)?;
    w.field_u64("cpu_ppm", m::ppm_do_tempo(m::VOLTA_DO_NSF.soma()))?;
    w.key("engine")?;
    consulta(w, seguranca::relatorio::metricas)?;
    w.end_object()?;
    // Do registro que disparou uma detecção ao pedido de resposta.
    escrever_medida(w, "response_latency_ms", &m::RESPOSTA_MS, false)?;
    // Os arrendamentos: quantos soltos, por quê, e os vencidos, quanto
    // depois do prazo saíram.
    w.key("leases")?;
    w.begin_object()?;
    w.key("released")?;
    w.begin_object()?;
    for saida in m::Saida::TODAS {
        w.field_u64(saida.nome(), m::soltos_por(saida))?;
    }
    w.end_object()?;
    escrever_medida(w, "expiry_delay_ms", &m::VENCIMENTO_MS, false)?;
    w.end_object()?;
    // O código de fora da imagem: cada conferência do selo e da confiança
    // no editor, antes de ele virar processo.
    w.key("code")?;
    w.begin_object()?;
    escrever_medida(w, "verify_ns", &m::CODIGO, true)?;
    w.end_object()?;
    // O orçamento das decisões: a taxa do papel, o plano de dados, o fecho
    // — e o caminho da auditoria que o plano de dados respeita. Ver
    // `registry::Plano` e `crate::oleoduto`.
    orcamento(w)?;
    // Os fluxos da malha: os vivos, os que têm uma ponta noutro Duke, e o
    // pico dos buffers contra o teto de cada sentido — a contrapressão
    // segura a memória. Ver `crate::fluxo`.
    let (vivos, remotos, pico) = crate::fluxo::medidas();
    w.key("streams")?;
    w.begin_object()?;
    w.field_u64("live", vivos as u64)?;
    w.field_u64("remote", remotos as u64)?;
    w.field_u64("buffer_peak", pico as u64)?;
    w.field_u64("buffer_limit", politica::fluxo::BUFFER_DO_SENTIDO as u64)?;
    w.end_object()?;
    // O aviso da malha (DS-1): os avisos não vão à auditoria, e por isso
    // contam aqui.
    let a = crate::aviso::medidas();
    w.key("mesh_notices")?;
    w.begin_object()?;
    w.field_u64("designations", a.designacoes as u64)?;
    w.field_u64("published", a.publicados)?;
    w.field_u64("merged", a.juntados)?;
    w.field_u64("coalesced", a.coalescidos)?;
    w.field_u64("full_channel", a.devidos)?;
    w.field_u64("delivered_later", a.entregues_depois)?;
    w.field_u64("dropped", a.largados)?;
    w.field_u64("refused", a.recusados)?;
    // Do aviso publicado à operação do dono que o consome.
    let (n, media, maior) = crate::metricas::AVISO.ler();
    w.field_u64("to_operation_samples", n)?;
    w.field_u64("to_operation_avg_ns", crate::metricas::nanos(media))?;
    w.field_u64("to_operation_max_ns", crate::metricas::nanos(maior))?;
    w.end_object()?;
    // Os temporizadores dos processos (HO-D1): não vão à auditoria, e por
    // isso contam aqui.
    let t = crate::temporizador::medidas();
    w.key("timers")?;
    w.begin_object()?;
    w.field_u64("entries", t.entradas as u64)?;
    w.field_u64("armed", t.armados)?;
    w.field_u64("rearmed", t.rearmados)?;
    w.field_u64("fired", t.disparados)?;
    w.field_u64("full_channel", t.devidos)?;
    w.field_u64("canceled", t.desarmados)?;
    w.field_u64("dropped", t.descartados)?;
    w.field_u64("refused_by_cap", t.recusados_pelo_teto)?;
    w.end_object()?;
    w.end_object()
}

/// A seção `budget` de `security.metrics`.
fn orcamento(w: &mut JsonWriter) -> fmt::Result {
    use crate::metricas as m;
    use core::sync::atomic::Ordering::Relaxed;
    let r = crate::oleoduto::retrato();
    w.key("budget")?;
    w.begin_object()?;
    w.field_u64("control_decisions", m::decisoes_do_plano(Plano::Controle))?;
    w.field_u64("data_decisions", m::decisoes_do_plano(Plano::Dados))?;
    w.field_u64("release_decisions", m::decisoes_do_plano(Plano::Fecho))?;
    w.field_u64("rate_limited", m::decisoes_de(politica::Codigo::RateLimit))?;
    w.field_u64("data_back_to_rate", m::DADOS_PELA_TAXA.load(Relaxed))?;
    w.field_u64("data_in_margin", m::DADOS_NA_MARGEM.load(Relaxed))?;
    // As esperas pelo caminho da auditoria: adiadas, as que acabaram, e
    // quanto duraram.
    w.key("audit_waits")?;
    w.begin_object()?;
    w.field_u64("deferred", m::ADIADOS.load(Relaxed))?;
    w.field_u64("ended", r.esperas_acabadas)?;
    w.field_u64("waiting_tasks", r.esperando as u64)?;
    escrever_medida(w, "wait_ms", &m::ESPERA_DA_AUDITORIA_MS, false)?;
    w.end_object()?;
    // A contrapressão das chamadas de sistema dos processos (a AUD-INUNDA):
    // as vezes dadas, as dos isentos — o kernel e os serviços essenciais —,
    // e as esperas, pela camada que segurou. Contas, e não decisões.
    let c = crate::contrapressao::contas();
    w.key("syscall_waits")?;
    w.begin_object()?;
    w.field_u64("passed", c.passaram)?;
    w.field_u64("exempt", c.isentas)?;
    w.field_u64("at_ring_mark", c.no_teto)?;
    w.field_u64("by_process", c.do_processo)?;
    w.field_u64("by_holder", c.do_titular)?;
    w.field_u64("by_all", c.do_todo)?;
    // As recusas de processos sem papel acima do teto (a C-PEDIR (b)): as
    // contadas sem registro, e delas as perdidas — a série que saiu da vaga
    // sem chegar a um registro agregado.
    w.field_u64("unprivileged_counted", c.sem_papel_contadas)?;
    w.field_u64("unprivileged_lost", c.sem_papel_perdidas)?;
    w.end_object()?;
    // O atraso da auditoria: da cabeça ao que o journal já gravou — `null`
    // sem journal —, e os limiares. O do NSF é o `backlog` da saúde dele.
    w.key("audit_backlog")?;
    w.begin_object()?;
    w.field_u64("head", r.cabeca)?;
    w.field_u64("now", r.atraso)?;
    w.field_u64("max", r.maior_atraso)?;
    w.key("journal")?;
    match r.journal {
        Some(j) => w.u64_value(j)?,
        None => w.null_value()?,
    }
    w.field_u64("lost", m::AUDITORIA_PERDIDA.load(Relaxed))?;
    w.field_u64("share_from", crate::oleoduto::PARTILHA)?;
    w.field_u64("all_wait_from", crate::oleoduto::TETO)?;
    w.field_u64("capacity", crate::oleoduto::CAPACIDADE)?;
    w.end_object()?;
    // A vazão do plano de dados: os bytes, e a janela das medidas.
    w.key("throughput")?;
    w.begin_object()?;
    w.field_u64("bytes_sent", m::BYTES_MANDADOS.load(Relaxed))?;
    w.field_u64("bytes_received", m::BYTES_LIDOS.load(Relaxed))?;
    w.field_u64("window_ms", m::janela_ms())?;
    w.end_object()?;
    // A justiça entre os principais no plano de dados.
    w.key("fairness")?;
    w.begin_object()?;
    w.field_u64("jain_permille", r.justica_permil)?;
    w.field_u64("top_share_permille", r.maior_parte_permil)?;
    w.key("principals")?;
    w.begin_array()?;
    for c in &r.contas {
        w.begin_object()?;
        w.field_str("principal", &c.principal)?;
        w.field_u64("data_decisions", c.decisoes)?;
        w.field_u64("recent", c.recentes)?;
        w.field_u64("pending", u64::from(c.pendentes))?;
        w.field_u64("deferred", c.adiados)?;
        w.end_object()?;
    }
    w.end_array()?;
    w.end_object()?;
    w.end_object()
}
