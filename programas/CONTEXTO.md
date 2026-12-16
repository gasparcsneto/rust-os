<!-- Gerado por .claude/mapa-de-contexto.py. Não edite: gere de novo. -->

# `programas/` — o contexto

Os programas de usuário do Duke e o runtime que eles usam.

O runtime dos programas de usuário do Duke.

A documentação do pacote, no `//!` de `programas/src/lib.rs` (64 linhas): O que um programa precisa, e que o kernel não dá; Como um programa se escreve; ![no_std]; ![no_main]; [unsafe(no_mangle)]; Um processo, um fio.

## A área

- [Gate, Policy, autorização e autoridade](../docs/MAPA.md#gate-policy-autorização-e-autoridade--crítica) — **crítica**: lotes pequenos (CLAUDE.md, 7.1) e o adversário (6.2).
  As bancadas do V3: as suítes inteiras.
- [Programas de usuário](../docs/MAPA.md#programas-de-usuário).
  As bancadas do V3: as suítes inteiras.

## Os arquivos

- `programas/src/conexao.rs` — 296 linhas: A conexão TCP de um programa: o `net.connect` com o destino inteiro, e
- `programas/src/continuacao.rs` — 829 linhas: A continuação de uma atividade em outro Duke, do lado de **A** e do
- `programas/src/desenho.rs` — 9 linhas: Desenhar numa memória de pixels: retângulos e texto.
- `programas/src/dns.rs` — 190 linhas: Resolver um nome, como um programa: a associação UDP com o servidor —
- `programas/src/fluxo.rs` — 548 linhas: O fluxo da malha, do lado do programa: abrir um canal ordenado de bytes
- `programas/src/handoff.rs` — 669 linhas: O handoff, do lado de quem acolhe: o laço do acolhedor da Pessoa — o
- `programas/src/http.rs` — 677 linhas: O HTTP de um programa: o pacote `http` sobre a conexão do gate — direto
- `programas/src/icp.rs` — 948 linhas: O Internet Computer de um programa: a consulta verificada e a chamada
- `programas/src/janela.rs` — 493 linhas: Uma janela: uma superfície com moldura, que se arrasta e se fecha.
- `programas/src/laco.rs` — 225 linhas: O laço de eventos: a espera única do processo, no canal de eventos dele —
- `programas/src/lib.rs` — 197 linhas: O runtime dos programas de usuário do Duke.
- `programas/src/malha.rs` — 455 linhas: A malha do Duke, do lado do programa: oferecer uma intenção, achar quem
- `programas/src/manifesto.rs` — 43 linhas: O manifesto do programa: quem ele diz ser, e o que pretende fazer.
- `programas/src/monte.rs` — 285 linhas: O monte do processo: páginas pedidas ao kernel e repartidas aqui.
- `programas/src/nativo.rs` — 267 linhas: A interface nativa do Duke, do lado do programa.
- `programas/src/passagem.rs` — 262 linhas: A passagem de uma atividade para outro Duke, do lado da **janela** da
- `programas/src/quadro.rs` — 98 linhas: Mensagens sobre os bytes de um fluxo: o quadro do SDK, levado ao fluxo.
- `programas/src/relogio.rs` — 169 linhas: O temporizador do processo, do lado do programa: arma o prazo mais
- `programas/src/saida.rs` — 74 linhas: A saída de um programa: uma linha formatada por chamada de sistema.
- `programas/src/sistema.rs` — 350 linhas: As chamadas de sistema, uma função por chamada.
- `programas/src/superficie.rs` — 204 linhas: Uma superfície do compositor, do lado do processo.
- `programas/src/tls.rs` — 166 linhas: O TLS de um programa: o pacote `tls` sobre a interface nativa.
- `programas/src/bin/acolhedor.rs` — 117 linhas: O acolhedor da Pessoa: o programa dela, em B, que oferece a intenção do
- `programas/src/bin/anonimo.rs` — 36 linhas: Um programa sem manifesto: não exerce permissão nenhuma, nem lançado pelo
- `programas/src/bin/autoridade.rs` — 68 linhas: Confere, de dentro de um processo, com que autoridade ele roda.
- `programas/src/bin/avisado.rs` — 531 linhas: Um processo que espera a malha num lugar só, para a suíte: os casos
- `programas/src/bin/buscador.rs` — 479 linhas: Uma conversa HTTP que a suíte interrompe no meio: o outro lado dos casos
- `programas/src/bin/carga.rs` — 135 linhas: Várias conexões ao mesmo tempo, de um programa só, pelo plano de dados.
- `programas/src/bin/carteira.rs` — 716 linhas: A carteira da bancada do Internet Computer (ICP-4d): uma identidade do
- `programas/src/bin/carteiro.rs` — 124 linhas: Quem manda a outro dispositivo: o "aplicativo A" do enlace, na bancada
- `programas/src/bin/cedente.rs` — 54 linhas: Cede a vez muitas vezes seguidas, e confere que voltou inteiro.
- `programas/src/bin/cifrado.rs` — 296 linhas: Conversa TLS com o eco da bancada, e confere de dentro o que o TLS do
- `programas/src/bin/cobrir.rs` — 83 linhas: Um programa que tenta cobrir a barra do kernel.
- `programas/src/bin/colhedor.rs` — 90 linhas: Bifurca, e só colhe o filho quando a suíte manda: o outro lado do caso
- `programas/src/bin/compressao.rs` — 546 linhas: A compressão do HTTP de ponta a ponta, contra o servidor da bancada —
- `programas/src/bin/consulta.rs` — 101 linhas: Uma visita curta ao servidor HTTP da bancada, para a suíte rodar várias
- `programas/src/bin/contido.rs` — 77 linhas: Um programa que declara pouco: só `system.read`. Confere de dentro que o
- `programas/src/bin/conversa.rs` — 746 linhas: A conversa: uma janela e um fluxo nos dois sentidos no mesmo laço — o
- `programas/src/bin/cookies.rs` — 798 linhas: Os cookies de ponta a ponta, contra o servidor da bancada — claro e
- `programas/src/bin/copiador.rs` — 435 linhas: O copiador: um arquivo do armazém mandado por um fluxo a outro
- `programas/src/bin/correio.rs` — 91 linhas: Quem atende: a ponta que recebe nos casos `malha:` da suíte — o
- `programas/src/bin/correntes.rs` — 558 linhas: O HTTP/2 de ponta a ponta, contra o servidor da bancada — claro, com
- `programas/src/bin/discador.rs` — 410 linhas: Um programa que conversa pela rede do Duke, e confere de dentro o que a
- `programas/src/bin/eco-malha.rs` — 200 linhas: O eco da malha: um processo servindo vários fluxos ao mesmo tempo, com o
- `programas/src/bin/eco.rs` — 135 linhas: Escuta o canal `teste-eco` e diz cada evento que chega.
- `programas/src/bin/encerravel.rs` — 145 linhas: Um processo que a suíte encerra: o outro lado dos casos `processos:` de
- `programas/src/bin/entrada.rs` — 120 linhas: Uma janela que não é do servidor de janelas: a superfície com o canal de
- `programas/src/bin/fluxos.rs` — 341 linhas: Uma ponta de fluxo para a suíte: os casos `fluxo:` lançam dois deste,
- `programas/src/bin/formulario.rs` — 471 linhas: Um formulário feito com o toolkit: dois campos e dois botões.
- `programas/src/bin/fotos.rs` — 206 linhas: Quem manda: a ponta que entrega nos casos `malha:` da suíte — o
- `programas/src/bin/gestor.rs` — 1.746 linhas: O gestor de canisters: uma pessoa ou um agente opera os canisters de
- `programas/src/bin/guardar.rs` — 275 linhas: Um programa que guarda dados no armazém do Duke — ver
- `programas/src/bin/herdeira.rs` — 57 linhas: O programa que um `exec` põe no lugar de outro que tinha uma superfície
- `programas/src/bin/icp.rs` — 793 linhas: Consulta o canister da bancada do Internet Computer, e confere de dentro
- `programas/src/bin/implantacao.rs` — 979 linhas: A implantação na bancada do Internet Computer (ICP-4e): uma identidade
- `programas/src/bin/impostor.rs` — 194 linhas: O impostor: um programa que **diz** ser o `correio` — o manifesto dele
- `programas/src/bin/incansavel.rs` — 383 linhas: A carga da bancada da disponibilidade: processos de um titular que pedem
- `programas/src/bin/insistente.rs` — 196 linhas: Um processo que passa dados pela conexão aberta, e insiste: o outro lado
- `programas/src/bin/instalador.rs` — 306 linhas: Instala código que chega pela rede, e o executa: o caminho inteiro do
- `programas/src/bin/isolavel.rs` — 88 linhas: Um processo que a suíte isola e solta: o outro lado do caso
- `programas/src/bin/janelas.rs` — 532 linhas: O servidor de janelas do Duke.
- `programas/src/bin/legado.rs` — 30 linhas: Pede ao sistema, não busca a resposta, e troca de imagem pelo `anonimo`
- `programas/src/bin/livro.rs` — 211 linhas: A rede principal do IC, de verdade: pergunta ao livro-razão do ICP — o
- `programas/src/bin/memoria.rs` — 231 linhas: Confere `mapear` e o monte do lado de quem pede.
- `programas/src/bin/nativo.rs` — 185 linhas: Um programa nativo do Duke: pede ao sistema pelo registro, como um agente
- `programas/src/bin/ola.rs` — 70 linhas: O primeiro programa do Duke escrito em Rust e compilado à parte.
- `programas/src/bin/pagina.rs` — 511 linhas: Busca páginas no servidor HTTP da bancada — claro e atrás do TLS — e
- `programas/src/bin/pausado.rs` — 160 linhas: Uma sessão TLS que a suíte interrompe no meio: o outro lado dos casos
- `programas/src/bin/ponteiros.rs` — 77 linhas: Pede ao kernel que escreva onde o processo não pode: no próprio código.
- `programas/src/bin/pseudo.rs` — 169 linhas: Digita um comando no interpretador pelo pseudo-terminal, e lê a resposta.
- `programas/src/bin/recebedor-lento.rs` — 189 linhas: Quem recebe devagar por um fluxo da malha: o leitor lento da bancada
- `programas/src/bin/recebedor.rs` — 222 linhas: Quem recebe bytes por um fluxo da malha e os devolve: o "aplicativo B"
- `programas/src/bin/remetente.rs` — 195 linhas: Quem manda bytes por um fluxo da malha: o "aplicativo A" da bancada dos
- `programas/src/bin/resolvedor.rs` — 135 linhas: Resolve nomes pelo DNS da bancada, e confere de dentro o que uma
- `programas/src/bin/superficie.rs` — 303 linhas: Desenha numa superfície do compositor, e confere as recusas do kernel.
- `programas/src/bin/terminal.rs` — 447 linhas: O Terminal: o interpretador do kernel numa janela.
- `programas/src/bin/usurpador.rs` — 81 linhas: O usurpador: um programa que tenta escutar os nomes do sistema —
- `programas/src/bin/validade.rs` — 220 linhas: Diz com que hora o sistema confere validades — a dos certificados do TLS
- `programas/src/bin/vazao.rs` — 168 linhas: Uma transferência grande, pelo plano de dados, com a política de todo
- `programas/src/bin/verificado.rs` — 497 linhas: O IC na imagem de produção: consulta o canister da bancada pela rede
- `programas/src/bin/vindo.rs` — 46 linhas: O programa que chega pela rede.

## Os testes

0 funções `#[test]` no pacote.

## Os documentos que o citam

`README.md` (25), `docs/HANDOFF.md` (13), `docs/DECISOES.md` (12), `docs/QUIC.md` (10), `docs/ICP.md` (6), `docs/INTERFACE.md` (3), `docs/PERSISTENCIA.md` (2), `docs/SDK.md` (2).

## Sempre

As invariantes do CLAUDE.md (1.7) e as decisões fechadas valem aqui como em todo o Duke; este arquivo só aponta, não decide nada.
