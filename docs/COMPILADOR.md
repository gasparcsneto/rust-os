# O compilador

O texto integral da política do compilador — a seção 4 do
[`CLAUDE.md`](../CLAUDE.md#4-o-compilador), que guarda o resumo e as regras
que valem em toda sessão. Este documento é lido quando a tarefa toca o
compilador: uma promoção, a CI, o canário, a proveniência, um desvio que o
`cargo xtask` acusou. A numeração das seções é a mesma do `CLAUDE.md`, e as referências a
outras seções (3.3, 5.5, 6.5…) são as dele. Uma
mudança aqui é uma mudança na política: muda-se o `CLAUDE.md` junto, quando
o resumo dele deixa de bater.

A política híbrida, adotada pelo dono do projeto em 16 de novembro de
2026 e permanente como o resto deste arquivo: um compilador fixado para
todo trabalho oficial, e um canário que acompanha o nightly à parte, sem
bloquear nada.

## 4.1 O compilador oficial

- O canal oficial é o do `rust-toolchain.toml` da raiz; a versão em vigor
  está escrita só no [`CLAUDE.md`, 4.1](../CLAUDE.md#41-o-compilador-oficial),
  para que uma promoção a troque num lugar só. O
  `sdk/modelo/rust-toolchain.toml` tem o mesmo canal.
- Toda sessão, worktree, agente e job da CI usa esse compilador. O rustup
  o instala sozinho, pelo arquivo, na primeira chamada do cargo; as
  worktrees e os agentes paralelos o compartilham — o toolchain mora em
  `~/.rustup`, um só por máquina. Nenhum agente instala, fixa ou sobrepõe
  outro — menos a sessão que prepara uma promoção, para as medidas de 4.3,
  e só em execuções não oficiais; o candidato sai da máquina depois.
- **Nenhuma validação oficial usa outro compilador em silêncio.** Não se
  usa `cargo +<toolchain>`, `RUSTUP_TOOLCHAIN`, `rustup override` ou
  `rustup default` no projeto, nem `RUSTC`, `RUSTC_WRAPPER` e afins, nem
  as chaves `build.rustc*` do config do cargo.
- O `cargo xtask` confere o compilador no começo de todo comando — menos o
  `compilador`, que o relata e sai com falha fora do oficial, e a ajuda — e
  recusa rodar com um desvio. São desvios:
  - o `rust-toolchain.toml` da árvore diferente do do commit: uma promoção
    em preparo é uma execução não oficial até o commit;
  - o toolchain ativo que não é o canal com o host, na raiz ou num
    diretório de build — um `rustup override` só ali;
  - o cargo, ou o rustc que compilou o próprio `xtask`, de outro
    toolchain;
  - as variáveis `RUSTC`, `RUSTC_WRAPPER` e `RUSTC_WORKSPACE_WRAPPER`, e as
    chaves `build.rustc*` do config do cargo — lido pelo próprio cargo, em
    cada diretório de build.
- `DUKE_OUTRO_COMPILADOR=1` declara a execução **não oficial**, mesmo com o
  compilador oficial: ela roda com um aviso, a proveniência registra
  `"oficial": false`, e o resultado dela não vale como validação. A CI
  oficial nunca usa essa variável.
- O `cargo xtask invariantes` confere:
  - que o canal tem data e é o mesmo nos dois arquivos, e que o
    `CLAUDE.md` o cita;
  - que não há outro `rust-toolchain` no repositório;
  - que o config do cargo dos diretórios com `.cargo/` não troca o
    compilador;
  - que o `xtask` não chama o cargo nem o rustc com outro toolchain;
  - que os workflows oficiais só usam as ações permitidas — o checkout, o
    cache, a publicação de artefatos e a conferência do compilador —, não
    sobrepõem o compilador e o conferem (`.github/actions/compilador`)
    depois de cada checkout, antes do cache e de qualquer `cargo`, com o
    canal em toda chave de cache;
  - que o canário não roda nos pushes, não usa o cache da CI nem publica a
    proveniência, e repete os comandos do job de lints — cada um no
    diretório dele, e os laços das arquiteturas —: quando a CI muda, ele
    muda junto.
- `cargo xtask compilador` mostra o canal, o toolchain ativo, o
  `rustc -Vv`, o `cargo -V`, o compilador do próprio `xtask` e os desvios.
- **Todo relatório de validação registra o compilador**: o canal e o
  `rustc -V` — de `cargo xtask compilador` ou do log da CI.
- Depois de uma promoção, o toolchain antigo sai da máquina
  (`rustup toolchain uninstall <canal antigo>`). Cada um ocupa uns 1,3 GB,
  e o disco da sessão é curto (ver 3.3).

## 4.2 A CI oficial e o canário

- **A CI oficial** (`.github/workflows/ci.yml`) roda só com o compilador
  oficial. Cada job confere, logo depois do checkout, que o
  `rust-toolchain.toml` é o do commit, que nenhuma variável troca o
  compilador e que o `rustc` e o `cargo` são os do canal, e imprime a
  versão completa no log. O canal entra na chave de todo cache: um cache é
  do compilador que o encheu, e uma promoção começa caches novos, sem
  restaurar os do anterior.
- **O canário** (`.github/workflows/canario.yml`) é independente, semanal
  e não bloqueante.
  - Instala o nightly mais recente que tem todos os componentes, ou o canal
    pedido no disparo manual.
  - Roda o que o job de lints roda, nas duas arquiteturas: a formatação, o
    Clippy do hospedeiro, do kernel, do iniciador e dos programas, as
    invariantes, os testes do hospedeiro e a documentação.
  - Roda o SDK de fora do repositório, como o job `sdk-fora`.
  - Compila os kernels nas configurações da CI — no x86, sem SIMD —, o
    iniciador e os programas, e confere os tamanhos contra os tetos do
    `xtask`.
  - O relatório traz a versão completa do compilador e os tamanhos.
  - Não muda o toolchain oficial nem arquivo nenhum do projeto, não usa o
    cache da CI e não produz artefato oficial.
  - Não cobre a suíte no emulador, as bancadas nem o `cargo xtask elf`,
    que pedem o disco de testes: isso fica para a CI completa do commit da
    promoção.
  - Uma falha dele é um relatório com a causa provável e as primeiras
    linhas de erro, não um bloqueio. O resultado dele é informação para a
    próxima promoção.
- O GitHub só agenda um workflow que está no ramo padrão do repositório.
  Enquanto o ramo padrão não tiver o `canario.yml`, o agendamento não
  dispara, e o canário roda pelo disparo manual (`workflow_dispatch`) —
  no mínimo, pela sessão que prepara uma promoção.

## 4.3 A promoção

- **Ordinária**, a cada 4 semanas. **Extraordinária** quando:
  - o compilador novo traz uma correção de segurança relevante;
  - uma dependência ou o próprio Rust exige;
  - o kernel precisa de algo dele.
- **O candidato passa no canário.**
- **Antes de promover, mede-se o candidato contra o oficial:**
  - o uso de pilha da rodada da hora, nas duas arquiteturas;
  - o tamanho do kernel;
  - o tamanho dos programas — o `gestor` está perto do teto;
  - a duração da suíte;
  - o desempenho que importar.

  Os tamanhos saem do relatório do canário. A pilha, a duração e o
  desempenho saem de rodadas não oficiais da suíte com o candidato, na
  sessão que prepara a promoção (`DUKE_OUTRO_COMPILADOR=1`). Os números do
  oficial saem da proveniência e dos logs da CI. Uma regressão é
  investigada antes da promoção: a causa entendida, e corrigida ou aceita
  por escrito.
- **A promoção é um commit próprio, revisável.** Ele troca os dois
  `rust-toolchain.toml` juntos e a versão escrita em 4.1. Os ajustes que
  o compilador novo pedir — os lints do Clippy, a formatação — vão,
  quando possível, em commits separados, antes dela.
- **A CI completa passa verde no commit da promoção**, e confirma as
  medidas.
- Trocar o compilador é engenharia [B] dentro desta política. Uma mudança
  de arquitetura ou de segurança que o compilador novo force é [C].

## 4.4 A proveniência

- Todo artefato que o `xtask` compila deixa um registro em
  `target/proveniencia/`, um JSON por artefato. Vale para o kernel, o
  iniciador, cada programa e o modelo do SDK. O registro guarda:
  - o artefato: o tipo, o nome, o caminho, o SHA-256 e o tamanho;
  - a compilação: o alvo, a arquitetura, o perfil e as features;
  - o compilador: o `rustc -Vv` completo, o `cargo -V`, o toolchain ativo,
    o canal oficial, se a execução foi oficial, os desvios e se ela se
    declarou não oficial;
  - a fonte: o commit, se a árvore estava limpa, o `Cargo.lock` e o
    SHA-256 dele;
  - a execução da CI — o repositório, o workflow, o evento, o ref, o
    commit, o run (o id e o número), a tentativa, o job, o endereço e o
    runner —, ou nenhuma, fora dela;
  - a versão do formato e a hora do registro.
- O kernel e o iniciador dizem no log de quem compila onde ficou o
  registro, se o compilador foi o oficial e em que execução da CI.
- Cada job da CI que compila — todos menos o de lints — e a fumaça da rede
  principal publicam os registros como artefato (`proveniencia-*`), pelo
  mesmo mecanismo dos incidentes, guardados por 90 dias. O incidente de
  uma máquina parada guarda o registro do kernel que capturou, quando o
  acha.
- **Proveniência não é reprodução byte a byte.** O registro diz com que
  compilador, de que fonte e em que execução o artefato saiu. Compilar de
  novo, noutra máquina, não dá garantidamente os mesmos bytes: os caminhos
  absolutos do checkout e do registro do cargo entram nas localizações de
  pânico do `.rodata` e nas informações de depuração. E o iniciador não se
  repete nem na mesma máquina: o ligador grava no PE da UEFI a hora da
  ligação — no cabeçalho e no diretório de depuração — e um identificador
  novo do PDB, e cada ligação dá outro SHA-256. O kernel, um ELF, não leva
  hora: o mesmo commit, no mesmo caminho e com o mesmo compilador, saiu
  com o mesmo resumo em execuções diferentes da CI.
- É um registro de build, fora do Duke: não é autoridade, nem
  persistência, nem auditoria do sistema.
