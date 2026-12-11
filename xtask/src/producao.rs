//! A máquina de verdade: a imagem de produção, as chaves de quem a opera e
//! o cliente com que se fala com ela — ver "Pôr uma máquina em produção" em
//! `docs/OPERACAO.md`.
//!
//! # Por que não a imagem de `cargo xtask build`
//!
//! Aquela é a da bancada, e a marca dela (`/etc/duke/imagem`) diz isso:
//!
//! - a chave do Duke é a de `target/chaves/duke.chave`, a mesma em toda
//!   imagem que esta árvore monta;
//! - os agentes, os administradores, os editores e as fontes de hora são
//!   chaves cujas privadas estão em `target/chaves/` — quem tem a árvore
//!   entra como `sistema` pela porta 4;
//! - a pessoa `dev` tem a senha em `target/chaves/pessoa-dev.senha`;
//! - a política é a da bancada: destinos do emulador (`10.0.2.x`), a serial
//!   e a autoridade local com o papel `sistema`;
//! - a raiz leva a âncora TLS da bancada — a privada dela também está em
//!   `target/` —, as redes da PocketIC com a raiz fixada delas, os módulos
//!   de teste do IC e os arquivos que a suíte lê.
//!
//! A imagem daqui é montada do que o operador traz, e de nada disso: a
//! imagem não leva chave do Duke nenhuma — a identidade nasce no primeiro
//! boot da máquina, selada no TPM dela (ver `kernel/src/selo.rs`); os
//! registros, a política, a rede e as fontes de hora são os do operador,
//! conferidos pelos mesmos leitores do kernel; uma chave da bancada em
//! qualquer arquivo recusa a imagem inteira; e a raiz leva os programas, as
//! âncoras TLS públicas e a rede principal do IC — o que é público e é do
//! produto.
//!
//! # O código num slot, o estado na raiz
//!
//! O disco tem a atualização A/B — ver `docs/ATUALIZACAO.md`. O código vem
//! numa imagem de slot assinada pela chave de atualização de quem publica
//! (`cargo xtask publicar`): o kernel e o pacote — os programas do produto,
//! as âncoras TLS públicas e a rede principal do IC. A raiz leva só o que é
//! da máquina: `/etc/duke` — os registros, a política, a rede, e o registro
//! das chaves de atualização em que ela confia. Uma versão nova troca o
//! slot inteiro e não toca a raiz, o journal, o armazém nem o selo da
//! identidade.
//!
//! # A identidade do Duke
//!
//! Não sai daqui. A máquina a sorteia no primeiro boot, sela no TPM dela e
//! mostra a pública no console — no log do boot e no `system.info`, campo
//! `identity.key` —; o operador a lê ali e a dá aos agentes dele, que a
//! fixam (`cargo xtask operar --duke`). Uma cópia da imagem, ou do disco
//! depois do primeiro boot, não leva identidade que abra noutra máquina —
//! ver "A identidade do Duke" em `docs/OPERACAO.md`. O formato de cada
//! arquivo, a política, o gate, a persistência: os mesmos.

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use super::{Arquitetura, aleatorios, icp, tls};

/// Os arquivos do diretório do operador.
const NOME: &str = "nome";
const POLITICA: &str = "politica";
const ADMINISTRADORES: &str = "administradores";
const AGENTES: &str = "agentes";
const PESSOAS: &str = "pessoas";
const TEMPO: &str = "tempo";
const EDITORES: &str = "editores";
const REDE: &str = "rede";
const ATUALIZACAO: &str = "atualizacao";

/// O menor tamanho de senha que o provisionamento aceita: o mesmo da troca
/// da própria senha, no kernel.
const MENOR_SENHA: usize = sigilo::credencial::MENOR_SENHA;

/// Os programas que a imagem de produção leva: os que o kernel lança no
/// boot (o servidor de janelas e o terminal) e os que operam a rede
/// principal do IC (o gestor de canisters e o `livro`, que confere que ela
/// responde). Os outros de `programas/src/bin` são o outro lado de um caso
/// da suíte ou falam com a bancada — `10.0.2.x`, a PocketIC, o eco TLS — e
/// numa máquina de produção seriam só código a mais que um papel com
/// `process.run` alcança.
pub(crate) const PROGRAMAS_DO_PRODUTO: &[&str] = &["janelas", "terminal", "gestor", "livro"];

/// O material do operador, lido do diretório dele.
pub(crate) struct Operador {
    pub nome: String,
    pub politica: String,
    pub administradores: String,
    pub agentes: String,
    /// O nome, o papel e a senha de cada pessoa — a senha lida do arquivo
    /// que a linha aponta, e que não vai para a imagem.
    pub pessoas: Vec<(String, String, String)>,
    pub tempo: Option<String>,
    pub editores: Option<String>,
    pub rede: Option<String>,
    /// O registro das chaves de atualização: as que podem assinar uma
    /// imagem dos slots desta máquina.
    pub atualizacao: String,
    /// Os textos lidos, pelo nome do arquivo, para a busca das chaves da
    /// bancada.
    textos: Vec<(&'static str, String)>,
}

fn ler(dir: &Path, nome: &str) -> Result<Option<String>, String> {
    match std::fs::read_to_string(dir.join(nome)) {
        Ok(t) => Ok(Some(t)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", dir.join(nome).display())),
    }
}

/// Lê o diretório do operador.
pub(crate) fn ler_o_operador(dir: &Path) -> Result<Operador, String> {
    let obrigatorio = |nome: &str| -> Result<String, String> {
        ler(dir, nome)?.ok_or_else(|| {
            format!(
                "o diretório do operador não tem `{nome}` ({})",
                dir.display()
            )
        })
    };
    let nome = obrigatorio(NOME)?.trim().to_string();
    let politica = obrigatorio(POLITICA)?;
    let administradores = obrigatorio(ADMINISTRADORES)?;
    let atualizacao = obrigatorio(ATUALIZACAO)?;
    let agentes = ler(dir, AGENTES)?.unwrap_or_default();
    let tempo = ler(dir, TEMPO)?;
    let editores = ler(dir, EDITORES)?;
    let rede = ler(dir, REDE)?;
    let mut pessoas = Vec::new();
    let texto_das_pessoas = ler(dir, PESSOAS)?.unwrap_or_default();
    for (n, linha) in texto_das_pessoas.lines().enumerate() {
        let linha = linha.split('#').next().unwrap_or("").trim();
        if linha.is_empty() {
            continue;
        }
        let campos: Vec<&str> = linha.split_ascii_whitespace().collect();
        let [nome, papel, arquivo] = campos[..] else {
            return Err(format!(
                "{PESSOAS}, linha {}: `nome papel arquivo-da-senha`",
                n + 1
            ));
        };
        let senha = std::fs::read_to_string(dir.join(arquivo))
            .map_err(|e| format!("{PESSOAS}, linha {}: a senha de `{nome}`: {e}", n + 1))?;
        let senha = senha.strip_suffix('\n').unwrap_or(&senha).to_string();
        pessoas.push((nome.to_string(), papel.to_string(), senha));
    }
    let mut textos = vec![
        (POLITICA, politica.clone()),
        (ADMINISTRADORES, administradores.clone()),
        (AGENTES, agentes.clone()),
        (ATUALIZACAO, atualizacao.clone()),
    ];
    for (nome, texto) in [(TEMPO, &tempo), (EDITORES, &editores), (REDE, &rede)] {
        if let Some(t) = texto {
            textos.push((nome, t.clone()));
        }
    }
    Ok(Operador {
        nome,
        politica,
        administradores,
        agentes,
        pessoas,
        tempo,
        editores,
        rede,
        atualizacao,
        textos,
    })
}

/// As chaves públicas da bancada desta árvore — de cada privada em
/// `target/chaves/`, a X25519 e a Ed25519 —, com o nome do arquivo. Vazio
/// se a árvore nunca montou uma imagem de desenvolvimento.
fn chaves_da_bancada() -> Vec<([u8; 32], String)> {
    let mut chaves = Vec::new();
    let Ok(entradas) = std::fs::read_dir(super::chaves::diretorio()) else {
        return chaves;
    };
    for entrada in entradas.flatten() {
        let caminho = entrada.path();
        if caminho.extension().is_none_or(|e| e != "chave") {
            continue;
        }
        let Some(privada) = std::fs::read_to_string(&caminho)
            .ok()
            .and_then(|t| sigilo::de_hex(t.trim()))
        else {
            continue;
        };
        let nome = caminho.display().to_string();
        chaves.push((sigilo::publica_de(&privada), nome.clone()));
        chaves.push((sigilo::quorum::publica_de_assinatura(&privada), nome));
    }
    chaves
}

/// Cada sequência de 64 dígitos hexadecimais de `texto`, como chave.
fn chaves_no_texto(texto: &str) -> Vec<[u8; 32]> {
    texto
        .split(|c: char| !c.is_ascii_hexdigit())
        .filter(|p| p.len() == 64)
        .filter_map(sigilo::de_hex)
        .collect()
}

/// Confere o material do operador pelos mesmos leitores do kernel, e contra
/// a bancada. Devolve a política lida.
pub(crate) fn conferir(op: &Operador) -> Result<politica::Politica, String> {
    if !sigilo::registro::nome_valido(&op.nome) {
        return Err(format!(
            "`{NOME}`: `{}` não é um nome de máquina (minúsculas, dígitos, `-`, `_`, `.`, até 32)",
            op.nome
        ));
    }
    // Nada da bancada: a política dela, ou uma chave cuja privada está em
    // `target/chaves/`.
    if op.politica.trim() == politica::PADRAO.trim() {
        return Err(format!(
            "`{POLITICA}` é a política da bancada (politica::PADRAO): destinos do emulador, e a serial com o papel sistema"
        ));
    }
    let da_bancada = chaves_da_bancada();
    for (arquivo, texto) in &op.textos {
        for chave in chaves_no_texto(texto) {
            if let Some((_, de)) = da_bancada.iter().find(|(c, _)| *c == chave) {
                return Err(format!(
                    "`{arquivo}` tem a chave {} da bancada ({de}): a privada dela está em target/, fora da máquina",
                    sigilo::hex(&chave)
                ));
            }
        }
    }

    let politica = politica::Politica::ler(&op.politica)
        .map_err(|e| format!("`{POLITICA}` não se lê: {}", e.motivo()))?;
    let existe = |papel: &str| politica.papel(papel).is_some();

    // Os administradores: ao menos um, cada um com a chave de assinatura do
    // quórum, num papel que a política tem e que é teto.
    let mut administradores = Vec::new();
    for (n, linha) in op.administradores.lines().enumerate() {
        match sigilo::registro::ler_linha_de_administrador(linha) {
            Ok(None) => {}
            Ok(Some((chave, nome, papel, assinatura))) => {
                let papel = papel.ok_or_else(|| {
                    format!("{ADMINISTRADORES}, linha {}: `{nome}` sem papel", n + 1)
                })?;
                if assinatura.is_none() {
                    return Err(format!(
                        "{ADMINISTRADORES}, linha {}: `{nome}` sem a chave de assinatura (ed25519:) do quórum",
                        n + 1
                    ));
                }
                if !existe(papel) {
                    return Err(format!(
                        "{ADMINISTRADORES}, linha {}: o papel `{papel}` não está na política",
                        n + 1
                    ));
                }
                administradores.push((chave, nome.to_string(), papel.to_string()));
            }
            Err(e) => {
                return Err(format!(
                    "{ADMINISTRADORES}, linha {}: {}",
                    n + 1,
                    e.motivo()
                ));
            }
        }
    }
    if administradores.is_empty() {
        return Err(format!(
            "`{ADMINISTRADORES}` não tem ninguém: sem administrador, a máquina não muda quem existe"
        ));
    }
    let mut tetos: Vec<&str> = administradores.iter().map(|(_, _, p)| p.as_str()).collect();
    tetos.sort_unstable();
    tetos.dedup();
    politica
        .conferir_alcance_aos_administradores(&tetos)
        .map_err(|m| format!("a política viola o alcance ao administrador: {m}"))?;
    politica
        .conferir_tetos(&tetos)
        .map_err(|m| format!("a política exerce um teto: {m}"))?;
    for operacao in politica::arquivo::OPERACOES_DE_QUORUM {
        if let Some(q) = politica.quorum(operacao)
            && usize::from(q.n) != administradores.len()
        {
            return Err(format!(
                "o quórum de {operacao} é de {} credenciais, e `{ADMINISTRADORES}` tem {}",
                q.n,
                administradores.len()
            ));
        }
    }

    // Os agentes: cada um num papel da política, que não é teto.
    let mut chaves: Vec<[u8; 32]> = administradores.iter().map(|(c, _, _)| *c).collect();
    let mut nomes: Vec<String> = administradores.iter().map(|(_, n, _)| n.clone()).collect();
    for (n, linha) in op.agentes.lines().enumerate() {
        match sigilo::registro::ler_linha(linha) {
            Ok(None) => {}
            Ok(Some((chave, nome, papel))) => {
                let papel = papel
                    .ok_or_else(|| format!("{AGENTES}, linha {}: `{nome}` sem papel", n + 1))?;
                if !existe(papel) || tetos.contains(&papel) {
                    return Err(format!(
                        "{AGENTES}, linha {}: o papel `{papel}` não está na política, ou é o teto de um administrador",
                        n + 1
                    ));
                }
                chaves.push(chave);
                nomes.push(nome.to_string());
            }
            Err(e) => return Err(format!("{AGENTES}, linha {}: {}", n + 1, e.motivo())),
        }
    }
    let mut ordenadas = chaves.clone();
    ordenadas.sort_unstable();
    if ordenadas.windows(2).any(|w| w[0] == w[1]) {
        return Err("a mesma chave em dois registros de agente ou de administrador".into());
    }

    // As pessoas: um papel da política, que não é teto, e uma senha que se
    // possa chamar assim.
    for (nome, papel, senha) in &op.pessoas {
        if !sigilo::registro::nome_valido(nome) || nomes.contains(nome) {
            return Err(format!(
                "{PESSOAS}: `{nome}` fora da regra dos nomes, ou repetido"
            ));
        }
        nomes.push(nome.clone());
        if !existe(papel) || tetos.contains(&papel.as_str()) {
            return Err(format!(
                "{PESSOAS}: o papel `{papel}` de `{nome}` não está na política, ou é o teto de um administrador"
            ));
        }
        if senha.chars().count() < MENOR_SENHA {
            return Err(format!(
                "{PESSOAS}: a senha de `{nome}` tem menos de {MENOR_SENHA} caracteres"
            ));
        }
    }

    // Os editores: a política só confia em quem o registro tem.
    let mut editores = Vec::new();
    for (n, linha) in op.editores.as_deref().unwrap_or("").lines().enumerate() {
        match sigilo::registro::ler_linha_de_editor(linha) {
            Ok(None) => {}
            Ok(Some((_, nome))) => editores.push(nome.to_string()),
            Err(e) => return Err(format!("{EDITORES}, linha {}: {}", n + 1, e.motivo())),
        }
    }
    for papel in politica.papeis() {
        if let Some(e) = papel.editores.iter().find(|e| !editores.contains(e)) {
            return Err(format!(
                "a política faz `{}` confiar no editor `{e}`, que `{EDITORES}` não tem",
                papel.nome
            ));
        }
    }

    // As fontes de hora, e a política dizendo o mesmo que elas.
    if let Some(texto) = &op.tempo {
        let registro = hora::registro::Registro::ler(texto)
            .map_err(|e| format!("`{TEMPO}` não se lê: {e:?}"))?;
        super::conferir_o_tempo_da_imagem(&registro, &politica)?;
    }

    // Os domínios de assinatura que a política usa existem no registro.
    super::chaves::registro_de_dominios(&politica)?;

    // A rede, pelas regras do kernel.
    if let Some(texto) = &op.rede {
        conferir_a_rede(texto)
            .map_err(|(linha, motivo)| format!("`{REDE}`, linha {linha}: {motivo}"))?;
    }

    // A atualização: ao menos uma chave que assine as imagens dos slots, e
    // o quórum que as instala, com a permissão no papel de quem assina. Uma
    // máquina sem um dos dois boota da imagem do provisionamento e nunca
    // mais troca de versão: a saída seria provisionar de novo, e a chave
    // do Duke, que nasce na imagem, iria junto.
    let chaves_de_atualizacao = registro_de_atualizacao(&op.atualizacao)?;
    if chaves_de_atualizacao.is_empty() {
        return Err(format!(
            "`{ATUALIZACAO}` não tem chave: sem ela, nenhuma imagem dos slots tem autoridade, e nenhuma versão nova se instala"
        ));
    }
    let Some(q) = politica.quorum("system.update") else {
        return Err(
            "a política não tem `quorum system.update`: a máquina não teria como instalar uma versão nova"
                .into(),
        );
    };
    let com_a_permissao = administradores
        .iter()
        .filter(|(_, _, papel)| {
            politica
                .papel(papel)
                .is_some_and(|p| p.tem(politica::Permissao::SystemUpdate))
        })
        .count();
    if com_a_permissao < usize::from(q.m) {
        return Err(format!(
            "o quórum de system.update pede {} credenciais, e só {com_a_permissao} administradores têm system.update no papel",
            q.m
        ));
    }
    Ok(politica)
}

/// As chaves de um registro de atualização — o texto de
/// `/etc/duke/atualizacao`, no formato do de editores, sem a reserva do
/// nome dele —, lidas pelo leitor do kernel: a pública e o nome.
pub(crate) fn registro_de_atualizacao(texto: &str) -> Result<Vec<([u8; 32], String)>, String> {
    let mut chaves = Vec::new();
    for (n, linha) in texto.lines().enumerate() {
        match sigilo::registro::ler_linha_de_atualizacao(linha) {
            Ok(None) => {}
            Ok(Some((chave, nome))) => {
                if chaves
                    .iter()
                    .any(|(c, m): &([u8; 32], String)| *c == chave || m == nome)
                {
                    return Err(format!(
                        "{ATUALIZACAO}, linha {}: a chave ou o nome `{nome}` repetidos",
                        n + 1
                    ));
                }
                chaves.push((chave, nome.to_string()));
            }
            Err(e) => return Err(format!("{ATUALIZACAO}, linha {}: {}", n + 1, e.motivo())),
        }
    }
    Ok(chaves)
}

/// Um IPv4 escrito em quatro números de 0 a 255.
fn ipv4(texto: &str) -> Option<[u8; 4]> {
    let partes: Vec<&str> = texto.split('.').collect();
    if partes.len() != 4 {
        return None;
    }
    let mut ip = [0u8; 4];
    for (byte, parte) in ip.iter_mut().zip(partes) {
        if parte.is_empty() || parte.len() > 3 || !parte.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        *byte = parte.parse().ok()?;
    }
    Some(ip)
}

/// Confere `/etc/duke/rede` pelas regras de `kernel/src/rede/configuracao.rs`
/// — é metade de um contrato cuja outra metade é aquele leitor; o que
/// impede a divergência é o cenário da bancada que boota a imagem de
/// produção com a rede e lê o endereço no `net.info`. `Err` com a linha
/// (zero para o arquivo inteiro) e o motivo.
pub(crate) fn conferir_a_rede(texto: &str) -> Result<(), (usize, &'static str)> {
    let de_maquina = |ip: [u8; 4]| ip[0] != 0 && ip[0] != 127 && ip[0] < 224;
    let mascara = |p: u8| {
        if p == 0 {
            0
        } else {
            u32::MAX << (32 - u32::from(p))
        }
    };
    let na_sub_rede = |ip: [u8; 4], rede: [u8; 4], p: u8| {
        let m = mascara(p);
        let h = u32::from_be_bytes(ip) & !m;
        de_maquina(ip)
            && u32::from_be_bytes(ip) & m == u32::from_be_bytes(rede) & m
            && h != 0
            && h != !m
    };
    let (mut endereco, mut roteador, mut dns) = (None, None, 0);
    for (n, linha) in texto.lines().enumerate() {
        let n = n + 1;
        let linha = linha.trim();
        if linha.is_empty() || linha.starts_with('#') {
            continue;
        }
        let mut campos = linha.split_ascii_whitespace();
        let chave = campos.next().unwrap_or("");
        let valor = campos.next().ok_or((n, "falta o valor"))?;
        if campos.next().is_some() {
            return Err((n, "um valor so por linha"));
        }
        match chave {
            "endereco" if endereco.is_none() => {
                let (ip, prefixo) = valor
                    .split_once('/')
                    .ok_or((n, "falta o prefixo: a.b.c.d/p"))?;
                let ip = ipv4(ip).ok_or((n, "endereco que nao e IPv4"))?;
                let prefixo: u8 = Some(prefixo)
                    .filter(|p| (1..=2).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()))
                    .and_then(|p| p.parse().ok())
                    .filter(|p| (1..=30).contains(p))
                    .ok_or((n, "prefixo fora de 1 a 30"))?;
                if !na_sub_rede(ip, ip, prefixo) {
                    return Err((n, "endereco que nao e de uma maquina nesta sub-rede"));
                }
                endereco = Some((ip, prefixo));
            }
            "endereco" => return Err((n, "dois enderecos")),
            "roteador" if roteador.is_none() => {
                let ip = ipv4(valor)
                    .filter(|ip| de_maquina(*ip))
                    .ok_or((n, "roteador que nao e IPv4 de maquina"))?;
                roteador = Some((ip, n));
            }
            "roteador" => return Err((n, "dois roteadores")),
            "dns" => {
                ipv4(valor)
                    .filter(|ip| de_maquina(*ip))
                    .ok_or((n, "dns que nao e IPv4 de maquina"))?;
                dns += 1;
                if dns > 3 {
                    return Err((n, "servidores de DNS demais"));
                }
            }
            _ => return Err((n, "linha que nao e endereco, roteador nem dns")),
        }
    }
    let (ip, prefixo) = endereco.ok_or((0, "falta o endereco"))?;
    if let Some((r, n)) = roteador
        && (!na_sub_rede(r, ip, prefixo) || r == ip)
    {
        return Err((n, "o roteador nao e outra maquina da sub-rede do endereco"));
    }
    Ok(())
}

/// O registro de pessoas da imagem: cada pessoa com um identificador e um
/// sal sorteados, e o verificador Argon2id da senha.
fn registro_de_pessoas(op: &Operador) -> Result<String, String> {
    let mut texto =
        String::from("# As pessoas que podem entrar pelo console. So o verificador da senha.\n");
    for (nome, papel, senha) in &op.pessoas {
        let sorteio = aleatorios()?;
        let mut id = [0u8; 8];
        id.copy_from_slice(&sorteio[..8]);
        let mut sal = [0u8; 16];
        sal.copy_from_slice(&sorteio[8..24]);
        let credencial =
            sigilo::credencial::nova(senha.as_bytes(), sal, sigilo::credencial::Custo::PADRAO)
                .map_err(|e| format!("a credencial de `{nome}`: {}", e.motivo()))?;
        texto.push_str(&sigilo::pessoas::linha(&sigilo::pessoas::Pessoa {
            id: sigilo::pessoas::IdPessoa(id),
            nome: nome.clone(),
            papel: papel.clone(),
            estado: sigilo::pessoas::Estado::Ativa,
            credencial,
        }));
    }
    Ok(texto)
}

/// As redes do IC da imagem de produção: só a principal, com a raiz da
/// imagem — nenhuma da PocketIC da bancada.
fn redes_de_producao() -> String {
    let (nome, host) = icp::REDE_PRINCIPAL;
    format!(
        "# A rede principal do IC: os API boundary nodes, pelo DNS.\nrede {nome} https://{host} dns bls:{}\n",
        icp::raiz_da_rede_principal()
    )
}

/// Os arquivos da raiz de uma imagem de produção: os do operador e a marca
/// com o id `id` — só `/etc/duke`, o que é da máquina, e nenhuma chave do
/// Duke: ela nasce no primeiro boot. O código e os dados públicos vêm no
/// pacote do slot — ver [`arquivos_do_pacote`] —, e uma versão nova os
/// troca sem tocar aqui.
pub(crate) fn arquivos_da_raiz(
    op: &Operador,
    politica: &politica::Politica,
    id: [u8; 16],
) -> Result<Vec<(String, Vec<u8>)>, String> {
    let marca = sigilo::imagem::Marca {
        tipo: sigilo::imagem::Tipo::Producao,
        nome: op.nome.clone(),
        id,
    };
    let mut arquivos = vec![
        (
            "etc/duke/imagem".to_string(),
            sigilo::imagem::escrever(&marca).into_bytes(),
        ),
        (
            "etc/duke/politica".to_string(),
            op.politica.clone().into_bytes(),
        ),
        (
            "etc/duke/administradores".to_string(),
            op.administradores.clone().into_bytes(),
        ),
        (
            "etc/duke/agentes".to_string(),
            op.agentes.clone().into_bytes(),
        ),
        (
            "etc/duke/privado/pessoas".to_string(),
            registro_de_pessoas(op)?.into_bytes(),
        ),
        (
            "etc/duke/editores".to_string(),
            op.editores.clone().unwrap_or_default().into_bytes(),
        ),
        (
            "etc/duke/dominios".to_string(),
            super::chaves::registro_de_dominios(politica)?.into_bytes(),
        ),
        (
            "etc/duke/atualizacao".to_string(),
            op.atualizacao.clone().into_bytes(),
        ),
    ];
    if let Some(t) = &op.tempo {
        arquivos.push(("etc/duke/tempo".to_string(), t.clone().into_bytes()));
    }
    if let Some(r) = &op.rede {
        arquivos.push(("etc/duke/rede".to_string(), r.clone().into_bytes()));
    }
    Ok(arquivos)
}

/// O pacote de uma imagem de produção para `arch`: os programas do
/// produto, as âncoras TLS públicas e a rede principal do IC — o que é
/// público e é do produto, e que uma versão nova troca junto com o kernel.
pub(crate) fn arquivos_do_pacote(arch: Arquitetura) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut arquivos = vec![
        (tls::PUBLICAS_NA_IMAGEM.to_string(), tls::publicas()?),
        (
            icp::REDES_NA_IMAGEM.to_string(),
            redes_de_producao().into_bytes(),
        ),
    ];
    let prefixo = format!("programas/{}/", arch.nome());
    arquivos.extend(
        super::programas_do_disco()?
            .into_iter()
            .filter(|(nome, _)| {
                nome.strip_prefix(&prefixo)
                    .is_some_and(|p| PROGRAMAS_DO_PRODUTO.contains(&p))
            }),
    );
    for programa in PROGRAMAS_DO_PRODUTO {
        let nome = format!("{prefixo}{programa}");
        if !arquivos.iter().any(|(n, _)| *n == nome) {
            return Err(format!(
                "o programa `{programa}` do produto nao compilou para {}",
                arch.nome()
            ));
        }
    }
    Ok(arquivos)
}

/// Os bytes do pacote de [`arquivos_do_pacote`].
pub(crate) fn pacote_do_produto(arch: Arquitetura) -> Result<Vec<u8>, String> {
    let arquivos = arquivos_do_pacote(arch)?;
    let lista: Vec<(&str, &[u8])> = arquivos
        .iter()
        .map(|(n, b)| (n.as_str(), b.as_slice()))
        .collect();
    atualizacao::pacote::montar(&lista).map_err(|m| format!("o pacote do produto: {m}"))
}

/// O resumo de um arquivo, para o registro do que entrou.
fn resumo(bytes: &[u8]) -> String {
    use sha2::Digest;
    sigilo::hex_de(&sha2::Sha256::digest(bytes))
}

/// As linhas do pacote do slot no `registro.txt` (a CERT-B7): uma por
/// arquivo, `pacote <caminho> <sha256>`, na ordem do índice, que é a dos
/// caminhos — a rede principal do IC (`pacote dados/icp/redes …`), as
/// âncoras TLS públicas (`pacote dados/tls/publicas.pem …`) e os programas
/// do produto. O caminho é o do pacote, que o kernel monta na raiz:
/// `dados/tls/publicas.pem` é o `/dados/tls/publicas.pem` da máquina. Quem
/// opera lê no registro que âncoras entraram, sem abrir a imagem.
fn linhas_do_pacote(pacote: &[u8]) -> Result<String, String> {
    let cabecalho =
        atualizacao::pacote::cabecalho(pacote).map_err(|m| format!("o pacote do slot: {m}"))?;
    let indice = pacote
        .get(..cabecalho.indice as usize)
        .ok_or("o índice do pacote do slot passa do fim dele")?;
    let mut linhas = String::new();
    for entrada in atualizacao::pacote::entradas(indice, pacote.len() as u64) {
        let e = entrada.map_err(|m| format!("o pacote do slot: {m}"))?;
        let bytes = usize::try_from(e.deslocamento)
            .ok()
            .zip(usize::try_from(e.tamanho).ok())
            .and_then(|(de, n)| pacote.get(de..de.checked_add(n)?))
            .ok_or("um arquivo do pacote do slot passa do fim dele")?;
        linhas.push_str(&format!("pacote {} {}\n", e.caminho, resumo(bytes)));
    }
    Ok(linhas)
}

/// O que entrou numa imagem de produção, para o `registro.txt`, depois do
/// cabeçalho: cada arquivo do pacote do slot `slot` — a imagem conferida,
/// lida dela, e não o que o `xtask` montaria agora ([`linhas_do_pacote`]) —
/// e cada arquivo da raiz, com o resumo; o registro de pessoas, só pelo
/// nome: o resumo dos verificadores não os protege de quem testa palpites.
fn o_que_entrou(slot: &[u8], arquivos: &[(String, Vec<u8>)]) -> Result<String, String> {
    let mut linhas = linhas_do_pacote(super::slots::pacote_da_imagem(slot)?)?;
    for (nome, bytes) in arquivos {
        if nome.starts_with("etc/duke/privado/") {
            linhas.push_str(&format!("{nome} (privado)\n"));
        } else {
            linhas.push_str(&format!("{nome} {}\n", resumo(bytes)));
        }
    }
    Ok(linhas)
}

/// Um texto que entra numa linha do `registro.txt` — o caminho da imagem
/// que o operador dá, e os nomes e a versão —: sem quebra de linha nem
/// outro controle — o `\r`, a U+0085 — e sem as separadoras de linha e de
/// parágrafo do Unicode, que forjariam linhas do registro antes das de
/// verdade, como um `pacote dados/tls/publicas.pem <sha256>` falso (a I2 do
/// adversário da rodada 14, no lote HIGIENE-2). E, desde o lote HIGIENE-3,
/// sem os caracteres de controle de direção do Unicode — as marcas (a
/// U+061C, a U+200E e a U+200F), os embutimentos e as sobreposições (da
/// U+202A à U+202E) e os isolados (da U+2066 à U+2069): não quebram a
/// linha, mas a mostram noutra ordem — o resumo da imagem, que fica na
/// linha `slot-a` depois do caminho, apareceria invertido na tela, o que a
/// sobreposição (a U+202E) faz, e uma marca sozinha não (o informativo do
/// adversário da rodada 15). O `campo` diz qual, na
/// recusa. O caminho é o único texto livre; os nomes — o da máquina e o de
/// quem assinou (`sigilo::registro::nome_valido`) — e a versão
/// (`atualizacao::manifesto::versao_valida`) já são de forma fechada, e se
/// conferem aqui também; os resumos e os números, não precisam.
fn numa_linha_do_registro(campo: &str, texto: &str) -> Result<(), String> {
    let de_direcao = |c: char| {
        matches!(
            c,
            '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        )
    };
    match texto
        .chars()
        .find(|&c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') || de_direcao(c))
    {
        None => Ok(()),
        Some(c) => Err(format!(
            "{campo} tem um caractere de controle, uma quebra de linha ou um caractere de direção \
             (`{}`): ele forjaria uma linha do registro.txt, ou a mostraria noutra ordem — dê ao \
             arquivo um nome sem ele",
            c.escape_unicode()
        )),
    }
}

/// `cargo xtask provisionar <diretório> --imagem <arquivo>`: o disco de
/// produção de `arch`, do material do operador, em `saida` (ou
/// `target/producao/<nome>-<arch>`): a raiz com `/etc/duke`, o iniciador na
/// ESP, e no slot A a imagem publicada por `cargo xtask publicar` —
/// conferida aqui como o kernel a confere, com o registro de atualização
/// do operador. O caminho da imagem, que entra no registro, sem controle
/// ([`numa_linha_do_registro`]), antes de qualquer outra coisa.
pub(crate) fn provisionar(
    arch: Arquitetura,
    release: bool,
    dir: &Path,
    saida: Option<&Path>,
    imagem_do_slot: &Path,
) -> Result<ExitCode, String> {
    numa_linha_do_registro("o caminho da imagem", &imagem_do_slot.to_string_lossy())?;
    let op = ler_o_operador(dir)?;
    let politica = conferir(&op)?;
    let bytes_do_slot =
        std::fs::read(imagem_do_slot).map_err(|e| format!("{}: {e}", imagem_do_slot.display()))?;
    let slot = super::slots::conferir_imagem(&bytes_do_slot, &op.atualizacao, arch)
        .map_err(|m| format!("a imagem {}: {m}", imagem_do_slot.display()))?;
    // Os outros textos do registro, cada um numa linha só, antes de criar
    // qualquer coisa.
    for (campo, texto) in [
        ("o nome da máquina", op.nome.as_str()),
        ("o nome de quem assinou a imagem", slot.chave.as_str()),
        ("a versão da imagem", slot.versao.as_str()),
    ] {
        numa_linha_do_registro(campo, texto)?;
    }
    let saida = saida.map(Path::to_path_buf).unwrap_or_else(|| {
        super::raiz_do_projeto()
            .join("target")
            .join("producao")
            .join(format!("{}-{}", op.nome, arch.nome()))
    });
    // Uma imagem nunca por cima de outra: o registro dela, e o id da marca
    // com que a máquina dela se apresenta, sumiriam.
    if saida.join("duke.img").exists() {
        return Err(format!(
            "{} já tem uma imagem: escolha outra saída, ou apague a anterior sabendo que o registro dela some junto",
            saida.display()
        ));
    }
    std::fs::create_dir_all(&saida)
        .map_err(|e| format!("não foi possível criar {}: {e}", saida.display()))?;
    let mut id = [0u8; 16];
    id.copy_from_slice(&aleatorios()?[..16]);
    let mut arquivos = arquivos_da_raiz(&op, &politica, id)?;
    // A plataforma aprovada (R13-I6, I6.2a): o Authenticode do iniciador que
    // vai para a ESP desta imagem, na configuração medida. É o resumo que o
    // firmware mede no PCR 4; o `.efi` é o de `montar_o_disco`, conferido
    // abaixo.
    let efi_a_instalar = super::build_do_iniciador(arch, release)?;
    let (arquivo_da_plataforma, authenticode) =
        super::plataforma::arquivo_do_iniciador(&efi_a_instalar)?;
    arquivos.push((
        super::plataforma::CAMINHO_NA_RAIZ.to_string(),
        arquivo_da_plataforma,
    ));
    // O que entrou, antes de montar o disco: um pacote que não se lesse
    // pararia tudo antes da imagem.
    let entrou = o_que_entrou(&bytes_do_slot, &arquivos)?;

    // A montagem leva os verificadores das senhas das pessoas — na árvore
    // da raiz e na imagem —: só o dono os lê, e eles somem também quando
    // algo falha no meio.
    let montagem = saida.join("montagem");
    so_do_dono(&montagem, true)?;
    let montada = (|| -> Result<PathBuf, String> {
        let imagem = montagem.join("duke.img");
        let efi = montar_o_disco(arch, release, &imagem, &arquivos, &bytes_do_slot)?;
        // O iniciador que entrou na ESP é o da plataforma gravada na raiz.
        let (_, instalado) = super::plataforma::arquivo_do_iniciador(&efi)?;
        if instalado != authenticode {
            return Err(format!(
                "o iniciador da ESP ({}) não é o da plataforma gravada ({}): ele mudou durante a montagem",
                sigilo::hex_de(&instalado),
                sigilo::hex_de(&authenticode)
            ));
        }
        std::fs::rename(&imagem, saida.join("duke.img"))
            .map_err(|e| format!("não foi possível mover a imagem: {e}"))?;
        Ok(efi)
    })();
    let _ = std::fs::remove_dir_all(&montagem);
    let efi = montada?;

    let mut registro = format!(
        "# A imagem de producao `{}`, para {}: o que entrou nela.\n\
         # A identidade do Duke nao entra: nasce no primeiro boot, selada no TPM, e a publica aparece no console (system.info, identity.key).\n\
         id {}\niniciador {}\niniciador-authenticode {}\n\
         slot-a {} {}\nmanifesto {}\nversao {}\ngeracao {}\nassinada-por {}\nkernel {} bytes\npacote {} bytes\n",
        op.nome,
        arch.nome(),
        sigilo::hex_de(&id),
        resumo(&std::fs::read(&efi).map_err(|e| e.to_string())?),
        sigilo::hex_de(&authenticode),
        imagem_do_slot.display(),
        resumo(&bytes_do_slot),
        sigilo::hex(&slot.resumo),
        slot.versao,
        slot.geracao,
        slot.chave,
        slot.kernel,
        slot.pacote,
    );
    registro.push_str(&entrou);
    std::fs::write(saida.join("registro.txt"), registro)
        .map_err(|e| format!("não foi possível gravar o registro: {e}"))?;
    println!(
        "[xtask] imagem de produção `{}` ({}) em {}\n\
         [xtask] no slot A: a versão {} (geração {}), assinada por `{}`\n\
         [xtask] o que entrou: {}\n\
         [xtask] o iniciador desta imagem tem o Authenticode {} (em /etc/duke/plataforma/iniciador): é o que o firmware mede no PCR 4\n\
         [xtask] a máquina precisa da partida medida em hardware (StartupLocality 3 ou 4), que o kernel confere no nascimento: confira-a antes de instalar com `cargo xtask plataforma avaliar --registro <binary_bios_measurements> --pcrs <tpm2_pcrread sha256:0,1,2,3,4,5,6,7>`, num sistema de diagnóstico bootado na máquina: a partida, os separadores, o PCR 7 e a reprodução falam da plataforma; o PCR 4 é o do iniciador do diagnóstico, e o desta imagem o kernel confere no nascimento\n\
         [xtask] a identidade do Duke nasce no primeiro boot, selada no TPM da máquina: leia a pública no console (system.info, identity.key) e a dê aos agentes, que a fixam\n\
         [xtask] a imagem leva os verificadores das senhas das pessoas: guarde-a só com o dono",
        op.nome,
        arch.nome(),
        saida.join("duke.img").display(),
        slot.versao,
        slot.geracao,
        slot.chave,
        saida.join("registro.txt").display(),
        sigilo::hex_de(&authenticode),
    );
    Ok(ExitCode::SUCCESS)
}

/// O disco de produção em `imagem`: a raiz com `arquivos`, só do dono; o
/// iniciador de `arch` na ESP; e `slot` — uma imagem de slot já conferida
/// — no slot A, com o controle apontando para ela e o B vazio. Devolve o
/// `.efi` do iniciador. É o que o `provisionar` grava e o que a bancada de
/// persistência boota.
pub(crate) fn montar_o_disco(
    arch: Arquitetura,
    release: bool,
    imagem: &Path,
    arquivos: &[(String, Vec<u8>)],
    slot: &[u8],
) -> Result<PathBuf, String> {
    let c = atualizacao::cabecalho::ler(slot).map_err(|m| format!("a imagem do slot: {m}"))?;
    super::montar_disco(imagem, arquivos, super::Extras::Nenhum)?;
    so_do_dono(imagem, false)?;
    let efi = super::build_do_iniciador(arch, release)?;
    super::instalar_so_o_iniciador(arch, imagem, &efi)?;
    super::slots::escrever_imagem_no_slot_a(
        imagem,
        slot,
        atualizacao::manifesto::resumo_do_manifesto(c.manifesto),
    )?;
    Ok(efi)
}

/// A feature do kernel das imagens de bancada (R13-I4, A2 (a) e A14): sem
/// efeito até a I4.3, que põe nela a precedência da chave em arquivo.
pub(crate) const FEATURE_DA_IMAGEM_DE_BANCADA: &str = "imagem-de-bancada";

/// As features do kernel de uma imagem publicada: nenhuma. A compilação de
/// produção é a que não tem `modo-teste` (a suíte, o `TPM2_PCR_Reset`, o
/// servidor de hora de teste), o `quedas` (o plano das quedas lido do disco)
/// nem a `imagem-de-bancada` (A14).
pub(crate) const FEATURES_DE_PRODUCAO: &[&str] = &[];

/// Confere que `features` é a compilação de produção: só as de
/// [`FEATURES_DE_PRODUCAO`]. Recusa toda outra, a da suíte, a das quedas e
/// a da bancada pelo nome; o `cargo xtask invariantes` confere que cada
/// feature do kernel é recusada aqui.
pub(crate) fn conferir_a_compilacao_de_producao(features: &[&str]) -> Result<(), String> {
    for f in features {
        if !FEATURES_DE_PRODUCAO.contains(f) {
            return Err(format!(
                "a feature `{f}` do kernel não vai a uma imagem publicada: só a compilação \
                 de produção se publica — sem `modo-teste`, sem `{}` e sem `{}`",
                super::persistencia::FEATURE_DE_QUEDAS,
                FEATURE_DA_IMAGEM_DE_BANCADA
            ));
        }
    }
    Ok(())
}

/// O kernel de uma imagem publicada, conferido antes e depois de compilar:
/// o único caminho do `publicar` até o compilador (o `cargo xtask
/// invariantes` confere). Antes, as features ([`conferir_a_compilacao_de_producao`])
/// e o config do cargo ([`conferir_o_config_de_producao`]); depois, o ELF
/// ([`conferir_os_simbolos_de_producao`]) — o artefato, e não só as
/// entradas, fecha de uma vez todo caminho por que o código de teste
/// entraria (o B1 do adversário do lote 1 da R13-I4).
pub(crate) fn compilar_o_kernel_de_producao(
    arch: Arquitetura,
    release: bool,
    features: &[&str],
    saida: &Path,
) -> Result<PathBuf, String> {
    conferir_a_compilacao_de_producao(features)?;
    conferir_o_config_de_producao(&super::raiz_do_projeto(), None)?;
    let elf = super::compilar_o_kernel(arch, release, features, Some(saida))?;
    conferir_os_simbolos_de_producao(&elf)?;
    Ok(elf)
}

/// O config do cargo como o cargo o lê em `kernel/` de `raiz` — os arquivos
/// de cima, o do `CARGO_HOME` (o de `cargo_home`, quando dado) e as
/// variáveis —, com os rustflags exatos da lista
/// (`config_do_kernel_fora`). A conferência do começo de todo comando
/// aceita um `--cfg` com qualquer valor; um `--cfg` com a feature das quedas no
/// config do usuário ligaria a feature que [`conferir_a_compilacao_de_producao`]
/// recusa pelo nome.
pub(crate) fn conferir_o_config_de_producao(
    raiz: &Path,
    cargo_home: Option<&Path>,
) -> Result<(), String> {
    let fora = super::config_do_kernel_fora_com(raiz, cargo_home);
    if fora.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "a compilação de produção não se faz com este config do cargo: {}",
            fora.join("; ")
        ))
    }
}

/// Os símbolos que só a compilação de teste tem: a suíte, o plano das
/// quedas, o reinício de PCR da âncora e a troca da instantânea da
/// configuração. Um deles num kernel de produção é código de teste que
/// entrou por fora das features — um rustflag, um config, um manifesto.
pub(crate) const SIMBOLOS_DE_TESTE: [&str; 4] = [
    "duke::testes::",
    "duke::quedas::",
    "reiniciar_pcr",
    "trocar_de_teste",
];

/// Os símbolos de [`SIMBOLOS_DE_TESTE`] em `tabela`, a saída do `llvm-nm
/// --demangle`: cada linha com um deles, até cinco, e quantas são.
pub(crate) fn simbolos_de_teste_em(tabela: &str) -> (Vec<String>, usize) {
    let mut achados = Vec::new();
    let mut total = 0usize;
    for linha in tabela.lines() {
        if SIMBOLOS_DE_TESTE.iter().any(|s| linha.contains(s)) {
            total += 1;
            if achados.len() < 5 {
                achados.push(linha.trim().to_string());
            }
        }
    }
    (achados, total)
}

/// Confere o ELF do kernel de produção: nenhum de [`SIMBOLOS_DE_TESTE`]. A
/// tabela sai do `llvm-nm --demangle`, antes de o `publicar` tirar os
/// símbolos da imagem.
pub(crate) fn conferir_os_simbolos_de_producao(elf: &Path) -> Result<(), String> {
    let nm = super::ferramenta_llvm("llvm-nm")?;
    let saida = std::process::Command::new(&nm)
        .arg("--demangle")
        .arg(elf)
        .output()
        .map_err(|e| format!("não foi possível invocar o llvm-nm: {e}"))?;
    if !saida.status.success() {
        return Err(format!(
            "o llvm-nm falhou ao ler {}: {}",
            elf.display(),
            String::from_utf8_lossy(&saida.stderr)
        ));
    }
    let tabela = String::from_utf8_lossy(&saida.stdout);
    if tabela.lines().count() == 0 {
        return Err(format!(
            "o llvm-nm não leu símbolo nenhum de {}: a conferência está cega",
            elf.display()
        ));
    }
    let (achados, total) = simbolos_de_teste_em(&tabela);
    if total > 0 {
        return Err(format!(
            "o kernel de produção em {} tem {total} símbolo(s) da compilação de teste — a \
             suíte, as quedas, o reinício de PCR ou a troca da instantânea —, que entraram \
             sem passar pelas features (um rustflag ou um config de fora). Os primeiros:\n  {}",
            elf.display(),
            achados.join("\n  ")
        ));
    }
    println!(
        "[xtask] o kernel de produção não tem símbolo da compilação de teste ({} símbolos lidos)",
        tabela.lines().count()
    );
    Ok(())
}

/// `cargo xtask publicar <chave> <versão> <geração>`: a imagem de slot de
/// uma versão do produto para `arch` — o kernel de produção, o pacote do
/// produto e o manifesto, assinado pela chave de atualização em `chave` —,
/// em `saida` (ou `target/atualizacao/<versão>-<arch>.slot`). É a mesma
/// imagem que o `provisionar` põe no slot A de uma máquina nova e que o
/// `operar --encenar` escreve no slot inativo de uma que já roda.
///
/// A imagem não tem segredo: o manifesto diz o que ela é, e a assinatura,
/// quem a publicou. Quem a instala é o quórum da máquina.
///
/// O kernel vai para a imagem sem a tabela de símbolos — ver
/// `kernel_do_slot` —, e o ELF inteiro dele fica ao lado dela
/// ([`elf_da_versao`]): o do `target/producao-kernel` é sobrescrito no
/// `publicar` seguinte, e é deste que o `cargo xtask simbolo --elf` traduz
/// os endereços de uma máquina nesta versão.
pub(crate) fn publicar(
    arch: Arquitetura,
    release: bool,
    chave: &Path,
    versao: &str,
    geracao: &str,
    saida: Option<&Path>,
) -> Result<ExitCode, String> {
    let privada = chave_de_atualizacao(chave)?;
    if !atualizacao::manifesto::versao_valida(versao) {
        return Err(format!(
            "`{versao}` não é uma versão: de 1 a 32 caracteres de [A-Za-z0-9._+-]"
        ));
    }
    let geracao: u64 = geracao
        .parse()
        .ok()
        .filter(|g| *g >= 1)
        .ok_or_else(|| format!("`{geracao}` não é uma geração: um inteiro de 1 em diante"))?;
    let alvo_do_kernel = super::raiz_do_projeto()
        .join("target")
        .join("producao-kernel");
    let elf = compilar_o_kernel_de_producao(arch, release, FEATURES_DE_PRODUCAO, &alvo_do_kernel)?;
    let kernel = std::fs::read(super::kernel_para_a_esp(&elf)?)
        .map_err(|e| format!("não foi possível ler o kernel: {e}"))?;
    // O teto do iniciador: acima dele a imagem não é montada — ver
    // `slots::imagem` —, e perto dele, um aviso.
    if let Some(aviso) = super::slots::conferir_o_teto(kernel.len() as u64)? {
        println!("[xtask] {aviso}");
    }
    let pacote = pacote_do_produto(arch)?;
    let imagem = super::slots::imagem(
        &super::slots::Pedido {
            arch,
            kernel: &kernel,
            pacote: &pacote,
            versao,
            geracao,
            estado: (
                super::slots::FORMATO_DO_ESTADO,
                super::slots::FORMATO_DO_ESTADO,
            ),
        },
        &privada,
    )?;
    let saida = saida.map(Path::to_path_buf).unwrap_or_else(|| {
        super::raiz_do_projeto()
            .join("target")
            .join("atualizacao")
            .join(format!("{versao}-{}.slot", arch.nome()))
    });
    if let Some(pai) = saida.parent() {
        std::fs::create_dir_all(pai)
            .map_err(|e| format!("não foi possível criar {}: {e}", pai.display()))?;
    }
    std::fs::write(&saida, &imagem.bytes)
        .map_err(|e| format!("não foi possível gravar {}: {e}", saida.display()))?;
    let simbolos = elf_da_versao(&saida);
    std::fs::copy(&elf, &simbolos)
        .map_err(|e| format!("não foi possível gravar {}: {e}", simbolos.display()))?;
    println!(
        "[xtask] a versão {versao} (geração {geracao}) para {} em {}: {} KiB — kernel de {} KiB, pacote de {} KiB\n\
         [xtask] o ELF inteiro deste kernel, para o `cargo xtask simbolo --elf`: {}\n\
         [xtask] o manifesto, que o quórum assina para instalar: {}\n{}",
        arch.nome(),
        saida.display(),
        imagem.bytes.len() / 1024,
        kernel.len() / 1024,
        pacote.len() / 1024,
        simbolos.display(),
        sigilo::hex(&imagem.resumo),
        String::from_utf8_lossy(&imagem.manifesto).trim_end()
    );
    Ok(ExitCode::SUCCESS)
}

/// Onde o `publicar` deixa o ELF inteiro do kernel da imagem `saida`: ao
/// lado dela, com a extensão trocada por `slot.elf` — `v2-x86_64.slot`
/// tem o seu em `v2-x86_64.slot.elf`. Nunca é a própria imagem, qualquer
/// que seja o nome dela.
fn elf_da_versao(saida: &Path) -> PathBuf {
    saida.with_extension("slot.elf")
}

/// A privada de uma chave de atualização: o arquivo de
/// `cargo xtask chave atualizacao`, com a semente Ed25519 em hexadecimal.
pub(crate) fn chave_de_atualizacao(arquivo: &Path) -> Result<[u8; 32], String> {
    let texto =
        std::fs::read_to_string(arquivo).map_err(|e| format!("{}: {e}", arquivo.display()))?;
    chave_de_atualizacao_de_texto(&texto).map_err(|e| format!("{}: {e}", arquivo.display()))
}

/// [`chave_de_atualizacao`], do conteúdo do arquivo.
pub(crate) fn chave_de_atualizacao_de_texto(texto: &str) -> Result<[u8; 32], String> {
    sigilo::de_hex(texto.trim()).ok_or_else(|| "não é uma chave de atualização".to_string())
}

/// Deixa `caminho` só para o dono — 0700 num diretório, que é criado se
/// não existe; 0600 num arquivo. É o que se faz com o que leva a privada do
/// Duke.
fn so_do_dono(caminho: &Path, diretorio: bool) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    if diretorio {
        std::fs::create_dir_all(caminho)
            .map_err(|e| format!("não foi possível criar {}: {e}", caminho.display()))?;
    }
    let modo = if diretorio { 0o700 } else { 0o600 };
    std::fs::set_permissions(caminho, std::fs::Permissions::from_mode(modo))
        .map_err(|e| format!("não foi possível proteger {}: {e}", caminho.display()))
}

/// Lê uma linha `prefixo <hex>` de um arquivo de chave de administrador.
fn campo_da_chave(texto: &str, prefixo: &str) -> Option<[u8; 32]> {
    texto
        .lines()
        .find_map(|l| l.trim().strip_prefix(prefixo))
        .and_then(|h| sigilo::de_hex(h.trim()))
}

/// A chave de um agente: um arquivo com a privada X25519 em hexadecimal.
pub(crate) fn chave_de_agente(arquivo: &Path) -> Result<[u8; 32], String> {
    let texto =
        std::fs::read_to_string(arquivo).map_err(|e| format!("{}: {e}", arquivo.display()))?;
    chave_de_agente_de_texto(&texto).map_err(|e| format!("{}: {e}", arquivo.display()))
}

/// [`chave_de_agente`], do conteúdo do arquivo.
pub(crate) fn chave_de_agente_de_texto(texto: &str) -> Result<[u8; 32], String> {
    sigilo::de_hex(texto.trim()).ok_or_else(|| "não é uma chave de agente".to_string())
}

/// As duas chaves de um administrador: a privada X25519 da credencial e a
/// Ed25519 com que ela assina um quórum.
pub(crate) fn chave_de_administrador(arquivo: &Path) -> Result<([u8; 32], [u8; 32]), String> {
    let texto =
        std::fs::read_to_string(arquivo).map_err(|e| format!("{}: {e}", arquivo.display()))?;
    chave_de_administrador_de_texto(&texto).map_err(|e| format!("{}: {e}", arquivo.display()))
}

/// [`chave_de_administrador`], do conteúdo do arquivo.
pub(crate) fn chave_de_administrador_de_texto(texto: &str) -> Result<([u8; 32], [u8; 32]), String> {
    match (
        campo_da_chave(texto, "credencial "),
        campo_da_chave(texto, "assinatura "),
    ) {
        (Some(c), Some(a)) => Ok((c, a)),
        _ => {
            Err("não é uma chave de administrador (`credencial <hex>` e `assinatura <hex>`)".into())
        }
    }
}

/// Uma chave nova de `tipo` — `agente`, `administrador`, `editor` ou
/// `atualizacao` —:
/// o conteúdo do arquivo da privada, e a linha do registro que a imagem
/// leva, com o nome do registro.
pub(crate) fn chave_nova(
    tipo: &str,
    nome: &str,
    papel: Option<&str>,
) -> Result<(String, String, &'static str), String> {
    if !sigilo::registro::nome_valido(nome)
        || papel.is_some_and(|p| !sigilo::registro::nome_valido(p))
    {
        return Err(format!(
            "`{nome}` ou o papel fora da regra (minúsculas, dígitos, `-`, `_`, `.`, até 32)"
        ));
    }
    // O registro de editores não aceita o nome que a auditoria dá à chave
    // que ele não tem: a linha não entraria na imagem. O de atualização, no
    // mesmo formato, não tem a reserva — o nome de uma chave de atualização
    // não vai à descrição de um programa.
    if tipo == "editor" && nome == sigilo::registro::EDITOR_DESCONHECIDO {
        return Err(format!(
            "`{nome}` é o nome reservado ao editor que o registro não tem"
        ));
    }
    Ok(match (tipo, papel) {
        ("agente", Some(papel)) => {
            let privada = aleatorios()?;
            (
                format!("{}\n", sigilo::hex(&privada)),
                sigilo::registro::linha(&sigilo::publica_de(&privada), nome, Some(papel)),
                AGENTES,
            )
        }
        ("administrador", Some(papel)) => {
            let (credencial, assinatura) = (aleatorios()?, aleatorios()?);
            (
                format!(
                    "credencial {}\nassinatura {}\n",
                    sigilo::hex(&credencial),
                    sigilo::hex(&assinatura)
                ),
                sigilo::registro::linha_de_administrador(
                    &sigilo::publica_de(&credencial),
                    nome,
                    papel,
                    &sigilo::quorum::publica_de_assinatura(&assinatura),
                ),
                ADMINISTRADORES,
            )
        }
        ("editor", None) => {
            let privada = aleatorios()?;
            (
                format!("{}\n", sigilo::hex(&privada)),
                sigilo::registro::linha_de_editor(
                    &sigilo::codigo::publica_do_editor(&privada),
                    nome,
                ),
                EDITORES,
            )
        }
        // A de atualização: assina o manifesto das imagens dos slots, no
        // formato do registro de editores. Não é uma credencial: não entra
        // em porta nenhuma, e não instala nada sozinha — quem instala é o
        // quórum `system.update`.
        ("atualizacao", None) => {
            let privada = aleatorios()?;
            (
                format!("{}\n", sigilo::hex(&privada)),
                sigilo::registro::linha_de_editor(
                    &atualizacao::manifesto::publica_de(&privada),
                    nome,
                ),
                ATUALIZACAO,
            )
        }
        _ => {
            return Err(
                "uso: cargo xtask chave agente|administrador <arquivo> <nome> <papel>, ou chave editor|atualizacao <arquivo> <nome>"
                    .into(),
            );
        }
    })
}

/// `cargo xtask chave <tipo> <arquivo> <nome> [papel]`: uma chave nova,
/// gravada só para o dono, e a linha do registro que a imagem leva.
pub(crate) fn gerar_chave(
    tipo: &str,
    arquivo: &Path,
    nome: &str,
    papel: Option<&str>,
) -> Result<ExitCode, String> {
    let (conteudo, linha, registro) = chave_nova(tipo, nome, papel)?;
    gravar_privada(arquivo, &conteudo)?;
    println!(
        "[xtask] a privada em {} (só o dono lê; ela não vai para a imagem)\n\
         [xtask] a linha para `{registro}` no diretório do operador:\n{}",
        arquivo.display(),
        linha.trim_end()
    );
    Ok(ExitCode::SUCCESS)
}

/// Grava uma privada em `arquivo`, só para o dono, e nunca por cima.
pub(crate) fn gravar_privada(arquivo: &Path, conteudo: &str) -> Result<(), String> {
    gravar_so_do_dono(arquivo, conteudo.as_bytes())
}

/// Grava `bytes` num `arquivo` novo, só para o dono — nunca por cima de
/// outro —, e descarrega: uma privada, ou uma cópia de segurança baixada.
fn gravar_so_do_dono(arquivo: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(arquivo)
        .map_err(|e| format!("não foi possível criar {}: {e}", arquivo.display()))?;
    f.write_all(bytes)
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("não foi possível escrever {}: {e}", arquivo.display()))
}

/// Quantos bytes cada `update.stage` leva: o maior anexo de um pedido,
/// que é múltiplo do setor.
pub(crate) const PEDACO_DA_ENCENACAO: usize = protocolo::usuario::nativo::MAIOR_ANEXO;
const _: () = assert!(PEDACO_DA_ENCENACAO.is_multiple_of(512));

/// Escreve a imagem de slot `bytes` no slot inativo, um `update.stage` por
/// pedaço, do começo ao fim, e devolve o `update.status` de depois. Nada
/// se instala aqui: a máquina guarda os bytes, e só o quórum
/// `system.update`, com o resumo do manifesto que a resposta diz, arma a
/// versão — conferindo o slot inteiro de novo.
pub(crate) fn encenar(agente: &mut super::AgenteNaPorta, bytes: &[u8]) -> Result<String, String> {
    let c = atualizacao::cabecalho::ler(bytes).map_err(|m| format!("a imagem: {m}"))?;
    let resumo = atualizacao::manifesto::resumo_do_manifesto(c.manifesto);
    for (i, pedaco) in bytes.chunks(PEDACO_DA_ENCENACAO).enumerate() {
        let de = i * PEDACO_DA_ENCENACAO;
        let r = agente.pedir_com_anexo("update.stage", &format!(r#"{{"offset":{de}}}"#), pedaco)?;
        if !r.contains(r#""written":"#) {
            return Err(format!(
                "o update.stage parou no byte {de} de {}\n  {r}",
                bytes.len()
            ));
        }
    }
    let status = agente.pedir("update.status", "{}")?;
    Ok(format!(
        "{status}\n# {} bytes no slot inativo; o manifesto, que o quorum system.update assina: {}",
        bytes.len(),
        sigilo::hex(&resumo)
    ))
}

/// O maior pedaço que se pede de uma cópia de segurança de uma vez: o
/// maior que uma resposta de `fs.backup` leva.
const PEDACO_DA_COPIA: usize = 48 * 1024;

/// O `path` dos parâmetros de um pedido.
fn caminho_dos(params: &str) -> Result<String, String> {
    protocolo::json::Json(params.as_bytes())
        .member("path")
        .and_then(|v| v.as_str())
        .map(String::from)
        .ok_or_else(|| format!("os parâmetros não dizem o `path`: {params}"))
}

/// A cópia de segurança de `caminho`, feita pela máquina num rascunho do
/// agente, baixada inteira em pedaços e então descartada lá: a cópia que
/// fica é a baixada — cifrada para aquela máquina, naquela instalação, e
/// que só ela abre. Devolve os bytes e a resposta do `fs.backup`.
pub(crate) fn copia_baixada(
    agente: &mut super::AgenteNaPorta,
    caminho: &str,
) -> Result<(Vec<u8>, String), String> {
    let feita = agente.pedir("fs.backup", &format!(r#"{{"path":"{caminho}"}}"#))?;
    if !feita.contains(r#""ok":true"#) {
        return Err(format!("a cópia de {caminho} foi recusada\n  {feita}"));
    }
    let numero = super::campo_simples(&feita, "copy")
        .ok_or_else(|| format!("a cópia não diz o número\n  {feita}"))?;
    let tamanho: usize = super::campo_simples(&feita, "size")
        .and_then(|t| t.parse().ok())
        .ok_or_else(|| format!("a cópia não diz o tamanho\n  {feita}"))?;
    let mut bytes = Vec::with_capacity(tamanho);
    while bytes.len() < tamanho {
        let r = agente.pedir(
            "fs.backup",
            &format!(
                r#"{{"path":"{caminho}","copy":{numero},"offset":{},"max":{PEDACO_DA_COPIA}}}"#,
                bytes.len()
            ),
        )?;
        let pedaco = super::campo_simples(&r, "content")
            .and_then(|t| super::copia::de_base64(&t))
            .filter(|p| !p.is_empty())
            .ok_or_else(|| format!("a cópia parou no byte {} de {tamanho}\n  {r}", bytes.len()))?;
        bytes.extend_from_slice(&pedaco);
    }
    let r = agente.pedir(
        "fs.backup",
        &format!(r#"{{"path":"{caminho}","copy":{numero},"discard":true}}"#),
    )?;
    if !r.contains(r#""ok":true"#) {
        return Err(format!(
            "a cópia baixada não foi descartada da máquina\n  {r}"
        ));
    }
    Ok((bytes, feita))
}

/// Envia `bytes` — uma cópia de segurança — para um rascunho de `caminho`,
/// em pedaços do maior anexo. Devolve o número do rascunho.
pub(crate) fn copia_enviada(
    agente: &mut super::AgenteNaPorta,
    caminho: &str,
    bytes: &[u8],
) -> Result<String, String> {
    let mut rascunho: Option<String> = None;
    for (i, pedaco) in bytes.chunks(PEDACO_DA_ENCENACAO).enumerate() {
        let params = match &rascunho {
            Some(n) => format!(r#"{{"path":"{caminho}","draft":{n}}}"#),
            None => format!(r#"{{"path":"{caminho}"}}"#),
        };
        let r = agente.pedir_com_anexo("fs.draft", &params, pedaco)?;
        if !r.contains(r#""ok":true"#) {
            return Err(format!(
                "o envio da cópia parou no byte {} de {}\n  {r}",
                i * PEDACO_DA_ENCENACAO,
                bytes.len()
            ));
        }
        rascunho = super::campo_simples(&r, "draft");
    }
    rascunho.ok_or_else(|| "uma cópia vazia não se envia".into())
}

/// A restauração de `caminho` pela cópia `bytes`: enviada para um rascunho
/// do mesmo caminho e restaurada contra a versão `esperada` — a que quem
/// restaura viu, pelo `fs.stat`: 0 se não há nó lá. A resposta do
/// `fs.restore`, aceita ou recusada; o rascunho de uma recusa fica com o
/// prazo dos rascunhos.
pub(crate) fn copia_restaurada(
    agente: &mut super::AgenteNaPorta,
    caminho: &str,
    bytes: &[u8],
    esperada: u64,
) -> Result<String, String> {
    let rascunho = copia_enviada(agente, caminho, bytes)?;
    agente.pedir(
        "fs.restore",
        &format!(r#"{{"path":"{caminho}","draft":{rascunho},"expect_version":{esperada}}}"#),
    )
}

/// A imagem do `operar --imagem`, lida e conferida antes de o canal abrir:
/// o método tem de ser o `update.stage`, e o kernel que o manifesto diz não
/// pode passar do teto do iniciador. A máquina confere a assinatura, e o
/// quórum arma a versão, mas nenhum dos dois olha o teto: um kernel acima
/// dele seria escrito e armado, e o boot o recusaria — ver
/// `slots::conferir_o_teto_da_imagem`. Perto do teto, um aviso.
fn imagem_para_encenar(metodo: &str, imagem: &Path) -> Result<Vec<u8>, String> {
    if metodo != "update.stage" {
        return Err("--imagem é do update.stage: a imagem vai para o slot inativo".into());
    }
    let bytes = std::fs::read(imagem).map_err(|e| format!("{}: {e}", imagem.display()))?;
    if let Some(aviso) = super::slots::conferir_o_teto_da_imagem(&bytes)
        .map_err(|e| format!("{}: {e}", imagem.display()))?
    {
        println!("[xtask] {aviso}");
    }
    Ok(bytes)
}

/// O arquivo que um `operar` leva ou traz.
pub(crate) enum Arquivo<'a> {
    /// A imagem de uma versão, para o slot inativo (`update.stage`).
    Imagem(&'a Path),
    /// A cópia de segurança que sai (`fs.backup`).
    Copia(&'a Path),
    /// A cópia que volta (`fs.restore`).
    Restaurar(&'a Path),
    /// O `/etc/duke` novo, para encenar (`configuration.stage`) — ver
    /// [`super::configuracao::encenar`].
    Configuracao(&'a Path),
}

/// A pública do Duke de `texto`: o hexadecimal que a máquina mostra no
/// console no primeiro boot (`system.info`, `identity.key`), ou o caminho
/// de um arquivo com ele.
fn publica_do_duke(texto: &str) -> Result<[u8; 32], String> {
    sigilo::de_hex(texto.trim())
        .or_else(|| {
            std::fs::read_to_string(texto)
                .ok()
                .and_then(|t| sigilo::de_hex(t.trim()))
        })
        .ok_or_else(|| format!("`{texto}` não é a pública do Duke nem um arquivo com ela"))
}

/// `cargo xtask operar <endereço> <método> [parâmetros]`: um pedido a uma
/// máquina de verdade, pelo canal TCP, como o agente da chave `chave`, com
/// a pública do Duke fixada em `duke`. Com `admin`, o pedido vai como
/// operação administrativa: o desafio, a prova da credencial, e o
/// `admin.execute`. Com `assinaturas`, uma operação de quórum —
/// `admin.revoke` ou `system.update`. Com `arquivo`: a imagem inteira para
/// o `update.stage`, em pedaços — ver [`encenar`] —, conferida antes contra
/// o teto do iniciador pelo manifesto; a cópia de segurança
/// do `fs.backup`, baixada para o arquivo — ver [`copia_baixada`]; ou a do
/// arquivo, de volta pelo `fs.restore` — ver [`copia_restaurada`]. O
/// cliente não decide nada: quem pode é o gate, pelo papel da chave.
#[allow(clippy::too_many_arguments)]
pub(crate) fn operar(
    endereco: &str,
    metodo: &str,
    params: &str,
    chave: &Path,
    duke: &str,
    admin: Option<&Path>,
    assinaturas: &[PathBuf],
    arquivo: Option<Arquivo<'_>>,
) -> Result<ExitCode, String> {
    let chave = chave_de_agente(chave)?;
    let duke = publica_do_duke(duke)?;
    // A imagem é lida e conferida antes de o canal abrir.
    let imagem = match arquivo {
        Some(Arquivo::Imagem(caminho)) => Some(imagem_para_encenar(metodo, caminho)?),
        _ => None,
    };
    let mut agente = super::AgenteNaPorta::conectar_endereco(endereco, &chave, &duke)?;
    let resposta = if let Some(bytes) = imagem {
        encenar(&mut agente, &bytes)?
    } else if let Some(Arquivo::Copia(destino)) = arquivo {
        if metodo != "fs.backup" {
            return Err("--copia é do fs.backup: a cópia vai para o arquivo".into());
        }
        let caminho = caminho_dos(params)?;
        let (bytes, feita) = copia_baixada(&mut agente, &caminho)?;
        gravar_so_do_dono(destino, &bytes)?;
        format!(
            "{feita}\n# {} bytes em {}: cifrados para esta máquina, nesta instalação — só ela os abre",
            bytes.len(),
            destino.display()
        )
    } else if let Some(Arquivo::Configuracao(dir)) = arquivo {
        if metodo != "configuration.stage" {
            return Err("--configuracao é do configuration.stage: o /etc/duke novo vai para a memória da máquina".into());
        }
        let (c, feitos) = super::configuracao::encenar(&mut agente, dir)?;
        format!(
            "# encenados: {}\n# o C da configuração nova, que o quorum system.update assina:\n{{\"action\":\"configure\",\"configuration\":\"{}\"}}",
            if feitos.is_empty() {
                String::from("nada — a configuração nova é a de agora")
            } else {
                feitos.join(", ")
            },
            sigilo::hex(&c)
        )
    } else if let Some(Arquivo::Restaurar(origem)) = arquivo {
        if metodo != "fs.restore" {
            return Err("--restaurar é do fs.restore: a cópia vem do arquivo".into());
        }
        let caminho = caminho_dos(params)?;
        let esperada = protocolo::json::Json(params.as_bytes())
            .member("expect_version")
            .and_then(|v| v.as_u64())
            .ok_or("--restaurar pede `expect_version` nos parâmetros: a versão de `path` agora, que o fs.stat diz (0 se não existe)")?;
        let bytes = std::fs::read(origem).map_err(|e| format!("{}: {e}", origem.display()))?;
        copia_restaurada(&mut agente, &caminho, &bytes, esperada)?
    } else if !assinaturas.is_empty() {
        super::quorum_pelo_operador(&mut agente, metodo, params, assinaturas)?
    } else if let Some(admin) = admin {
        let (credencial, _) = chave_de_administrador(admin)?;
        let sessao = agente.pedir("agent.session", "{}")?;
        let sessao: u8 = super::campo_simples(&sessao, "session")
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| format!("operar: a sessão não diz o número\n  {sessao}"))?;
        let desafio = agente.pedir("admin.challenge", "{}")?;
        let pedido =
            super::pedido_administrativo_de(&credencial, sessao, &desafio, metodo, params, params)?;
        agente.pedir("admin.execute", &pedido)?
    } else {
        agente.pedir(metodo, params)?
    };
    println!("{resposta}");
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod testes {
    use super::*;
    use crate::temporario::Temporario;

    /// O `publicar` recusa a compilação da suíte, a das quedas e a da
    /// bancada, sozinhas ou junto de outra (R13-I4, I4.0, A14); a de
    /// produção, sem feature nenhuma, passa.
    #[test]
    fn o_publicar_recusa_as_compilacoes_de_teste_e_de_bancada() {
        assert_eq!(
            conferir_a_compilacao_de_producao(FEATURES_DE_PRODUCAO),
            Ok(())
        );
        assert_eq!(conferir_a_compilacao_de_producao(&[]), Ok(()));
        for f in [
            "modo-teste",
            super::super::persistencia::FEATURE_DE_QUEDAS,
            FEATURE_DA_IMAGEM_DE_BANCADA,
        ] {
            let e = conferir_a_compilacao_de_producao(&[f]).expect_err(f);
            assert!(e.contains(f), "{e}");
            assert!(conferir_a_compilacao_de_producao(&[f, f]).is_err(), "{f}");
        }
        assert!(
            conferir_a_compilacao_de_producao(&[
                super::super::persistencia::FEATURE_DE_QUEDAS,
                "modo-teste"
            ])
            .is_err()
        );
        // E uma que não existe também: a lista é a das aceitas, não a das
        // recusadas.
        assert!(conferir_a_compilacao_de_producao(&["outra"]).is_err());
        assert!(FEATURES_DE_PRODUCAO.is_empty());
    }

    /// O B1 do adversário do lote 1 da R13-I4: a compilação do kernel não
    /// herda os rustflags que o cargo lê do ambiente como config — o
    /// `CARGO_BUILD_RUSTFLAGS` e o `CARGO_TARGET_<alvo>_RUSTFLAGS` dos dois
    /// alvos do kernel, sempre; o de outro alvo, quando está no ambiente —,
    /// nem os do build do `xtask`. A parte da suíte só vai quando pedida.
    #[test]
    fn o_kernel_nao_herda_os_rustflags_do_ambiente() {
        let tiradas = super::super::variaveis_tiradas_do_kernel(&[
            "PATH".into(),
            "CARGO_TARGET_RISCV64GC_UNKNOWN_NONE_ELF_RUSTFLAGS".into(),
            "CARGO_TARGET_X86_64_UNKNOWN_NONE_LINKER".into(),
            "CARGO_TARGET_X86_64_UNKNOWN_NONE_RUSTFLAGS".into(),
        ]);
        for v in [
            "CARGO_ENCODED_RUSTFLAGS",
            "RUSTFLAGS",
            "CARGO_TARGET_DIR",
            "CARGO_BUILD_RUSTFLAGS",
            "CARGO_TARGET_X86_64_UNKNOWN_NONE_RUSTFLAGS",
            "CARGO_TARGET_AARCH64_UNKNOWN_NONE_SOFTFLOAT_RUSTFLAGS",
            "CARGO_TARGET_RISCV64GC_UNKNOWN_NONE_ELF_RUSTFLAGS",
        ] {
            assert_eq!(
                tiradas.iter().filter(|t| *t == v).count(),
                1,
                "{v}: {tiradas:?}"
            );
        }
        assert!(
            !tiradas
                .iter()
                .any(|t| t == "PATH" || t.ends_with("_LINKER")),
            "{tiradas:?}"
        );
        // E no comando de verdade, pelo `get_envs`: cada uma tirada (`None`).
        let mut cargo = std::process::Command::new("cargo");
        super::super::ambiente_do_kernel(&mut cargo, None);
        let ambiente: Vec<(String, Option<String>)> = cargo
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|v| v.to_string_lossy().into_owned()),
                )
            })
            .collect();
        for v in [
            "CARGO_BUILD_RUSTFLAGS",
            "CARGO_TARGET_X86_64_UNKNOWN_NONE_RUSTFLAGS",
            "CARGO_TARGET_AARCH64_UNKNOWN_NONE_SOFTFLOAT_RUSTFLAGS",
            "RUSTFLAGS",
            "CARGO_ENCODED_RUSTFLAGS",
            "CARGO_TARGET_DIR",
            crate::partes::DA_SUITE,
        ] {
            assert!(
                ambiente.contains(&(v.to_string(), None)),
                "{v} nao foi tirada: {ambiente:?}"
            );
        }
        assert!(
            !ambiente.iter().any(|(_, v)| v.is_some()),
            "sem parte, nada se poe: {ambiente:?}"
        );
    }

    /// A conferência do ELF de produção (o item (c) do B1 do adversário do
    /// lote 1 da R13-I4): cada símbolo de teste numa tabela do `llvm-nm
    /// --demangle` reprova, contado; a de um kernel sem eles passa.
    #[test]
    fn os_simbolos_de_teste_reprovam_o_kernel_de_producao() {
        let limpo = "ffffffff80001000 T duke::configuracao::medir\n\
                     ffffffff80002000 t duke::configuracao::tomar_segredo\n\
                     ffffffff80003000 t <ancora::Ancora>::ler_pcrs::<duke::tpm::Tis>\n";
        assert_eq!(simbolos_de_teste_em(limpo), (Vec::new(), 0));
        for simbolo in [
            "ffffffff80004000 t duke::testes::executar_todos",
            "ffffffff80004000 t duke::quedas::carregar::<duke::persistencia::Particao>",
            "ffffffff80004000 t <ancora::Ancora>::reiniciar_pcr::<duke::tpm::Tis>",
            "ffffffff80004000 t duke::configuracao::trocar_de_teste",
            "ffffffff80004000 t duke::armazem::trocar_de_teste",
        ] {
            let (achados, total) = simbolos_de_teste_em(&format!("{limpo}{simbolo}\n"));
            assert_eq!((achados.as_slice(), total), (&[simbolo.to_string()][..], 1));
        }
        let muitos: String = (0..9)
            .map(|i| format!("ffffffff8000{i}000 t duke::testes::caso_{i}\n"))
            .collect();
        let (achados, total) = simbolos_de_teste_em(&muitos);
        assert_eq!((achados.len(), total), (5, 9));
        assert_eq!(
            SIMBOLOS_DE_TESTE,
            [
                "duke::testes::",
                "duke::quedas::",
                "reiniciar_pcr",
                "trocar_de_teste"
            ]
        );
    }

    /// A conferência de um ELF de verdade, à mão: `DUKE_ELF_A_CONFERIR` com
    /// o caminho de um kernel e `DUKE_ELF_E_DE_TESTE` com `1` se ele é o da
    /// suíte (tem de reprovar) ou `0` se é o de produção (tem de passar).
    /// Ignorado na CI: pede um kernel compilado.
    #[test]
    #[ignore = "pede um ELF do kernel: DUKE_ELF_A_CONFERIR e DUKE_ELF_E_DE_TESTE"]
    fn a_conferencia_dos_simbolos_num_elf_de_verdade() {
        let elf = std::env::var("DUKE_ELF_A_CONFERIR").expect("DUKE_ELF_A_CONFERIR");
        let de_teste = std::env::var("DUKE_ELF_E_DE_TESTE").expect("DUKE_ELF_E_DE_TESTE") == "1";
        let r = conferir_os_simbolos_de_producao(Path::new(&elf));
        println!("{elf}: {r:?}");
        assert_eq!(r.is_err(), de_teste, "{r:?}");
    }

    /// O `operar --imagem` lê e confere a imagem antes de abrir o canal: o
    /// método tem de ser o `update.stage`, e o kernel do manifesto não pode
    /// passar do teto do iniciador — um byte acima é recusado, com o nome do
    /// arquivo; no teto exato passa; a imagem de uma bancada volta inteira.
    #[test]
    fn a_imagem_acima_do_teto_nao_vai_para_a_maquina() {
        use atualizacao::cabecalho;
        use atualizacao::manifesto::{self, Manifesto, Parte};
        let dir = Temporario::novo("producao-teto");
        let privada = [11u8; 32];
        let pacote = crate::slots::pacote_vazio();
        let de_fora = |kernel: u64| {
            let m = Manifesto {
                arquitetura: atualizacao::Arquitetura::X86_64,
                versao: "b1.2",
                geracao: 2,
                estado_minimo: 1,
                estado_maximo: 1,
                kernel: Parte {
                    tamanho: kernel,
                    resumo: [0; 32],
                },
                pacote: Parte {
                    tamanho: pacote.len() as u64,
                    resumo: atualizacao::resumo(&pacote),
                },
            }
            .escrever();
            let assinatura = manifesto::assinar(&m, &privada);
            cabecalho::montar(&m, &assinatura, &manifesto::publica_de(&privada)).unwrap()
        };
        let teto = cabecalho::MAIOR_KERNEL;
        let grande = dir.join("grande.slot");
        std::fs::write(&grande, de_fora(teto + 1)).unwrap();
        let r = imagem_para_encenar("update.stage", &grande);
        assert!(
            r.as_ref()
                .is_err_and(|e| e.contains("grande.slot") && e.contains("teto do iniciador")),
            "{:?}",
            r.as_ref().err()
        );
        let no_teto = dir.join("no-teto.slot");
        std::fs::write(&no_teto, de_fora(teto)).unwrap();
        assert!(imagem_para_encenar("update.stage", &no_teto).is_ok());

        let kernel = vec![0x90u8; 4096];
        let i = crate::slots::imagem(
            &crate::slots::Pedido {
                arch: crate::Arquitetura::X86_64,
                kernel: &kernel,
                pacote: &pacote,
                versao: "b1.2",
                geracao: 2,
                estado: (1, 1),
            },
            &privada,
        )
        .unwrap();
        let boa = dir.join("boa.slot");
        std::fs::write(&boa, &i.bytes).unwrap();
        assert_eq!(
            imagem_para_encenar("update.stage", &boa),
            Ok(i.bytes.clone())
        );
        let r = imagem_para_encenar("fs.backup", &boa);
        assert!(
            r.as_ref().is_err_and(|e| e.contains("é do update.stage")),
            "{:?}",
            r.as_ref().err()
        );

        // E pelo `operar` inteiro: a recusa vem antes do canal — o endereço
        // nem é um endereço, e o erro é o do teto, e não o da conexão.
        let chave = dir.join("agente");
        std::fs::write(&chave, "11".repeat(32)).unwrap();
        let r = operar(
            "sem-porta",
            "update.stage",
            "{}",
            &chave,
            &"22".repeat(32),
            None,
            &[],
            Some(Arquivo::Imagem(&grande)),
        );
        assert!(
            r.as_ref().is_err_and(|e| e.contains("teto do iniciador")),
            "{:?}",
            r.as_ref().err()
        );
    }

    /// O ELF inteiro de uma versão publicada fica ao lado da imagem, e
    /// nunca no lugar dela — nem quando a imagem já se chama `.elf` ou
    /// `.slot.elf`, nem quando não tem extensão.
    #[test]
    fn o_elf_da_versao_ao_lado_da_imagem() {
        for (imagem, elf) in [
            (
                "target/atualizacao/v2-x86_64.slot",
                "target/atualizacao/v2-x86_64.slot.elf",
            ),
            ("/srv/v2", "/srv/v2.slot.elf"),
            ("v2.elf", "v2.slot.elf"),
            ("v2.slot.elf", "v2.slot.slot.elf"),
        ] {
            let imagem = Path::new(imagem);
            assert_eq!(elf_da_versao(imagem), Path::new(elf));
            assert_ne!(elf_da_versao(imagem), imagem);
        }
    }

    #[test]
    fn a_rede_pelas_regras_do_kernel() {
        assert_eq!(
            conferir_a_rede("endereco 192.168.10.5/24\nroteador 192.168.10.1\ndns 9.9.9.9\n"),
            Ok(())
        );
        assert_eq!(conferir_a_rede(""), Err((0, "falta o endereco")));
        assert_eq!(
            conferir_a_rede("endereco 192.168.10.5"),
            Err((1, "falta o prefixo: a.b.c.d/p"))
        );
        assert_eq!(
            conferir_a_rede("endereco 192.168.10.5/31"),
            Err((1, "prefixo fora de 1 a 30"))
        );
        assert_eq!(
            conferir_a_rede("endereco 192.168.10.0/24"),
            Err((1, "endereco que nao e de uma maquina nesta sub-rede"))
        );
        assert_eq!(
            conferir_a_rede("endereco 192.168.10.5/24\nroteador 192.168.11.1"),
            Err((2, "o roteador nao e outra maquina da sub-rede do endereco"))
        );
        assert_eq!(
            conferir_a_rede(
                "endereco 192.168.10.5/24\ndns 1.1.1.1\ndns 2.2.2.2\ndns 3.3.3.3\ndns 4.4.4.4"
            ),
            Err((5, "servidores de DNS demais"))
        );
        assert_eq!(
            conferir_a_rede("endereco 10.0.0.2/8\nmtu 1500"),
            Err((2, "linha que nao e endereco, roteador nem dns"))
        );
    }

    #[test]
    fn os_programas_do_produto_existem() {
        let dir = super::super::raiz_do_projeto().join("programas/src/bin");
        for programa in PROGRAMAS_DO_PRODUTO {
            assert!(
                dir.join(format!("{programa}.rs")).is_file(),
                "o programa `{programa}` do produto nao esta em {}",
                dir.display()
            );
        }
    }

    /// Um diretório de operador válido, num diretório temporário próprio:
    /// a política de exemplo, três administradores, um agente e uma pessoa.
    /// `mudar` ajusta os arquivos antes da leitura.
    fn operador_de_teste(
        caso: &str,
        mudar: impl FnOnce(&Path),
    ) -> Result<politica::Politica, String> {
        operador_lido(caso, mudar).map(|(_, politica)| politica)
    }

    /// [`operador_de_teste`], com o material lido.
    fn operador_lido(
        caso: &str,
        mudar: impl FnOnce(&Path),
    ) -> Result<(Operador, politica::Politica), String> {
        let dir = Temporario::novo(&format!("operador-{caso}"));
        let exemplo = super::super::raiz_do_projeto().join("docs/exemplos/producao");
        for nome in [NOME, POLITICA, REDE] {
            std::fs::copy(exemplo.join(nome), dir.join(nome)).unwrap();
        }
        let mut administradores = String::new();
        for nome in ["adm-a", "adm-b", "adm-c"] {
            administradores.push_str(
                &chave_nova("administrador", nome, Some("administrador"))
                    .unwrap()
                    .1,
            );
        }
        std::fs::write(dir.join(ADMINISTRADORES), administradores).unwrap();
        std::fs::write(
            dir.join(AGENTES),
            chave_nova("agente", "operador-1", Some("operador"))
                .unwrap()
                .1,
        )
        .unwrap();
        std::fs::write(dir.join("senha-ana"), "uma senha comprida\n").unwrap();
        std::fs::write(dir.join(PESSOAS), "ana operador senha-ana\n").unwrap();
        std::fs::write(
            dir.join(ATUALIZACAO),
            chave_nova("atualizacao", "publicador-1", None).unwrap().1,
        )
        .unwrap();
        mudar(dir.caminho());
        ler_o_operador(&dir).and_then(|op| conferir(&op).map(|politica| (op, politica)))
    }

    /// A raiz de produção não leva chave do Duke nenhuma — ela nasce no
    /// primeiro boot, selada no TPM —, e o resto do `/etc/duke` continua.
    #[test]
    fn a_raiz_de_producao_nao_leva_a_chave_do_duke() {
        let (op, politica) = operador_lido("raiz", |_| {}).unwrap();
        let arquivos = arquivos_da_raiz(&op, &politica, [7; 16]).unwrap();
        let nomes: Vec<&str> = arquivos.iter().map(|(n, _)| n.as_str()).collect();
        assert!(
            !nomes.iter().any(|n| n.contains("privado/chave")),
            "{nomes:?}"
        );
        for esperado in [
            "etc/duke/imagem",
            "etc/duke/politica",
            "etc/duke/agentes",
            "etc/duke/administradores",
            "etc/duke/privado/pessoas",
            "etc/duke/atualizacao",
        ] {
            assert!(nomes.contains(&esperado), "falta {esperado}: {nomes:?}");
        }
    }

    #[test]
    fn o_material_do_operador_passa() {
        assert!(operador_de_teste("valido", |_| {}).is_ok());
    }

    /// O editor com o nome que a auditoria dá à chave fora do registro —
    /// `desconhecido` — é recusado: na chave nova, e no registro de
    /// editores do operador, antes de a imagem ser montada. Um editor de
    /// outro nome passa. A chave de atualização com esse nome, não: o
    /// registro dela não tem a reserva.
    #[test]
    fn o_editor_desconhecido_e_recusado() {
        let nome = sigilo::registro::EDITOR_DESCONHECIDO;
        let r = chave_nova("editor", nome, None);
        assert!(r.as_ref().is_err_and(|e| e.contains("reservado")), "{r:?}");
        let linha = sigilo::registro::linha_de_editor(
            &sigilo::codigo::publica_do_editor(&[0x41; 32]),
            nome,
        );
        let r = operador_de_teste("editor-desconhecido", |dir| {
            std::fs::write(dir.join(EDITORES), &linha).unwrap();
        });
        assert!(
            r.as_ref()
                .is_err_and(|e| e.contains(EDITORES) && e.contains("reservado")),
            "{r:?}"
        );
        let linha = chave_nova("editor", "fornecedor", None).unwrap().1;
        let r = operador_de_teste("editor-fornecedor", |dir| {
            std::fs::write(dir.join(EDITORES), &linha).unwrap();
        });
        assert!(r.is_ok(), "{r:?}");
    }

    /// O registro de atualização de uma máquina de antes da reserva do
    /// nome, com uma chave `desconhecido`: o material do operador passa, e
    /// a chave nova com esse nome também.
    #[test]
    fn a_chave_de_atualizacao_desconhecido_passa() {
        let nome = sigilo::registro::EDITOR_DESCONHECIDO;
        let (_, linha, _) = chave_nova("atualizacao", nome, None).unwrap();
        let mais = chave_nova("atualizacao", "publicador-2", None).unwrap().1;
        let r = operador_lido("atualizacao-desconhecido", |dir| {
            std::fs::write(dir.join(ATUALIZACAO), format!("{linha}{mais}")).unwrap();
        });
        let (op, _) = r.unwrap();
        let chaves = registro_de_atualizacao(&op.atualizacao).unwrap();
        let nomes: Vec<&str> = chaves.iter().map(|(_, n)| n.as_str()).collect();
        assert_eq!(nomes, [nome, "publicador-2"]);
    }

    #[test]
    fn uma_chave_da_bancada_recusa_a_imagem() {
        let bancada = super::super::chaves::Chaves::garantir().unwrap();
        let linha = sigilo::registro::linha(
            &sigilo::publica_de(&bancada.do_agente(4)),
            "parece-do-operador",
            Some("operador"),
        );
        let r = operador_de_teste("bancada", |dir| {
            let mut agentes = std::fs::read_to_string(dir.join(AGENTES)).unwrap();
            agentes.push_str(&linha);
            std::fs::write(dir.join(AGENTES), agentes).unwrap();
        });
        assert!(r.as_ref().is_err_and(|e| e.contains("da bancada")), "{r:?}");
    }

    #[test]
    fn a_politica_da_bancada_e_recusada() {
        let r = operador_de_teste("padrao", |dir| {
            std::fs::write(dir.join(POLITICA), politica::PADRAO).unwrap();
        });
        assert!(
            r.as_ref().is_err_and(|e| e.contains("política da bancada")),
            "{r:?}"
        );
    }

    #[test]
    fn o_quorum_que_nao_fecha_e_recusado() {
        let r = operador_de_teste("quorum", |dir| {
            let texto = std::fs::read_to_string(dir.join(ADMINISTRADORES)).unwrap();
            let dois: String = texto.lines().take(2).map(|l| format!("{l}\n")).collect();
            std::fs::write(dir.join(ADMINISTRADORES), dois).unwrap();
        });
        assert!(r.as_ref().is_err_and(|e| e.contains("quórum")), "{r:?}");
    }

    #[test]
    fn a_senha_curta_e_recusada() {
        let r = operador_de_teste("senha", |dir| {
            std::fs::write(dir.join("senha-ana"), "onze letras\n").unwrap();
        });
        assert!(
            r.as_ref().is_err_and(|e| e.contains("menos de 12")),
            "{r:?}"
        );
    }

    #[test]
    fn sem_chave_de_atualizacao_e_recusado() {
        let r = operador_de_teste("sem-atualizacao", |dir| {
            std::fs::write(dir.join(ATUALIZACAO), "# ninguem\n").unwrap();
        });
        assert!(
            r.as_ref().is_err_and(|e| e.contains("não tem chave")),
            "{r:?}"
        );
        let r = operador_de_teste("sem-arquivo-de-atualizacao", |dir| {
            std::fs::remove_file(dir.join(ATUALIZACAO)).unwrap();
        });
        assert!(r.as_ref().is_err_and(|e| e.contains(ATUALIZACAO)), "{r:?}");
    }

    #[test]
    fn a_chave_de_atualizacao_da_bancada_e_recusada() {
        let bancada = super::super::chaves::Chaves::garantir().unwrap();
        let linha = sigilo::registro::linha_de_editor(
            &atualizacao::manifesto::publica_de(&bancada.atualizacao),
            "parece-do-operador",
        );
        let r = operador_de_teste("atualizacao-da-bancada", |dir| {
            std::fs::write(dir.join(ATUALIZACAO), &linha).unwrap();
        });
        assert!(r.as_ref().is_err_and(|e| e.contains("da bancada")), "{r:?}");
    }

    #[test]
    fn sem_o_quorum_da_atualizacao_e_recusado() {
        let r = operador_de_teste("sem-quorum-de-atualizacao", |dir| {
            let politica = std::fs::read_to_string(dir.join(POLITICA)).unwrap();
            let sem: String = politica
                .lines()
                .filter(|l| !l.starts_with("quorum system.update"))
                .map(|l| format!("{l}\n"))
                .collect();
            std::fs::write(dir.join(POLITICA), sem).unwrap();
        });
        assert!(
            r.as_ref()
                .is_err_and(|e| e.contains("quorum system.update")),
            "{r:?}"
        );
        // E sem a permissão no papel de quem assina.
        let r = operador_de_teste("sem-permissao-de-atualizacao", |dir| {
            let politica = std::fs::read_to_string(dir.join(POLITICA)).unwrap();
            let sem: String = politica
                .lines()
                .map(|l| {
                    if l.starts_with("papel administrador ") {
                        format!("{}\n", l.replace(" system.update", ""))
                    } else {
                        format!("{l}\n")
                    }
                })
                .collect();
            std::fs::write(dir.join(POLITICA), sem).unwrap();
        });
        assert!(
            r.as_ref()
                .is_err_and(|e| e.contains("system.update no papel")),
            "{r:?}"
        );
    }

    #[test]
    fn a_chave_de_atualizacao_nova_assina_o_que_o_registro_confere() {
        let (privada, linha, registro) = chave_nova("atualizacao", "publicador-1", None).unwrap();
        assert_eq!(registro, ATUALIZACAO);
        let privada = chave_de_atualizacao_de_texto(&privada).unwrap();
        let chaves = registro_de_atualizacao(&linha).unwrap();
        assert_eq!(
            chaves,
            vec![(
                atualizacao::manifesto::publica_de(&privada),
                "publicador-1".to_string()
            )]
        );
        let kernel = b"\x7fELF um kernel de mentira".repeat(64);
        let pacote = atualizacao::pacote::montar(&[("programas/x86_64/livro", b"livro")]).unwrap();
        let i = super::super::slots::imagem(
            &super::super::slots::Pedido {
                arch: Arquitetura::X86_64,
                kernel: &kernel,
                pacote: &pacote,
                versao: "1.0",
                geracao: 1,
                estado: (1, 1),
            },
            &privada,
        )
        .unwrap();
        let c =
            super::super::slots::conferir_imagem(&i.bytes, &linha, Arquitetura::X86_64).unwrap();
        assert_eq!(
            (c.versao.as_str(), c.geracao, c.chave.as_str()),
            ("1.0", 1, "publicador-1")
        );
        // Outra arquitetura, outro registro, um byte trocado: recusadas.
        assert!(
            super::super::slots::conferir_imagem(&i.bytes, &linha, Arquitetura::Aarch64).is_err()
        );
        let (_, outra, _) = chave_nova("atualizacao", "outro", None).unwrap();
        assert!(
            super::super::slots::conferir_imagem(&i.bytes, &outra, Arquitetura::X86_64)
                .is_err_and(|e| e.contains("nao esta no registro"))
        );
        let mut estragada = i.bytes.clone();
        let k = atualizacao::cabecalho::KERNEL_EM as usize;
        estragada[k + 10] ^= 1;
        assert!(
            super::super::slots::conferir_imagem(&estragada, &linha, Arquitetura::X86_64)
                .is_err_and(|e| e.contains("kernel"))
        );
        // E a chave repetida no registro.
        assert!(registro_de_atualizacao(&format!("{linha}{linha}")).is_err());
    }

    #[test]
    fn o_que_leva_a_privada_e_so_do_dono() {
        use std::os::unix::fs::PermissionsExt;
        let dir = Temporario::novo("dono");
        let montagem = dir.join("montagem");
        so_do_dono(&montagem, true).unwrap();
        let imagem = montagem.join("duke.img");
        std::fs::write(&imagem, b"x").unwrap();
        so_do_dono(&imagem, false).unwrap();
        let modo = |c: &Path| std::fs::metadata(c).unwrap().permissions().mode() & 0o777;
        assert_eq!((modo(&montagem), modo(&imagem)), (0o700, 0o600));
    }

    #[test]
    fn a_copia_baixada_e_so_do_dono_e_nunca_por_cima() {
        use std::os::unix::fs::PermissionsExt;
        let dir = Temporario::novo("copia");
        let arquivo = dir.join("compartilhado.copia");
        gravar_so_do_dono(&arquivo, b"DUKECOP1").unwrap();
        let modo = std::fs::metadata(&arquivo).unwrap().permissions().mode() & 0o777;
        assert_eq!(modo, 0o600);
        // Uma segunda cópia no mesmo arquivo é recusada, e a primeira fica.
        assert!(gravar_so_do_dono(&arquivo, b"outra").is_err());
        assert_eq!(std::fs::read(&arquivo).unwrap(), b"DUKECOP1");
    }

    #[test]
    fn as_chaves_de_um_texto() {
        let a = [0xab; 32];
        let texto = format!(
            "{} agente-1 operador\nx ed25519:{} y\n",
            sigilo::hex(&a),
            sigilo::hex(&[0xcd; 32])
        );
        assert_eq!(chaves_no_texto(&texto), vec![a, [0xcd; 32]]);
    }

    /// As linhas do pacote no registro (a CERT-B7): uma por arquivo, na
    /// ordem do índice — e não na de quem montou —, com o caminho do pacote
    /// e o SHA-256 dos bytes dele; o pacote vazio, nenhuma; o pacote que não
    /// se lê, recusado.
    #[test]
    fn as_linhas_do_pacote_dizem_cada_arquivo() {
        let pacote = atualizacao::pacote::montar(&[
            ("programas/x86_64/livro", b"o livro"),
            ("dados/tls/publicas.pem", b"as raizes da imagem"),
            ("dados/icp/redes", b"rede mainnet"),
        ])
        .unwrap();
        assert_eq!(
            linhas_do_pacote(&pacote).unwrap(),
            "pacote dados/icp/redes bd3d331d4fc27471c2170457b77a20401292b9629f302a7b4103c1a08354b7b6\n\
             pacote dados/tls/publicas.pem b8459aec9e8488d82614e17857efa4b8d15f6ddb59bc5214280d8c804f099cfa\n\
             pacote programas/x86_64/livro 42cf66bf314b98911207d46c21df498d1a7793c99760f67bec1979086f9c7583\n"
        );
        assert_eq!(linhas_do_pacote(&crate::slots::pacote_vazio()).unwrap(), "");
        assert!(linhas_do_pacote(&pacote[..pacote.len() - 1]).is_err());
        assert!(linhas_do_pacote(b"nao e um pacote").is_err());
    }

    /// O registro diz o pacote do slot que entrou, lido da imagem conferida:
    /// as âncoras TLS públicas — as de verdade, do `xtask` — e os programas,
    /// antes dos arquivos da raiz, e o registro de pessoas só pelo nome.
    #[test]
    fn o_registro_diz_o_pacote_do_slot() {
        let publicas = crate::tls::publicas().unwrap();
        let pacote = atualizacao::pacote::montar(&[
            (crate::tls::PUBLICAS_NA_IMAGEM, &publicas),
            ("programas/x86_64/livro", b"o livro"),
        ])
        .unwrap();
        let kernel = b"\x7fELF um kernel de mentira".repeat(64);
        let i = crate::slots::imagem(
            &crate::slots::Pedido {
                arch: Arquitetura::X86_64,
                kernel: &kernel,
                pacote: &pacote,
                versao: "1.0",
                geracao: 1,
                estado: (1, 1),
            },
            &[11u8; 32],
        )
        .unwrap();
        assert_eq!(
            crate::slots::pacote_da_imagem(&i.bytes).unwrap(),
            &pacote[..]
        );
        let arquivos = vec![
            ("etc/duke/imagem".to_string(), b"a marca".to_vec()),
            (
                "etc/duke/privado/pessoas".to_string(),
                b"os verificadores".to_vec(),
            ),
        ];
        let entrou = o_que_entrou(&i.bytes, &arquivos).unwrap();
        let publicas_no_registro = format!("pacote dados/tls/publicas.pem {}\n", resumo(&publicas));
        assert_eq!(
            entrou,
            format!(
                "{publicas_no_registro}\
                 pacote programas/x86_64/livro 42cf66bf314b98911207d46c21df498d1a7793c99760f67bec1979086f9c7583\n\
                 etc/duke/imagem {}\n\
                 etc/duke/privado/pessoas (privado)\n",
                resumo(b"a marca")
            )
        );
        // O slot que não é uma imagem não tem pacote.
        assert!(o_que_entrou(b"nao e uma imagem", &arquivos).is_err());
    }

    /// O caminho da imagem que entra no `registro.txt` não forja uma linha
    /// (a I2 do adversário da rodada 14, no lote HIGIENE-2): com uma quebra
    /// de linha, um retorno, a U+0085, a separadora de linha ou de parágrafo
    /// do Unicode, um NUL, um ESC ou uma tabulação, recusado, com o campo; e,
    /// desde o lote HIGIENE-3, com um caractere de direção do Unicode — a
    /// sobreposição U+202E, o isolado U+2067, as marcas U+200F e U+061C —, que
    /// mostraria a linha noutra ordem; um caminho com espaço, acento e `..`, aceito. E pelo `provisionar`:
    /// o caminho que forjaria a linha das âncoras é recusado antes de ler o
    /// operador e a imagem — nenhum dos dois existe aqui —, e nada se cria.
    #[test]
    fn o_caminho_da_imagem_nao_forja_o_registro() {
        for mau in [
            "a\nb.img",
            "a\rb.img",
            "a\u{85}b.img",
            "a\u{2028}b.img",
            "a\u{2029}b.img",
            "a\u{0}b.img",
            "a\u{1b}[2Jb.img",
            "a\tb.img",
            "a\u{202e}gmi.b",
            "a\u{2067}b.img",
            "a\u{200f}b.img",
            "a\u{61c}b.img",
        ] {
            let e = numa_linha_do_registro("o caminho da imagem", mau).unwrap_err();
            assert!(
                e.starts_with("o caminho da imagem tem um caractere de controle"),
                "{mau:?}: {e}"
            );
        }
        for bom in [
            "duke-slot.img",
            "/home/joão/imagens/duke slot.img",
            "./x/../y.img",
        ] {
            assert_eq!(numa_linha_do_registro("o caminho da imagem", bom), Ok(()));
        }
        let dir = Temporario::novo("producao-registro");
        let forjado = dir.join("x.img\npacote dados/tls/publicas.pem 00");
        let saida = dir.join("saida");
        let e = provisionar(
            Arquitetura::X86_64,
            false,
            &dir.join("operador"),
            Some(&saida),
            &forjado,
        )
        .unwrap_err();
        assert!(
            e.starts_with("o caminho da imagem tem um caractere de controle"),
            "{e}"
        );
        assert!(!saida.exists());
    }
}
