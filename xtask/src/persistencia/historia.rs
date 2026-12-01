//! As medidas da P-HISTORIA: `cargo xtask historia`.
//!
//! Só mede. Não muda o formato do journal, a compactação, a reposição nem a
//! semântica da persistência: sobe a máquina como os cenários da bancada de
//! persistência, faz operações pela serial, corta a energia, e lê a partição
//! de estado no hospedeiro — com a chave do journal, a mesma que a bancada já
//! usa para conferir o disco.
//!
//! # As experiências
//!
//! `DUKE_HISTORIA` diz qual roda (uma por execução):
//!
//! - `crescimento`: para cada tipo de operação (`DUKE_HISTORIA_OPS`, separados
//!   por `,`; sem ele, todos) e cada tamanho (`DUKE_HISTORIA_N`, padrão
//!   `0,20,80`): faz `n` passos, corta a energia, lê quanto o journal ocupa e o
//!   que ele tem por tipo de registro e de entrada; liga de novo com a região
//!   encolhida só o bastante para o boot compactar, corta a energia, e lê a
//!   base — por tipo de entrada. A diferença entre dois tamanhos é o que cada
//!   passo acrescenta, e o que a compactação deixa para sempre.
//! - `desempenho`: com a operação `DUKE_HISTORIA_OP` (padrão `politica.assign`),
//!   para cada `n`: o boot que repõe o journal inteiro, o boot que compacta, e
//!   o boot que repõe a base — o tempo de cada um, o pico do heap, e as linhas
//!   do log do boot com o `uptime_ms` delas.
//! - `capacidade`: com regiões de `DUKE_HISTORIA_REGIAO` setores e a operação
//!   `DUKE_HISTORIA_OP`, faz operações até uma falhar, e diz o que a Pessoa vê
//!   e o que o boot seguinte faz.
//! - `ciclos`: com regiões de `DUKE_HISTORIA_REGIAO` setores, a base crescendo
//!   até passar de três quartos da região sem encher: o coletor compacta de
//!   novo, e de novo? Quantas compactações em `DUKE_HISTORIA_ESPERA` segundos
//!   sem nenhuma operação.
//!
//! A saída é de linhas `[historia] chave=valor ...`, fáceis de ler por
//! script.

use std::collections::BTreeMap;

use super::*;

/// Os tipos de registro do journal, e as entradas dentro deles, de um lado
/// do disco: quantos, e quantos bytes.
#[derive(Default, Clone)]
struct Contagem {
    /// Por tipo de registro: quantos, bytes de conteúdo, setores.
    registros: BTreeMap<u16, (u64, u64, u64)>,
    /// Por tipo de entrada: quantas, bytes (com os dois do tamanho de cada
    /// entrada).
    entradas: BTreeMap<u16, (u64, u64)>,
}

impl Contagem {
    fn registro(&mut self, r: &diario::Registro) {
        // O mesmo cálculo do `diario`: cabeçalho, prefixo cifrado, conteúdo e
        // etiqueta, em setores inteiros.
        let setores = (64 + 26 + r.conteudo.len() + 16).div_ceil(512) as u64;
        let e = self.registros.entry(r.tipo).or_default();
        e.0 += 1;
        e.1 += r.conteudo.len() as u64;
        e.2 += setores;
        use diario::estado::tipo;
        if matches!(r.tipo, tipo::ABERTURA | tipo::BOOT | tipo::BASE_FIM) {
            return;
        }
        for entrada in diario::estado::ler_campos(&r.conteudo).unwrap_or_default() {
            let t = diario::estado::ler_campos(entrada)
                .ok()
                .and_then(|c| c.first().copied().and_then(|t| <[u8; 2]>::try_from(t).ok()))
                .map_or(0xFFFF, u16::from_le_bytes);
            let e = self.entradas.entry(t).or_default();
            e.0 += 1;
            e.1 += entrada.len() as u64 + 2;
        }
    }

    fn setores(&self) -> u64 {
        self.registros.values().map(|v| v.2).sum()
    }

    /// Uma linha por tipo: `r<tipo>=n/bytes/setores` e `e<tipo>=n/bytes`.
    fn linha(&self) -> String {
        let mut s = String::new();
        for (t, (n, b, st)) in &self.registros {
            s += &format!(" r{t}={n}/{b}/{st}");
        }
        for (t, (n, b)) in &self.entradas {
            s += &format!(" e{t}={n}/{b}");
        }
        s
    }

    fn bytes_da_entrada(&self, t: u16) -> u64 {
        self.entradas.get(&t).map_or(0, |v| v.1)
    }
}

/// As duas regiões da partição de estado, contadas, e qual é a do journal.
struct Disco {
    contagens: [Contagem; 2],
    percorridas: [diario::Percorrido; 2],
    ativa: Option<usize>,
}

fn ler_o_disco(disco: &Path, duke: &[u8; 32]) -> Result<Disco, String> {
    let estado = ler_o_estado(disco)?;
    let chave = chave_do_journal(duke);
    let mut contagens = [Contagem::default(), Contagem::default()];
    let mut i = 0;
    let percorridas = diario::regioes(disco::ESTADO_SETORES, None).map(|(inicio, tamanho)| {
        let fim = ((inicio + tamanho) as usize * 512).min(estado.len());
        let mut meio = RegiaoNaMemoria {
            bytes: &estado[inicio as usize * 512..fim],
        };
        let c = &mut contagens[i];
        i += 1;
        diario::percorrer(&mut meio, &chave, |r| {
            c.registro(&r);
            Ok::<(), ()>(())
        })
        .unwrap_or_else(|_| diario::Percorrido::vazio())
    });
    let ativa = diario::escolher(&percorridas);
    Ok(Disco {
        contagens,
        percorridas,
        ativa,
    })
}

/// O que cada tipo de entrada é, para a tabela. Os de autoridade e de
/// decisão são a história; o anel da auditoria e o resto são limitados.
fn nome_da_entrada(t: u16) -> &'static str {
    match t {
        3 => "operacao(marcador)",
        10 => "agente_registrado",
        11 => "agente_revogado",
        12 => "papel_atribuido",
        13 => "politica",
        14 => "pessoa_registrada",
        15 => "pessoa_revogada",
        16 => "credencial_rotacionada",
        17 => "sessao_revogada",
        18 => "lapide",
        20 => "mensagem_criada",
        21 => "mensagem_estado",
        22 => "auditoria_evento",
        23 => "auditoria_lacuna",
        24 => "auditoria_compactada",
        25 => "auditoria_historica",
        26 => "mensagem_lapide",
        27 => "mensagens_proximo",
        32 => "armazem_confirmado",
        33 => "chave_criada",
        34 => "chave_morta",
        35 => "chave_selada",
        37 => "selagem_confirmada",
        40 => "atualizacao",
        41 => "atualizacao_estado",
        42 => "dispositivo_registrado",
        43 => "dispositivo_revogado",
        44 => "relacao_desfeita",
        _ => "outra",
    }
}

fn nome_do_registro(t: u16) -> &'static str {
    match t {
        1 => "abertura",
        2 => "boot",
        3 => "operacao",
        4 => "mensagens",
        5 => "auditoria",
        6 => "base",
        7 => "base_fim",
        8 => "armazem",
        9 => "selagem",
        _ => "outro",
    }
}

fn tabela(c: &Contagem) -> String {
    let mut s = String::new();
    for (t, (n, b, st)) in &c.registros {
        s += &format!(
            "      registro {:<10} n={n:<6} bytes={b:<9} setores={st}\n",
            nome_do_registro(*t)
        );
    }
    for (t, (n, b)) in &c.entradas {
        s += &format!(
            "      entrada  {:<24} n={n:<6} bytes={b}\n",
            nome_da_entrada(*t)
        );
    }
    s
}

/// Os tipos de entrada que são a história: o que não tem teto.
const HISTORIA: &[u16] = &[
    3, 10, 11, 12, 13, 14, 15, 16, 17, 18, 25, 33, 34, 35, 42, 43, 44,
];

// ---------------------------------------------------------------------------
// As operações
// ---------------------------------------------------------------------------

struct Ctx {
    /// A pessoa de que as operações precisam, e o agente fixo.
    pessoa: Option<String>,
    agente: Option<String>,
    /// A conexão do agente do operador, para o armazém.
    operador: Option<super::super::AgenteNaPorta>,
    arch: Arquitetura,
}

struct Op {
    nome: &'static str,
    /// Quantas operações do kernel cada passo faz.
    por_passo: u32,
    preparar: fn(&mut Ligada, &super::super::chaves::Chaves, &mut Ctx) -> Result<(), String>,
    passo: fn(&mut Ligada, &super::super::chaves::Chaves, &mut Ctx, u32) -> Result<(), String>,
}

fn nada(_: &mut Ligada, _: &super::super::chaves::Chaves, _: &mut Ctx) -> Result<(), String> {
    Ok(())
}

fn privada(i: u32, sal: u8) -> [u8; 32] {
    let mut k = [sal; 32];
    k[8..12].copy_from_slice(&i.to_le_bytes());
    k
}

fn exigir_executou(r: &str, o_que: &str) -> Result<(), String> {
    if executou(r) {
        Ok(())
    } else {
        Err(format!("{o_que} nao foi executado\n  {r}"))
    }
}

fn credencial(i: u32) -> String {
    let mut sal = [0x5Au8; 16];
    sal[..4].copy_from_slice(&i.to_le_bytes());
    let mut ver = [0xA5u8; 32];
    ver[..4].copy_from_slice(&i.to_le_bytes());
    format!(
        "argon2id:m=1024,t=2,p=1:{}:{}",
        sigilo::hex_de(&sal),
        sigilo::hex_de(&ver)
    )
}

fn preparar_agente(
    m: &mut Ligada,
    c: &super::super::chaves::Chaves,
    x: &mut Ctx,
) -> Result<(), String> {
    let r = administrar(
        m,
        &c.administrador,
        "agent.register",
        &registro_de_agente(&privada(0xFFFF, 0xC1), "hist-fixo", "observador"),
    )?;
    exigir_executou(&r, "o agente fixo")?;
    x.agente = Some("hist-fixo".into());
    Ok(())
}

fn preparar_pessoa(
    m: &mut Ligada,
    c: &super::super::chaves::Chaves,
    x: &mut Ctx,
) -> Result<(), String> {
    let r = administrar(
        m,
        &c.administrador,
        "person.register",
        &format!(
            r#"{{"name":"hist-fixa","role":"observador","credential":"{}"}}"#,
            credencial(0xFFFF)
        ),
    )?;
    exigir_executou(&r, "a pessoa fixa")?;
    x.pessoa = texto_do_resultado(&r, "person");
    if x.pessoa.is_none() {
        return Err(format!("a pessoa fixa nao tem identificador\n  {r}"));
    }
    Ok(())
}

fn passo_politica(
    m: &mut Ligada,
    c: &super::super::chaves::Chaves,
    _: &mut Ctx,
    i: u32,
) -> Result<(), String> {
    let linha = format!(r#"{{"line":"taxa observador {} 18"}}"#, 5 + i % 4);
    exigir_executou(
        &administrar(m, &c.administrador, "policy.write", &linha)?,
        "policy.write",
    )
}

fn passo_agente(
    m: &mut Ligada,
    c: &super::super::chaves::Chaves,
    _: &mut Ctx,
    i: u32,
) -> Result<(), String> {
    let k = privada(i, 0xB2);
    exigir_executou(
        &administrar(
            m,
            &c.administrador,
            "agent.register",
            &registro_de_agente(&k, &format!("h{i}"), "observador"),
        )?,
        "agent.register",
    )?;
    exigir_executou(
        &administrar(
            m,
            &c.administrador,
            "agent.revoke",
            &format!(r#"{{"key":"{}"}}"#, sigilo::hex(&sigilo::publica_de(&k))),
        )?,
        "agent.revoke",
    )
}

fn passo_assign(
    m: &mut Ligada,
    c: &super::super::chaves::Chaves,
    x: &mut Ctx,
    i: u32,
) -> Result<(), String> {
    let papel = if i % 2 == 0 { "operador" } else { "observador" };
    let alvo = x.agente.clone().ok_or("sem agente fixo")?;
    exigir_executou(
        &administrar(
            m,
            &c.administrador,
            "policy.assign",
            &format!(r#"{{"agent":"{alvo}","role":"{papel}"}}"#),
        )?,
        "policy.assign",
    )
}

fn passo_rotacao(
    m: &mut Ligada,
    c: &super::super::chaves::Chaves,
    x: &mut Ctx,
    i: u32,
) -> Result<(), String> {
    let p = x.pessoa.clone().ok_or("sem pessoa fixa")?;
    exigir_executou(
        &administrar(
            m,
            &c.administrador,
            "credential.rotate",
            &format!(r#"{{"person":"{p}","credential":"{}"}}"#, credencial(i)),
        )?,
        "credential.rotate",
    )
}

fn passo_pessoa(
    m: &mut Ligada,
    c: &super::super::chaves::Chaves,
    _: &mut Ctx,
    i: u32,
) -> Result<(), String> {
    let r = administrar(
        m,
        &c.administrador,
        "person.register",
        &format!(
            r#"{{"name":"p{i}","role":"observador","credential":"{}"}}"#,
            credencial(i)
        ),
    )?;
    exigir_executou(&r, "person.register")?;
    let id = texto_do_resultado(&r, "person").ok_or("sem identificador")?;
    exigir_executou(
        &administrar(
            m,
            &c.administrador,
            "person.revoke",
            &format!(r#"{{"person":"{id}"}}"#),
        )?,
        "person.revoke",
    )
}

fn passo_dispositivo(
    m: &mut Ligada,
    c: &super::super::chaves::Chaves,
    x: &mut Ctx,
    i: u32,
) -> Result<(), String> {
    let p = x.pessoa.clone().ok_or("sem pessoa fixa")?;
    let chave = sigilo::hex(&sigilo::publica_de(&privada(i, 0xD3)));
    exigir_executou(
        &administrar(
            m,
            &c.administrador,
            "device.register",
            &format!(r#"{{"key":"{chave}","name":"d{i}","person":"{p}","role":"observador"}}"#),
        )?,
        "device.register",
    )?;
    exigir_executou(
        &administrar(
            m,
            &c.administrador,
            "device.revoke",
            &format!(r#"{{"key":"{chave}"}}"#),
        )?,
        "device.revoke",
    )
}

fn passo_mensagem(
    m: &mut Ligada,
    _: &super::super::chaves::Chaves,
    _: &mut Ctx,
    i: u32,
) -> Result<(), String> {
    let r = m.pedir(
        "message.send",
        &format!(r#"{{"to":"serial","body":"hist {i}","nonce":{}}}"#, i + 1),
    )?;
    if r.contains(r#""durable":true"#) || r.contains(r#""ok":true"#) {
        Ok(())
    } else {
        Err(format!("message.send\n  {r}"))
    }
}

fn preparar_armazem(
    m: &mut Ligada,
    _: &super::super::chaves::Chaves,
    x: &mut Ctx,
) -> Result<(), String> {
    let _ = m;
    let mut a = super::super::AgenteNaPorta::conectar(x.arch, 2)?;
    let r = a.pedir("fs.stat", r#"{"path":"/armazem/compartilhado"}"#)?;
    if texto_do_resultado(&r, "version").as_deref().unwrap_or("0") == "0" {
        let r = a.pedir("fs.mkdir", r#"{"path":"/armazem/compartilhado"}"#)?;
        if !r.contains(r#""ok":true"#) {
            return Err(format!("o armazem compartilhado\n  {r}"));
        }
    }
    x.operador = Some(a);
    Ok(())
}

fn passo_armazem(
    _: &mut Ligada,
    _: &super::super::chaves::Chaves,
    x: &mut Ctx,
    i: u32,
) -> Result<(), String> {
    let a = x.operador.as_mut().ok_or("sem operador")?;
    let r = a.pedir(
        "fs.write",
        &format!(r#"{{"path":"/armazem/compartilhado/h{i}","content":"x","expect_version":0}}"#),
    )?;
    if r.contains(r#""ok":true"#) {
        Ok(())
    } else {
        Err(format!("fs.write\n  {r}"))
    }
}

fn preparar_chave(
    _: &mut Ligada,
    _: &super::super::chaves::Chaves,
    x: &mut Ctx,
) -> Result<(), String> {
    x.operador = Some(super::super::AgenteNaPorta::conectar(x.arch, 1)?);
    Ok(())
}

fn passo_chave(
    _: &mut Ligada,
    _: &super::super::chaves::Chaves,
    x: &mut Ctx,
    i: u32,
) -> Result<(), String> {
    let a = x.operador.as_mut().ok_or("sem agente")?;
    let r = a.pedir(
        "key.create",
        &format!(r#"{{"key":"chave:bancada-h{i}","domain":"ic-request"}}"#),
    )?;
    if !r.contains(r#""ok":true"#) {
        return Err(format!("key.create\n  {r}"));
    }
    let r = a.pedir("key.destroy", &format!(r#"{{"key":"chave:bancada-h{i}"}}"#))?;
    if !r.contains(r#""ok":true"#) {
        return Err(format!("key.destroy\n  {r}"));
    }
    Ok(())
}

fn passo_quorum(
    m: &mut Ligada,
    c: &super::super::chaves::Chaves,
    x: &mut Ctx,
    _: u32,
) -> Result<(), String> {
    let r = revogar(x.arch, m, c, 2, &[0, 1])?;
    exigir_executou(&r, "admin.revoke")
}

const OPS: &[Op] = &[
    Op {
        nome: "politica.write",
        por_passo: 1,
        preparar: nada,
        passo: passo_politica,
    },
    Op {
        nome: "agente.ciclo",
        por_passo: 2,
        preparar: nada,
        passo: passo_agente,
    },
    Op {
        nome: "politica.assign",
        por_passo: 1,
        preparar: preparar_agente,
        passo: passo_assign,
    },
    Op {
        nome: "credencial.rotate",
        por_passo: 1,
        preparar: preparar_pessoa,
        passo: passo_rotacao,
    },
    Op {
        nome: "pessoa.ciclo",
        por_passo: 2,
        preparar: nada,
        passo: passo_pessoa,
    },
    Op {
        nome: "dispositivo.ciclo",
        por_passo: 2,
        preparar: preparar_pessoa,
        passo: passo_dispositivo,
    },
    Op {
        nome: "armazem.commit",
        por_passo: 1,
        preparar: preparar_armazem,
        passo: passo_armazem,
    },
    Op {
        nome: "mensagem.send",
        por_passo: 1,
        preparar: nada,
        passo: passo_mensagem,
    },
    Op {
        nome: "chave.ciclo",
        por_passo: 2,
        preparar: preparar_chave,
        passo: passo_chave,
    },
    Op {
        nome: "admin.revoke",
        por_passo: 1,
        preparar: nada,
        passo: passo_quorum,
    },
];

fn op_de_nome(nome: &str) -> Result<&'static Op, String> {
    OPS.iter()
        .find(|o| o.nome == nome)
        .ok_or_else(|| format!("operacao desconhecida: {nome}"))
}

fn env_lista(nome: &str, padrao: &str) -> Vec<String> {
    std::env::var(nome)
        .unwrap_or_else(|_| padrao.into())
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn env_u64(nome: &str, padrao: u64) -> u64 {
    std::env::var(nome)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(padrao)
}

// ---------------------------------------------------------------------------
// O boot, e o que ele diz de si
// ---------------------------------------------------------------------------

struct DoBoot {
    /// Os milissegundos de relógio do hospedeiro, da chamada ao `subir` até a
    /// serial atender.
    parede_ms: u128,
    /// O que o kernel diz do boot (`uptime_ms`), no fim dele.
    uptime_ms: u64,
    pico_do_heap: u64,
    alocado: u64,
    p: Persistencia,
    /// As linhas do log: (uptime_ms, subsistema, começo da mensagem).
    log: Vec<(u64, String, String)>,
}

fn linhas_do_log(r: &str) -> Vec<(u64, String, String)> {
    let mut v = Vec::new();
    for pedaco in r.split(r#"{"seq":"#).skip(1) {
        let pedaco = format!(r#"{{"seq":{pedaco}"#);
        let campo = |n: &str| super::super::campo_simples(&pedaco, n).unwrap_or_default();
        v.push((
            campo("uptime_ms").parse().unwrap_or(0),
            campo("subsystem"),
            campo("message"),
        ));
    }
    v.sort_by_key(|l| l.0);
    v
}

fn do_boot(m: &mut Ligada, parede_ms: u128) -> Result<DoBoot, String> {
    let p = persistencia_de(m)?;
    let heap = m.pedir("heap.stats", "{}")?;
    let numero = |n: &str| {
        texto_do_resultado(&heap, n)
            .and_then(|v| v.parse().ok())
            .unwrap_or(0)
    };
    let up = m.pedir("system.uptime", "{}")?;
    let log = m.pedir("log.tail", r#"{"count":1024}"#)?;
    Ok(DoBoot {
        parede_ms,
        uptime_ms: texto_do_resultado(&up, "uptime_ms")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0),
        pico_do_heap: numero("peak_bytes"),
        alocado: numero("allocated_bytes"),
        p,
        log: linhas_do_log(&log),
    })
}

fn imprimir_o_boot(rotulo: &str, b: &DoBoot) {
    println!(
        "[historia] boot {rotulo}: parede_ms={} uptime_ms={} heap_pico={} heap_alocado={} estado={} usados={} setores={} compactacoes={} registros={} boots={}",
        b.parede_ms,
        b.uptime_ms,
        b.pico_do_heap,
        b.alocado,
        b.p.estado,
        b.p.usados,
        b.p.setores,
        b.p.compactacoes,
        b.p.registros,
        b.p.boots
    );
    // As linhas do journal e o entorno: a que vem antes da primeira e a que
    // vem depois da última.
    let primeira = b.log.iter().position(|l| l.1 == "persistencia");
    let ultima = b.log.iter().rposition(|l| l.1 == "persistencia");
    if let (Some(i), Some(j)) = (primeira, ultima) {
        let de = i.saturating_sub(2);
        let ate = (j + 3).min(b.log.len());
        for l in &b.log[de..ate] {
            println!("[historia]   log {} {} {}", l.0, l.1, l.2);
        }
    } else {
        println!("[historia]   log: nenhuma linha da persistencia");
    }
}

fn subir_medindo(
    arch: Arquitetura,
    artefato: &Artefato,
    rotulo: &str,
) -> Result<(Ligada, DoBoot), String> {
    let t = Instant::now();
    let mut m = Ligada::subir(arch, artefato, None)?;
    let parede = t.elapsed().as_millis();
    let b = do_boot(&mut m, parede)?;
    imprimir_o_boot(rotulo, &b);
    Ok((m, b))
}

// ---------------------------------------------------------------------------
// As experiências
// ---------------------------------------------------------------------------

fn contexto(arch: Arquitetura) -> Ctx {
    Ctx {
        pessoa: None,
        agente: None,
        operador: None,
        arch,
    }
}

/// Faz `n` passos de `op`, com o relatório do ritmo.
fn fazer(
    m: &mut Ligada,
    chaves: &super::super::chaves::Chaves,
    x: &mut Ctx,
    op: &Op,
    n: u32,
) -> Result<(), String> {
    let t = Instant::now();
    for i in 0..n {
        (op.passo)(m, chaves, x, i)?;
    }
    if n > 0 {
        let ms = t.elapsed().as_millis();
        println!(
            "[historia]   {} passos de {} em {} ms ({} ms por passo, {} operacoes do kernel por passo)",
            n,
            op.nome,
            ms,
            ms / u128::from(n),
            op.por_passo
        );
    }
    Ok(())
}

/// A maior região que ainda faz o boot compactar um journal de `usados`
/// setores: a compactação começa quando `usados * 4 >= setores * 3`, e a
/// base — que, num journal curto, é do tamanho dele — precisa de toda a
/// folga que sobrar.
fn limite_que_compacta(usados: u64) -> u64 {
    (usados * 4 / 3).max(usados + 1)
}

fn crescimento(arch: Arquitetura, artefato: &Artefato) -> Result<(), String> {
    let chaves = super::super::chaves::Chaves::garantir()?;
    let nomes = env_lista(
        "DUKE_HISTORIA_OPS",
        &OPS.iter().map(|o| o.nome).collect::<Vec<_>>().join(","),
    );
    let tamanhos: Vec<u32> = env_lista("DUKE_HISTORIA_N", "0,20,80")
        .iter()
        .filter_map(|s| s.parse().ok())
        .collect();
    for nome in &nomes {
        let op = op_de_nome(nome)?;
        for &n in &tamanhos {
            // Admin.revoke só tem duas credenciais para revogar.
            if op.nome == "admin.revoke" && n > 1 {
                continue;
            }
            println!("[historia] === crescimento op={} n={n}", op.nome);
            let resultado = (|| -> Result<(), String> {
                zerar_o_estado(arch)?;
                let disco = disco_de_testes()?;
                plano(
                    &disco,
                    Plano {
                        bandeiras: COLETOR_NAO_COMPACTA | BOOT_NAO_COMPACTA,
                        ..Plano::default()
                    },
                )?;
                let mut m = Ligada::subir(arch, artefato, None)?;
                let mut x = contexto(arch);
                let r = (|| -> Result<Persistencia, String> {
                    (op.preparar)(&mut m, &chaves, &mut x)?;
                    fazer(&mut m, &chaves, &mut x, op, n)?;
                    // Um instante para o coletor levar a auditoria ao journal.
                    std::thread::sleep(Duration::from_secs(5));
                    persistencia_de(&mut m)
                })();
                drop(x);
                m.cortar_a_energia()?;
                let p = r?;
                let antes = ler_o_disco(&disco, &chaves.duke)?;
                let a = antes.ativa.ok_or("o journal nao tem regiao inteira")?;
                println!(
                    "[historia] journal op={} n={n} operacoes={} usados={} setores_do_journal={} registros={} geracao={}{}",
                    op.nome,
                    n * op.por_passo,
                    p.usados,
                    antes.contagens[a].setores(),
                    p.registros + p.de_auditoria,
                    p.geracao,
                    antes.contagens[a].linha()
                );
                // A região encolhida para o boot compactar: passa de três quartos
                // com folga para a base caber.
                let limite = limite_que_compacta(p.usados);
                plano(
                    &disco,
                    Plano {
                        limite: Some(limite),
                        bandeiras: COLETOR_NAO_COMPACTA,
                        ..Plano::default()
                    },
                )?;
                let (mut m, b) = subir_medindo(arch, artefato, "compactando")?;
                // Um instante: o boot grava o de boot depois da base.
                let depois = persistencia_de(&mut m);
                m.cortar_a_energia()?;
                depois?;
                let d = ler_o_disco(&disco, &chaves.duke)?;
                let a = d.ativa.ok_or("depois da compactacao, sem regiao inteira")?;
                let c = &d.contagens[a];
                let historia: u64 = HISTORIA.iter().map(|t| c.bytes_da_entrada(*t)).sum();
                println!(
                    "[historia] base op={} n={n} operacoes={} limite={limite} compactacoes={} usados={} base_setores={} historia_bytes={historia} anel_bytes={} partes={}{}",
                    op.nome,
                    n * op.por_passo,
                    b.p.compactacoes,
                    b.p.usados,
                    c.setores(),
                    c.bytes_da_entrada(22),
                    c.registros.get(&6).map_or(0, |v| v.0),
                    c.linha()
                );
                print!("{}", tabela(c));
                Ok(())
            })();
            if let Err(e) = resultado {
                println!("[historia] ERRO op={} n={n}: {e}", op.nome);
            }
        }
    }
    Ok(())
}

fn desempenho(arch: Arquitetura, artefato: &Artefato) -> Result<(), String> {
    let chaves = super::super::chaves::Chaves::garantir()?;
    let op = op_de_nome(&std::env::var("DUKE_HISTORIA_OP").unwrap_or("politica.assign".into()))?;
    let tamanhos: Vec<u32> = env_lista("DUKE_HISTORIA_N", "100,400,1600")
        .iter()
        .filter_map(|s| s.parse().ok())
        .collect();
    for &n in &tamanhos {
        println!("[historia] === desempenho op={} n={n}", op.nome);
        zerar_o_estado(arch)?;
        let disco = disco_de_testes()?;
        plano(
            &disco,
            Plano {
                bandeiras: COLETOR_NAO_COMPACTA | BOOT_NAO_COMPACTA,
                ..Plano::default()
            },
        )?;
        let mut m = Ligada::subir(arch, artefato, None)?;
        let mut x = contexto(arch);
        let r = (|| -> Result<Persistencia, String> {
            (op.preparar)(&mut m, &chaves, &mut x)?;
            fazer(&mut m, &chaves, &mut x, op, n)?;
            std::thread::sleep(Duration::from_secs(5));
            persistencia_de(&mut m)
        })();
        drop(x);
        m.cortar_a_energia()?;
        let p = r?;
        println!(
            "[historia] journal n={n} usados={} setores={} registros={}",
            p.usados,
            p.setores,
            p.registros + p.de_auditoria
        );
        // 1. O boot que repõe o journal inteiro, sem compactar.
        let (m, b1) = subir_medindo(arch, artefato, "repoe_o_journal")?;
        m.cortar_a_energia()?;
        // 2. O boot que compacta.
        let limite = limite_que_compacta(p.usados);
        plano(
            &disco,
            Plano {
                limite: Some(limite),
                bandeiras: COLETOR_NAO_COMPACTA,
                ..Plano::default()
            },
        )?;
        let (m, b2) = subir_medindo(arch, artefato, "compacta")?;
        m.cortar_a_energia()?;
        // 3. O boot que repõe a base, sem compactar.
        plano(
            &disco,
            Plano {
                limite: Some(limite),
                bandeiras: COLETOR_NAO_COMPACTA | BOOT_NAO_COMPACTA,
                ..Plano::default()
            },
        )?;
        let (m, b3) = subir_medindo(arch, artefato, "repoe_a_base")?;
        m.cortar_a_energia()?;
        println!(
            "[historia] resumo n={n} journal_usados={} base_usados={} parede_ms: repoe_journal={} compacta={} repoe_base={}",
            b1.p.usados, b2.p.usados, b1.parede_ms, b2.parede_ms, b3.parede_ms
        );
    }
    Ok(())
}

fn capacidade(arch: Arquitetura, artefato: &Artefato) -> Result<(), String> {
    let chaves = super::super::chaves::Chaves::garantir()?;
    let op = op_de_nome(&std::env::var("DUKE_HISTORIA_OP").unwrap_or("politica.assign".into()))?;
    let regiao = env_u64("DUKE_HISTORIA_REGIAO", 2048);
    let maximo = env_u64("DUKE_HISTORIA_MAXIMO", 6000) as u32;
    println!(
        "[historia] === capacidade op={} regiao={regiao} setores ({} KiB)",
        op.nome,
        regiao / 2
    );
    zerar_o_estado(arch)?;
    let disco = disco_de_testes()?;
    plano(
        &disco,
        Plano {
            limite: Some(regiao),
            ..Plano::default()
        },
    )?;
    let mut m = Ligada::subir(arch, artefato, None)?;
    let mut x = contexto(arch);
    // Uma operação que espera a compactação leva mais que os 15 s de sempre.
    m.esperar_respostas_por(Duration::from_secs(300))?;
    (op.preparar)(&mut m, &chaves, &mut x)?;
    let t = Instant::now();
    let mut ultima = (0u64, 0u64);
    let mut falhou: Option<(u32, String)> = None;
    let teto = env_u64("DUKE_HISTORIA_TETO_S", 1800);
    for i in 0..maximo {
        if t.elapsed().as_secs() > teto {
            println!("[historia]   passo {i}: o teto de {teto} s da experiencia acabou");
            break;
        }
        let antes = Instant::now();
        let r = (op.passo)(&mut m, &chaves, &mut x, i);
        let ms = antes.elapsed().as_millis();
        if ms > 3000 {
            println!("[historia]   passo {i}: a operacao levou {ms} ms");
        }
        if let Err(e) = r {
            falhou = Some((i, e));
            break;
        }
        if i % 25 == 0 {
            let p = persistencia_de(&mut m)?;
            if p.compactacoes != ultima.0 {
                println!(
                    "[historia]   passo {i}: compactacao {} -> usados={} de {} (t={}s)",
                    p.compactacoes,
                    p.usados,
                    p.setores,
                    t.elapsed().as_secs()
                );
                ultima = (p.compactacoes, p.usados);
            }
            if p.estado != "available" {
                println!(
                    "[historia]   passo {i}: estado={} ({}) usados={} de {}",
                    p.estado, p.motivo, p.usados, p.setores
                );
                break;
            }
        }
    }
    let p = persistencia_de(&mut m)?;
    let depois = administrar(
        &mut m,
        &chaves.administrador,
        "agent.register",
        &registro_de_agente(&[0xE1; 32], "cap-depois", "observador"),
    );
    println!(
        "[historia] fim da fase 1: estado={} motivo={} usados={} de {} compactacoes={} registros={}",
        p.estado, p.motivo, p.usados, p.setores, p.compactacoes, p.registros
    );
    match &falhou {
        Some((i, e)) => println!("[historia] a operacao do passo {i} falhou: {e}"),
        None => println!("[historia] nenhuma operacao falhou em {maximo} passos"),
    }
    println!(
        "[historia] uma operacao administrativa depois: {}",
        depois.unwrap_or_else(|e| format!("erro: {e}"))
    );
    drop(x);
    m.cortar_a_energia()?;
    // O boot seguinte: a mesma abertura, com as mesmas conferencias.
    let (mut m, b) = subir_medindo(arch, artefato, "seguinte")?;
    let r = administrar(
        &mut m,
        &chaves.administrador,
        "agent.register",
        &registro_de_agente(&[0xE2; 32], "cap-recuperada", "observador"),
    );
    println!(
        "[historia] depois do boot seguinte: estado={} motivo={}; uma operacao: {}",
        b.p.estado,
        b.p.motivo,
        r.unwrap_or_else(|e| format!("erro: {e}"))
    );
    m.cortar_a_energia()?;
    let d = ler_o_disco(&disco, &chaves.duke)?;
    for i in 0..2 {
        println!(
            "[historia] regiao {i}: registros={} setores_ocupados={} inteira={} ativa={}",
            d.percorridas[i].quantos,
            d.contagens[i].setores(),
            d.percorridas[i].inteiro(),
            d.ativa == Some(i)
        );
    }
    if let Some(a) = d.ativa {
        print!("{}", tabela(&d.contagens[a]));
    }
    Ok(())
}

fn ciclos(arch: Arquitetura, artefato: &Artefato) -> Result<(), String> {
    let chaves = super::super::chaves::Chaves::garantir()?;
    let op = op_de_nome(&std::env::var("DUKE_HISTORIA_OP").unwrap_or("politica.assign".into()))?;
    let regiao = env_u64("DUKE_HISTORIA_REGIAO", 2048);
    let espera = env_u64("DUKE_HISTORIA_ESPERA", 40);
    println!(
        "[historia] === ciclos op={} regiao={regiao} espera={espera}s",
        op.nome
    );
    // Primeiro: uma região grande, para ter a história; depois, o limite
    // encolhido a ponto de a base passar de três quartos e não passar da
    // região.
    zerar_o_estado(arch)?;
    let disco = disco_de_testes()?;
    plano(
        &disco,
        Plano {
            bandeiras: COLETOR_NAO_COMPACTA | BOOT_NAO_COMPACTA,
            ..Plano::default()
        },
    )?;
    let mut m = Ligada::subir(arch, artefato, None)?;
    let mut x = contexto(arch);
    let n = env_u64("DUKE_HISTORIA_N", 300) as u32;
    let r = (|| -> Result<(), String> {
        (op.preparar)(&mut m, &chaves, &mut x)?;
        fazer(&mut m, &chaves, &mut x, op, n)
    })();
    drop(x);
    m.cortar_a_energia()?;
    r?;
    // Compactar uma vez, para saber o tamanho da base: região = o que couber.
    let p0 = {
        let m = Ligada::subir(arch, artefato, None);
        let mut m = m?;
        let p = persistencia_de(&mut m);
        m.cortar_a_energia()?;
        p?
    };
    let limite = limite_que_compacta(p0.usados);
    plano(
        &disco,
        Plano {
            limite: Some(limite),
            bandeiras: COLETOR_NAO_COMPACTA,
            ..Plano::default()
        },
    )?;
    let (m, b) = subir_medindo(arch, artefato, "compacta_uma_vez")?;
    let base = b.p.usados;
    m.cortar_a_energia()?;
    // Agora a região é a menor em que a base cabe com folga mínima: o mesmo
    // journal, base ocupando mais de três quartos dela.
    let estreita = base + base / 8;
    println!(
        "[historia] base={base} setores; regiao estreita={estreita} (base/regiao={:.2})",
        base as f64 / estreita as f64
    );
    plano(
        &disco,
        Plano {
            limite: Some(estreita),
            ..Plano::default()
        },
    )?;
    let (mut m, b) = subir_medindo(arch, artefato, "com_o_coletor_solto")?;
    let c0 = b.p.compactacoes;
    let t = Instant::now();
    let mut ultimo = c0;
    while t.elapsed().as_secs() < espera {
        std::thread::sleep(Duration::from_secs(5));
        let p = persistencia_de(&mut m)?;
        println!(
            "[historia]   t={}s compactacoes={} usados={} de {} estado={} anchor={:?}",
            t.elapsed().as_secs(),
            p.compactacoes,
            p.usados,
            p.setores,
            p.estado,
            p.ancora
        );
        ultimo = p.compactacoes;
    }
    println!(
        "[historia] compactacoes em {espera} s sem nenhuma operacao: {} (de {c0} para {ultimo})",
        ultimo - c0
    );
    m.cortar_a_energia()?;
    Ok(())
}

/// `cargo xtask historia`: as medidas da P-HISTORIA. Ver o cabeçalho do
/// módulo.
pub(crate) fn historia(arch: Arquitetura, release: bool) -> Result<ExitCode, String> {
    let qual = std::env::var("DUKE_HISTORIA").unwrap_or_else(|_| "crescimento".into());
    let _ = SERIAL_DA_BANCADA
        .set(super::super::raiz_do_estado().join(format!("historia-{}.serial", arch.nome())));
    // O kernel com os pontos de queda: é ele que lê o tamanho das regiões e
    // as bandeiras do plano.
    let artefato = super::super::build_com(arch, release, &[FEATURE_DE_QUEDAS])?;
    println!(
        "[historia] experiencia={qual} arch={} release={release}",
        arch.nome()
    );
    let r = match qual.as_str() {
        "crescimento" => crescimento(arch, &artefato),
        "desempenho" => desempenho(arch, &artefato),
        "capacidade" => capacidade(arch, &artefato),
        "ciclos" => ciclos(arch, &artefato),
        outra => Err(format!("experiencia desconhecida: {outra}")),
    };
    let _ = zerar_o_estado(arch);
    match r {
        Ok(()) => Ok(ExitCode::SUCCESS),
        Err(e) => {
            println!("[historia] FALHOU: {e}");
            Ok(ExitCode::FAILURE)
        }
    }
}
