//! A configuração nova pelo quórum (R13-I4, I5.2: a (b1) da configuração e
//! a atualização conjunta): a vista da instantânea com o encenado — o `C_c`
//! pelos resumos, sem reler o disco —, a encenação e as recusas dela, a
//! conferência sobre o efetivo `f(M_a, C_c, J)` com a sobreposição do
//! journal, o `configure`, a confirmação e o cancelamento pelo quórum, o
//! pedido conjunto e o boot fora do conjunto vivo na dimensão da
//! configuração.
//!
//! A sobreposição do journal dos casos é a de teste
//! ([`crate::persistencia::trocar_a_sobreposicao_de_teste`]): o journal da
//! suíte tem o que os casos de antes gravaram, e cada caso diz o que o
//! journal cita. Um caso confere a de verdade — a gravação e o replay citam
//! a mesma coisa. A encenação e a conferência pedem o kernel de um slot (o
//! estado da atualização no journal, a chave que assinou o boot): fora de
//! um, os casos só conferem o que não depende disso.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use atualizacao::configuracao::Estado as DaEntrada;
use politica::Codigo;

use super::Resultado;
use crate::agent::json::Json;
use crate::configuracao::{self, Arquivo, Troca};
use crate::configuracao_nova;
use crate::persistencia::Sobreposicao;

/// O resumo de uns bytes, como a forma o guarda.
fn resumo(b: &[u8]) -> [u8; 32] {
    atualizacao::configuracao::resumo_do_arquivo(b)
}

/// Os bytes medidos de um arquivo que não é segredo, ou vazio.
pub(super) fn medidos(a: Arquivo) -> Vec<u8> {
    configuracao::bytes(a).unwrap_or_default()
}

/// Se o kernel veio de um slot: a encenação e a conferência pedem o estado
/// da atualização no journal e a chave que assinou o boot.
pub(super) fn de_um_slot() -> bool {
    crate::slots::arranque().is_some() && crate::slots::estado_do_journal().is_some()
}

/// Roda `f` com o encenado vazio antes e depois, e `j` no lugar da
/// sobreposição do journal (`None`: a de verdade).
pub(super) fn com_o_encenado(j: Option<Sobreposicao>, f: impl FnOnce() -> Resultado) -> Resultado {
    configuracao_nova::descartar();
    let antes = crate::persistencia::trocar_a_sobreposicao_de_teste(j);
    let r = f();
    crate::persistencia::trocar_a_sobreposicao_de_teste(antes);
    configuracao_nova::descartar();
    r
}

/// Encena `b` em `c` — ou a ausência, com `None` —, e o caso reprova se a
/// encenação recusa.
pub(super) fn encenar(c: &str, b: Option<&[u8]>) -> Resultado {
    configuracao_nova::encenar(c, b)
        .map(drop)
        .map_err(|(_, m)| {
            crate::log_error!("teste", "{}: {}", c, m);
            "a encenacao recusou"
        })
}

/// A conferência de agora passa.
fn passa(conjunto: bool, candidata: Option<[u8; 32]>) -> Result<[u8; 32], &'static str> {
    configuracao_nova::conferir_de_teste(conjunto, candidata).map_err(|(_, m)| {
        crate::log_error!("teste", "a conferencia recusou: {}", m);
        "a conferencia recusou uma configuracao que vigora"
    })
}

/// A conferência de agora recusa, com `trecho` no motivo.
pub(super) fn recusa(trecho: &str, conjunto: bool, candidata: Option<[u8; 32]>) -> Resultado {
    match configuracao_nova::conferir_de_teste(conjunto, candidata) {
        Err((_, m)) if m.contains(trecho) => Ok(()),
        outro => {
            crate::log_error!("teste", "esperado `{}`: {:?}", trecho, outro);
            Err("a conferencia nao recusou pelo motivo")
        }
    }
}

/// Uma sobreposição de teste: nada citado.
pub(super) fn nada() -> Sobreposicao {
    Sobreposicao::default()
}

/// Uma sobreposição de teste: `s` com `f` aplicada.
fn com(mut s: Sobreposicao, f: impl FnOnce(&mut Sobreposicao)) -> Sobreposicao {
    f(&mut s);
    s
}

/// Uma linha de agente nova, da pública da privada `[k; 32]`.
///
/// As sementes dos agentes destes casos são de `0xF0` a `0xFB`, que nenhum
/// outro caso usa: o journal da suíte é um só, e um agente que outro caso
/// registrou por ele fica citado para sempre — a conferência recusa mudar
/// a entrada dele. As de `0x61` a `0x64`, que estes casos usavam, são as
/// dos agentes de teste das portas (`chave_de_teste`), e a suíte inteira
/// recusava o `configure` com o agente de `0x62`, que um caso anterior
/// gravou no journal ([`configurar_com_o_agente`] o confere antes).
pub(super) fn agente(k: u8, nome: &str) -> String {
    sigilo::registro::linha(&sigilo::publica_de(&[k; 32]), nome, Some("observador"))
}

/// As entradas de um arquivo de chaves, como o boot as lê.
fn chaves(b: &[u8], administradores: bool) -> Vec<crate::identidade::EntradaDeChave> {
    crate::identidade::interpretar_chaves(core::str::from_utf8(b).unwrap_or(""), administradores)
        .entradas
}

/// Um administrador novo, das privadas `[k; 32]`, papel `administrador`:
/// a linha e a chave dele.
fn administrador(k: u8, nome: &str) -> (String, [u8; 32]) {
    let chave = sigilo::publica_de(&[k; 32]);
    (
        sigilo::registro::linha_de_administrador(
            &chave,
            nome,
            "administrador",
            &sigilo::quorum::publica_de_assinatura(&[k; 32]),
        ),
        chave,
    )
}

/// A vista da instantânea com o encenado (A6, A7): o `C` pelos resumos, sem
/// reler o disco. Sem trocas, o `C` medido; um arquivo novo, num diretório
/// novo, muda o `C` e é a troca; o ausente do que não existe e o arquivo
/// igual ao de agora não mudam nada; o ausente do que existe muda. Um
/// caminho que é diretório, ou abaixo de um arquivo, é recusado. Os
/// segredos já tomados entram pelo resumo: a instantânea relida do disco,
/// com eles, dá o mesmo `C` com o mesmo encenado. E uma entrada ilegível
/// fica dita na vista (o estado 2, A11).
pub fn a_vista_do_encenado_pelos_resumos() -> Resultado {
    let medida = configuracao::medida()
        .ok_or("sem a medida da configuracao")?
        .c;
    let vista = |t: &[Troca]| configuracao::vista_com(t).map_err(|_| "a vista recusou");
    let v = vista(&[])?;
    if v.c != medida || !v.trocadas.is_empty() || v.ilegivel.is_some() {
        return Err("sem trocas, a vista nao e a medida");
    }
    let novo = b"uma linha\n";
    let t = [Troca {
        caminho: "caso-i52/novo",
        arquivo: Some((novo.len() as u32, resumo(novo))),
    }];
    let v1 = vista(&t)?;
    if v1.c == medida
        || v1.trocadas.len() != 1
        || v1.trocadas[0].0 != "caso-i52/novo"
        || vista(&t)?.c != v1.c
    {
        return Err("o arquivo novo nao mudou a vista, ou nao e a troca");
    }
    let ausente = vista(&[Troca {
        caminho: "caso-i52/nao-existe",
        arquivo: None,
    }])?;
    let politica = medidos(Arquivo::Politica);
    let igual = vista(&[Troca {
        caminho: "politica",
        arquivo: Some((politica.len() as u32, resumo(&politica))),
    }])?;
    if ausente.c != medida
        || !ausente.trocadas.is_empty()
        || igual.c != medida
        || !igual.trocadas.is_empty()
    {
        return Err("o ausente do que nao existe, ou o igual ao de agora, mudou a vista");
    }
    let sem = vista(&[Troca {
        caminho: "politica",
        arquivo: None,
    }])?;
    if sem.c == medida || sem.trocadas.len() != 1 || sem.trocadas[0].1.is_some() {
        return Err("o ausente do que existe nao mudou a vista");
    }
    for ruim in ["privado", "politica/abaixo"] {
        if configuracao::vista_com(&[Troca {
            caminho: ruim,
            arquivo: Some((1, [0; 32])),
        }])
        .is_ok()
        {
            return Err("a vista aceitou um diretorio, ou um caminho abaixo de um arquivo");
        }
    }
    // A7: a instantânea relida do disco tem os segredos; a do boot, só os
    // resumos deles. O mesmo encenado dá o mesmo `C`.
    let (guardado, c_disco) = configuracao::trocar_de_teste();
    let relida = configuracao::vista_com(&t);
    configuracao::devolver_de_teste(guardado);
    if c_disco != medida || relida.map(|v| v.c) != Ok(v1.c) {
        return Err("o C da vista depende dos segredos ainda em memoria (A7)");
    }
    // O estado 2: uma entrada ilegível fica dita.
    let velho = configuracao::estado_de_teste("politica", DaEntrada::Ilegivel(7))
        .ok_or("a instantanea nao tem a politica")?;
    let ilegivel = configuracao::vista_com(&[]);
    configuracao::estado_de_teste("politica", velho);
    match ilegivel {
        Ok(v) if v.ilegivel.as_deref() == Some("politica") => Ok(()),
        _ => Err("a vista com a politica ilegivel nao diz o estado 2"),
    }
}

/// A encenação (`configuration.stage`): pelo Gate, com `system.update` —
/// o observador é recusado pela permissão; o sistema chega ao comando, que
/// recusa o pedido sem caminho pelo que ele é. Recusados pelo que são: um
/// caminho fora da forma, uma exceção da medida (`rede`, `imagem`), a chave
/// do Duke em arquivo (`privado/chave`) e todo caminho abaixo dela — que
/// faria de `privado/chave` um diretório, que a lista da instantânea traz, e
/// o boot decide a chave pela presença na lista (a revisão adversarial do
/// lote da troca) —; com uma versão nova armada, a encenação inteira. O
/// `clear` descarta.
pub fn a_encenacao_pelo_gate_e_as_recusas() -> Resultado {
    super::com_agentes_de_teste(|| {
        let (mut agente, mut sessao) = super::conectado(1)?;
        let nome = super::nome_de_teste(1);
        crate::identidade::atribuir(&nome, "observador").map_err(|_| "a atribuicao falhou")?;
        let r = super::pela_porta(
            &mut agente,
            &mut sessao,
            "configuration.stage",
            r#"{"path":"agentes","absent":true}"#,
        )?;
        if !super::recusado_com(&r, "DENY_PERMISSION") {
            crate::log_error!("teste", "{}", r);
            return Err("um papel sem system.update encenou a configuracao");
        }
        crate::identidade::atribuir(&nome, "sistema").map_err(|_| "a atribuicao falhou")?;
        let r = super::pela_porta(&mut agente, &mut sessao, "configuration.stage", "{}")?;
        if super::recusado_com(&r, "DENY_PERMISSION") || !r.contains("falta path") {
            crate::log_error!("teste", "{}", r);
            return Err("o sistema nao chegou ao configuration.stage");
        }
        Ok(())
    })?;
    com_o_encenado(Some(nada()), || {
        for (caminho, codigo) in [
            ("/politica", Codigo::InvalidArgument),
            ("a/../b", Codigo::InvalidArgument),
            ("rede", Codigo::InvalidArgument),
            ("imagem", Codigo::InvalidArgument),
            ("rede/outra", Codigo::InvalidArgument),
            ("privado/chave", Codigo::DenyPolicy),
            // Abaixo da chave em arquivo: o pedido conjunto aceita um
            // caminho sem leitor, e a raiz escrita teria o diretório
            // `privado/chave` — presente para o boot, que recusa a
            // identidade na compilação de produção.
            ("privado/chave/x", Codigo::DenyPolicy),
            ("privado/chave/a/b", Codigo::DenyPolicy),
        ] {
            match configuracao_nova::encenar(caminho, Some(b"x\n")) {
                Err((c, _)) if c == codigo => {}
                outro => {
                    crate::log_error!("teste", "{}: {:?}", caminho, outro);
                    return Err(
                        "um caminho que nao se encena foi aceito, ou recusado por outro motivo",
                    );
                }
            }
        }
        if !de_um_slot() {
            return Ok(());
        }
        encenar("caso-i52/a", Some(b"a\n"))?;
        let r = super::chamar("configuration.stage", r#"{"clear":true}"#)?;
        if !r.contains("descartado")
            || configuracao_nova::c_do_encenado_de_teste()
                != Ok(configuracao::medida().ok_or("sem medida")?.c)
        {
            crate::log_error!("teste", "{}", r);
            return Err("o clear nao descartou o encenado");
        }
        // Com uma versão nova armada, nada se encena.
        let e = crate::slots::estado_do_journal().ok_or("sem estado")?;
        let candidata =
            atualizacao::estado::Imagem::nova(e.inativo(), e.ativo.geracao + 1, [0xC5; 32], "2.0")
                .ok_or("a imagem do caso")?;
        let com_c = atualizacao::estado::Estado::novo(e.ativo, Some(candidata))
            .ok_or("o estado do caso")?;
        let antes = crate::slots::trocar_o_estado_de_teste(
            Some(com_c),
            crate::slots::configuracoes_do_journal(),
        );
        let armada = configuracao_nova::encenar("caso-i52/a", Some(b"a\n"));
        crate::slots::trocar_o_estado_de_teste(antes.0, antes.1);
        match armada {
            Err((Codigo::Conflict, m)) if m.contains("versao nova armada") => Ok(()),
            outro => {
                crate::log_error!("teste", "{:?}", outro);
                Err("com uma versao nova armada, a encenacao foi aceita")
            }
        }
    })
}

/// A conferência sobre o efetivo `f(M_a, C_c, J)` (o desenho, §1.5 e §3.2)
/// recusa, com o motivo, o que o journal desfaria e o que trancaria a
/// governança: a `politica` com uma `POLITICA` no journal (e, sem ela, a
/// mesma troca passa); a entrada de agente que o journal cita (e o agente
/// novo passa); a chave de administrador com lápide; a pessoa que o journal
/// cita; o cenário A da A5 — a política do journal com o N de agora, e o
/// grupo crescido —; a política que muda o N junto com o grupo, que só a
/// raiz deixaria passar; o estado 2; o caminho sem leitor fora do pedido
/// conjunto; o arquivo que não se interpreta inteiro; e o registro de
/// atualização sem a chave do `M_a` (A9).
pub fn a_conferencia_sobre_o_efetivo() -> Resultado {
    if !de_um_slot() {
        return Ok(());
    }
    let politica = medidos(Arquivo::Politica);
    let mut comentada = politica.clone();
    comentada.extend_from_slice(b"# um comentario do caso\n");
    let com_politica = com(nada(), |s| s.politica = Some(1));
    // A política com uma `POLITICA` no journal: a do arquivo não vigora.
    com_o_encenado(Some(com_politica.clone()), || {
        encenar("politica", Some(&comentada))?;
        recusa("a politica em vigor e a do journal", false, None)
    })?;
    com_o_encenado(Some(nada()), || {
        encenar("politica", Some(&comentada))?;
        passa(false, None).map(drop)
    })?;
    // Os agentes: tirar um que o journal cita, recusado; acrescentar um
    // novo, aceito.
    let agentes = medidos(Arquivo::Agentes);
    let primeiro = chaves(&agentes, false)
        .into_iter()
        .next()
        .ok_or("o arquivo de agentes da suite esta vazio")?;
    let sem_o_primeiro: String = core::str::from_utf8(&agentes)
        .unwrap_or("")
        .lines()
        .filter(|l| !l.contains(&sigilo::hex(&primeiro.0)))
        .map(|l| format!("{l}\n"))
        .collect();
    let cita_o_primeiro = com(nada(), |s| {
        s.chaves_de_agentes = alloc::vec![(primeiro.0, 1)]
    });
    com_o_encenado(Some(cita_o_primeiro.clone()), || {
        encenar("agentes", Some(sem_o_primeiro.as_bytes()))?;
        recusa("uma entrada de agente que o journal cita", false, None)
    })?;
    com_o_encenado(Some(cita_o_primeiro), || {
        let mais = format!(
            "{}{}",
            core::str::from_utf8(&agentes).unwrap_or(""),
            agente(0xF0, "caso-i52-agente")
        );
        encenar("agentes", Some(mais.as_bytes()))?;
        passa(false, None).map(drop)
    })?;
    // Os administradores: trocar um pela chave com lápide, recusado (o R1);
    // sem a lápide, a troca passa — o N é o mesmo.
    let administradores = medidos(Arquivo::Administradores);
    let linhas: Vec<&str> = core::str::from_utf8(&administradores)
        .unwrap_or("")
        .lines()
        .filter(|l| chaves(l.as_bytes(), true).len() == 1)
        .collect();
    if linhas.len() < 2 {
        return Err("o arquivo de administradores da suite tem menos de dois");
    }
    let (novo_adm, chave_nova) = administrador(0x6b, "caso-i52-adm");
    let trocado: String = linhas[..linhas.len() - 1]
        .iter()
        .map(|l| format!("{l}\n"))
        .chain(core::iter::once(novo_adm))
        .collect();
    let lapide = com(nada(), |s| s.lapides = alloc::vec![chave_nova]);
    com_o_encenado(Some(lapide), || {
        encenar("administradores", Some(trocado.as_bytes()))?;
        recusa("tem lapide no journal", false, None)
    })?;
    com_o_encenado(Some(nada()), || {
        encenar("administradores", Some(trocado.as_bytes()))?;
        passa(false, None).map(drop)
    })?;
    // O cenário A da A5: a política do journal, com o N de agora, e o grupo
    // com um a mais — recusado na conferência, pelo N.
    let crescido = format!(
        "{}{}",
        core::str::from_utf8(&administradores).unwrap_or(""),
        administrador(0x6c, "caso-i52-quarto").0
    );
    com_o_encenado(Some(com_politica.clone()), || {
        encenar("administradores", Some(crescido.as_bytes()))?;
        recusa(
            "o grupo de administradores que vai vigorar tem",
            false,
            None,
        )
    })?;
    // A política do arquivo com o N do grupo crescido — e o M, pelo piso da
    // operação —, junto: só a raiz o
    // deixaria passar — com a `POLITICA` no journal, recusado; sem, passa.
    let texto = core::str::from_utf8(&politica).unwrap_or("");
    let q = crate::autorizacao::com_politica(|p| p.quorum("system.update"))
        .ok_or("a politica da suite nao tem o quorum de system.update")?;
    let n_mais = texto.replace(
        &format!("quorum system.update {} {}", q.m, q.n),
        &format!("quorum system.update {} {}", q.m + 1, q.n + 1),
    );
    if n_mais == texto {
        return Err("a politica da suite nao tem a linha do quorum de system.update");
    }
    com_o_encenado(Some(com_politica), || {
        encenar("politica", Some(n_mais.as_bytes()))?;
        encenar("administradores", Some(crescido.as_bytes()))?;
        recusa("a politica em vigor e a do journal", false, None)
    })?;
    com_o_encenado(Some(nada()), || {
        encenar("politica", Some(n_mais.as_bytes()))?;
        encenar("administradores", Some(crescido.as_bytes()))?;
        passa(false, None).map(drop)
    })?;
    // A política sem a linha do quórum: a governança trancada.
    let sem_quorum: String = texto
        .lines()
        .filter(|l| !l.starts_with("quorum system.update"))
        .map(|l| format!("{l}\n"))
        .collect();
    com_o_encenado(Some(nada()), || {
        encenar("politica", Some(sem_quorum.as_bytes()))?;
        recusa("nao tem a linha quorum system.update", false, None)
    })?;
    // As pessoas: a que o journal cita não muda.
    let pessoas = crate::pessoas::resumidas_do_arquivo();
    if let Some(p) = pessoas.first() {
        let cita = com(nada(), |s| s.ids_de_pessoas = alloc::vec![(p.id.0, 1)]);
        com_o_encenado(Some(cita), || {
            encenar("privado/pessoas", Some(b"# ninguem\n"))?;
            recusa("uma pessoa que o journal cita", false, None)
        })?;
    }
    // O estado 2 (A11): uma entrada que fica ilegível.
    com_o_encenado(Some(nada()), || {
        encenar("agentes", Some(sem_o_primeiro.as_bytes()))?;
        let velho = configuracao::estado_de_teste("editores", DaEntrada::Ilegivel(7))
            .ok_or("a instantanea nao tem os editores")?;
        let r = recusa("estado 2", false, None);
        configuracao::estado_de_teste("editores", velho);
        r
    })?;
    // O caminho sem leitor, fora do pedido conjunto; no conjunto, passa.
    com_o_encenado(Some(nada()), || {
        encenar("caso-i52/sem-leitor", Some(b"x\n"))?;
        recusa("nao tem leitor nesta versao", false, None)?;
        passa(true, crate::slots::assinada_por_publica()).map(drop)
    })?;
    // O arquivo que não se interpreta inteiro.
    com_o_encenado(Some(nada()), || {
        let torto = format!(
            "{}isto nao e uma linha\n",
            core::str::from_utf8(&agentes).unwrap_or("")
        );
        encenar("agentes", Some(torto.as_bytes()))?;
        recusa("nao se interpreta inteiro", false, None)
    })?;
    // O registro de atualização sem a chave que assinou o `M_a` (A9).
    com_o_encenado(Some(nada()), || {
        let outra = sigilo::registro::linha_de_editor(
            &sigilo::codigo::publica_do_editor(&[0x7c; 32]),
            "caso-i52-publicador",
        );
        encenar("atualizacao", Some(outra.as_bytes()))?;
        recusa("(A9)", false, None)
    })
}

/// O grupo de administradores dos casos daqui no registro, com os papéis
/// dados: o da configuração nova, com chaves que nenhum caso revoga — a
/// governança da confirmação conta os ativos pelas lápides do journal da
/// suíte ([`super::com_o_grupo_da_configuracao`]).
pub(super) fn com_o_grupo(papeis: [&str; 3], f: impl FnOnce() -> Resultado) -> Resultado {
    super::com_o_grupo_da_configuracao(papeis, f)
}

/// Um pedido de quórum de `system.update` com `params`, pelas duas
/// primeiras credenciais do grupo de [`com_o_grupo`]; o alvo é o que a
/// operação nomeia — o `C_c`, nas ações da configuração.
fn pelo_quorum(params: &str, alvo: &str) -> Result<String, &'static str> {
    let r = super::com_sessao_de_teste(0, || {
        super::chamar("admin.challenge", r#"{"for":"system.update"}"#)
    })?;
    let d = super::ler_desafio_da_operacao(Json(r.as_bytes()), 0, "system.update")?;
    let assinaturas = super::assinaturas_de_quorum(&d, "system.update", alvo, &[0, 1], params);
    let pedido = format!(
        r#"{{"challenge":{},"command":"system.update","params":"{}","signatures":"{assinaturas}"}}"#,
        d.id,
        super::como_string_json(params)
    );
    super::com_sessao_de_teste(0, || super::chamar("admin.execute", &pedido))
}

/// O `system.update` de `acao` com `configuration` = `c`.
pub(super) fn acao(acao: &str, c: &[u8; 32]) -> Result<String, &'static str> {
    let hex = crate::slots::hex(c);
    pelo_quorum(
        &format!(r#"{{"action":"{acao}","configuration":"{hex}"}}"#),
        &hex,
    )
}

/// As configurações aprovadas do journal de volta a `original`, num
/// registro — como o caso que mexe no estado da atualização as devolve.
pub(super) fn devolver_as_configuracoes(
    original: Option<crate::slots::Configuracoes>,
) -> Resultado {
    if crate::slots::configuracoes_do_journal() == original {
        return Ok(());
    }
    let e = crate::slots::estado_do_journal().ok_or("sem estado")?;
    let (a, c) = crate::slots::campos(&e);
    let campo = original.map_or(Vec::new(), |o| o.em_bytes());
    let mut entrada = alloc::vec![crate::persistencia::entrada_de_teste(
        diario::estado::tipo::ATUALIZACAO_ESTADO,
        &[&a, &c, b"de volta", &campo],
    )];
    let _vez = crate::slots::vez_de_teste()?;
    crate::persistencia::gravar_a_operacao_de_teste("system.update", &mut entrada)?;
    crate::slots::trocar_o_estado_de_teste(Some(e), original);
    Ok(())
}

/// O `configure` pelo quórum (§3.2, A6): o encenado aprovado pelo `C_c`
/// vira a candidata no registro — o `C_c` ao lado do `C_a` no estado da
/// atualização, sem confirmação automática —; o encenado trocado depois da
/// aprovação dá outro `C`, e o quórum sobre o de antes é recusado; outro
/// `C` que o encenado, também. Com a configuração armada, nada mais se
/// encena, e a instalação sozinha de uma versão é recusada. O `cancel` da
/// configuração a tira.
pub fn o_configure_pelo_quorum() -> Resultado {
    if !de_um_slot() {
        return Ok(());
    }
    let original = crate::slots::configuracoes_do_journal();
    let c_a = crate::slots::configuracao_ativa().ok_or("sem a configuracao ativa")?;
    let r = com_o_grupo(["administrador", "administrador", "administrador"], || {
        com_o_encenado(Some(nada()), || {
            let agentes = medidos(Arquivo::Agentes);
            let mais = format!(
                "{}{}",
                core::str::from_utf8(&agentes).unwrap_or(""),
                agente(0xF1, "caso-i52-configure")
            );
            encenar("agentes", Some(mais.as_bytes()))?;
            let c_c = configuracao_nova::c_do_encenado_de_teste()?;
            // O encenado trocado depois da aprovação: outro `C`.
            let depois = format!("{mais}{}", agente(0xF4, "caso-i52-depois"));
            encenar("agentes", Some(depois.as_bytes()))?;
            let r = acao("configure", &c_c)?;
            if !r.contains(r#""executed":false"#) || !r.contains("o C assinado nao e o do encenado")
            {
                crate::log_error!("teste", "{}", r);
                return Err("o quorum sobre o encenado de antes foi aceito (A6)");
            }
            encenar("agentes", Some(mais.as_bytes()))?;
            // Outro `C` que o do encenado.
            let r = acao("configure", &[0x11; 32])?;
            if !r.contains(r#""executed":false"#) {
                return Err("o quorum sobre outro C que o encenado foi aceito");
            }
            let r = acao("configure", &c_c)?;
            if !r.contains(r#""executed":true"#) {
                crate::log_error!("teste", "{}", r);
                return Err("o configure pelo quorum nao executou");
            }
            let agora = crate::slots::configuracoes_do_journal();
            if agora
                != Some(crate::slots::Configuracoes {
                    ativa: c_a,
                    candidata: Some(c_c),
                    plataformas: crate::slots::Plataformas::DE_AGORA,
                })
            {
                crate::log_error!("teste", "{:?}", agora);
                return Err("o configure nao deixou o C_c candidato ao lado do C_a");
            }
            if super::registros_depois(0, |e| {
                e.metodo == "system.update.configuration" && e.recurso == "agentes"
            })
            .is_empty()
            {
                return Err("o arquivo trocado nao foi para a auditoria do configure");
            }
            // Com a configuração armada, nada mais se encena.
            match configuracao_nova::encenar("caso-i52/x", Some(b"x\n")) {
                Err((Codigo::Conflict, m)) if m.contains("configuracao nova armada") => {}
                outro => {
                    crate::log_error!("teste", "{:?}", outro);
                    return Err("com a configuracao armada, a encenacao foi aceita");
                }
            }
            // O cancelamento a tira.
            let r = acao("cancel", &c_c)?;
            if !r.contains(r#""executed":true"#)
                || crate::slots::configuracoes_do_journal()
                    != Some(crate::slots::Configuracoes {
                        ativa: c_a,
                        candidata: None,
                        plataformas: crate::slots::Plataformas::DE_AGORA,
                    })
            {
                crate::log_error!("teste", "{}", r);
                return Err("o cancel da configuracao nao a tirou");
            }
            Ok(())
        })
    });
    devolver_as_configuracoes(original).and(r)
}

/// A confirmação (§3.2): só num boot que roda sob a `C_c` — fora dele, a
/// recusa —, e com a conferência refeita sobre o efetivo de agora: a
/// `POLITICA` que o journal gravou depois do `configure` a recusa, um agente
/// da `C_c` que ele citou depois também, uma pessoa da `C_c` que ele citou
/// depois — pelo identificador ou pelo nome — também, e um arquivo da `C_c`
/// que não se interpreta inteiro também; sem eles, `C_a := C_c`. O boot sob
/// a `C_c` é a instantânea com o encenado aplicado e a medida dela.
pub fn a_confirmacao_refaz_a_conferencia() -> Resultado {
    if !de_um_slot() {
        return Ok(());
    }
    let original = crate::slots::configuracoes_do_journal();
    let medida = configuracao::medida().ok_or("sem medida")?;
    let r = com_o_grupo(["administrador", "administrador", "administrador"], || {
        com_o_encenado(None, || {
            let agentes = medidos(Arquivo::Agentes);
            let mais = format!(
                "{}{}",
                core::str::from_utf8(&agentes).unwrap_or(""),
                agente(0xF2, "caso-i52-confirmacao")
            );
            encenar("agentes", Some(mais.as_bytes()))?;
            let c_c = configuracao_nova::c_do_encenado_de_teste()?;
            if !acao("configure", &c_c)?.contains(r#""executed":true"#) {
                return Err("o configure pelo quorum nao executou");
            }
            // A gravação citou o registro do `configure`.
            let j = crate::persistencia::sobreposicao();
            let Some(p) = j.configure else {
                return Err("a gravacao do configure nao ficou citada na sobreposicao");
            };
            // Fora do boot sob a `C_c`: recusada.
            let r = acao("confirm-configuration", &c_c)?;
            if !r.contains(r#""executed":false"#)
                || !r.contains("nao roda sob a configuracao armada")
            {
                crate::log_error!("teste", "{}", r);
                return Err("a confirmacao fora do boot sob a C_c foi aceita");
            }
            // O boot sob a `C_c`.
            let (guardado, _) = configuracao::trocar_de_teste();
            configuracao::aplicar_de_teste(&[("agentes", Some(mais.as_bytes()))]);
            configuracao::trocar_a_medida_de_teste(Some(configuracao::Medida {
                c: c_c,
                evento: medida.evento,
            }));
            // O registro de pessoas de agora: o caso põe nele pessoas que a
            // `C_c` não tem, e o devolve no fim.
            let registro = crate::pessoas::todas();
            let r = (|| {
                // Uma política gravada depois do `configure`: recusada.
                let depois = com(j.clone(), |s| s.politica = Some(p + 1));
                crate::persistencia::trocar_a_sobreposicao_de_teste(Some(depois));
                let r = acao("confirm-configuration", &c_c)?;
                crate::persistencia::trocar_a_sobreposicao_de_teste(None);
                if !r.contains(r#""executed":false"#) || !r.contains("depois do configure") {
                    crate::log_error!("teste", "{}", r);
                    return Err("a confirmacao nao refez a conferencia sobre o efetivo de agora");
                }
                // Um agente que a `C_c` traz, citado pelo journal depois do
                // `configure`: recusada (a revisão adversarial da I5.2).
                let novo_agente = sigilo::publica_de(&[0xF2; 32]);
                let depois = com(j.clone(), |s| {
                    s.chaves_de_agentes.push((novo_agente, p + 1));
                });
                crate::persistencia::trocar_a_sobreposicao_de_teste(Some(depois));
                let r = acao("confirm-configuration", &c_c)?;
                crate::persistencia::trocar_a_sobreposicao_de_teste(None);
                if !r.contains(r#""executed":false"#)
                    || !r.contains("um agente que a configuracao nova traz")
                {
                    crate::log_error!("teste", "{}", r);
                    return Err(
                        "a confirmacao nao recusou o agente que o journal citou depois do configure",
                    );
                }
                // Uma pessoa que a `C_c` traz, citada pelo journal depois do
                // `configure` — pelo identificador ou pelo nome —: recusada.
                // A credencial trocada num boot da `C_a` depois do
                // `configure` desfaria a troca dela que o quórum aprovou (a
                // revisão adversarial do lote da troca: o ramo das pessoas
                // da confirmação não tinha caso).
                if let Some(pessoa) = crate::pessoas::resumidas_do_arquivo().first() {
                    let pelo_id = com(j.clone(), |s| {
                        s.ids_de_pessoas.push((pessoa.id.0, p + 1));
                    });
                    let pelo_nome = com(j.clone(), |s| {
                        s.nomes_de_pessoas.push((pessoa.nome.clone(), p + 1));
                    });
                    for depois in [pelo_id, pelo_nome] {
                        crate::persistencia::trocar_a_sobreposicao_de_teste(Some(depois));
                        let r = acao("confirm-configuration", &c_c)?;
                        crate::persistencia::trocar_a_sobreposicao_de_teste(None);
                        if !r.contains(r#""executed":false"#)
                            || !r.contains("uma pessoa que a configuracao nova traz")
                        {
                            crate::log_error!("teste", "{}", r);
                            return Err(
                                "a confirmacao nao recusou a pessoa que o journal citou depois do configure",
                            );
                        }
                    }
                }
                // Uma pessoa ativa de fora do arquivo da `C_c`, citada pela
                // primeira vez depois do `configure` e que o journal nunca
                // registrou: a que a `C_c` tirou e que trocou a própria senha
                // num boot da `C_a` depois dele — o replay a repõe por cima do
                // arquivo —: recusada (a revisão adversarial das correções do
                // lote da troca).
                let nova = |nome: &str| {
                    crate::pessoas::registrar(
                        nome,
                        "observador",
                        crate::pessoas::credencial_de_teste(b"a senha do caso"),
                    )
                    .map(|id| id.0)
                    .map_err(|_| "a pessoa do caso nao se registrou")
                };
                let tirada = nova("caso-adv-tirada")?;
                let antiga = nova("caso-adv-antiga")?;
                let registrada = nova("caso-adv-registrada")?;
                let depois = com(j.clone(), |s| {
                    s.ids_de_pessoas.push((tirada, p + 1));
                    s.primeiras_pessoas.push((tirada, p + 1));
                });
                crate::persistencia::trocar_a_sobreposicao_de_teste(Some(depois));
                let r = acao("confirm-configuration", &c_c);
                crate::persistencia::trocar_a_sobreposicao_de_teste(None);
                let r = r?;
                if !r.contains(r#""executed":false"#)
                    || !r.contains("uma pessoa ativa que a configuracao nova nao tem")
                {
                    crate::log_error!("teste", "{}", r);
                    return Err(
                        "a confirmacao nao recusou a pessoa tirada que o journal trouxe de volta depois do configure",
                    );
                }
                // A configuração deste boot que não se interpreta inteira:
                // recusada, antes de qualquer outra conta (a revisão
                // adversarial da I5.2).
                let torta = format!("{mais}isto nao e uma linha\n");
                configuracao::aplicar_de_teste(&[("agentes", Some(torta.as_bytes()))]);
                let r = acao("confirm-configuration", &c_c)?;
                configuracao::aplicar_de_teste(&[("agentes", Some(mais.as_bytes()))]);
                if !r.contains(r#""executed":false"#) || !r.contains("nao se interpreta inteiro") {
                    crate::log_error!("teste", "{}", r);
                    return Err("a confirmacao nao interpretou a configuracao deste boot inteira");
                }
                // Sem nada disso, `C_a := C_c` — com as pessoas de fora do
                // arquivo que não recusam: a citada antes do `configure` e de
                // novo depois (nada se tirou), a que o journal registrou
                // depois dele (só do journal), e a ativa sem citação depois.
                let sem_tirar = com(j.clone(), |s| {
                    s.ids_de_pessoas.push((antiga, p + 1));
                    s.primeiras_pessoas.push((antiga, p));
                    s.ids_de_pessoas.push((registrada, p + 1));
                    s.primeiras_pessoas.push((registrada, p + 1));
                    s.pessoas_registradas.push(registrada);
                });
                crate::persistencia::trocar_a_sobreposicao_de_teste(Some(sem_tirar));
                let r = acao("confirm-configuration", &c_c);
                crate::persistencia::trocar_a_sobreposicao_de_teste(None);
                let r = r?;
                if !r.contains(r#""executed":true"#)
                    || crate::slots::configuracoes_do_journal()
                        != Some(crate::slots::Configuracoes {
                            ativa: c_c,
                            candidata: None,
                            plataformas: crate::slots::Plataformas::DE_AGORA,
                        })
                {
                    crate::log_error!("teste", "{}", r);
                    return Err("a confirmacao nao fez C_a := C_c");
                }
                Ok(())
            })();
            crate::pessoas::restaurar(&registro);
            for mut q in registro {
                crate::pessoas::zerar_a_credencial(&mut q.credencial);
            }
            configuracao::trocar_a_medida_de_teste(Some(medida));
            configuracao::devolver_de_teste(guardado);
            r
        })
    });
    devolver_as_configuracoes(original).and(r)
}

/// O pedido conjunto (§3.4, A9): os pares assinados são o conjunto vivo
/// que o registro grava, `{M_a, M_c} × {C_a, C_c}`, sem tirar nem pôr; um a
/// menos ou um trocado é recusado. O registro de atualização que vai
/// vigorar confere as duas versões.
pub fn o_pedido_conjunto_confere_os_pares() -> Resultado {
    if !de_um_slot() {
        return Ok(());
    }
    let publica = crate::slots::assinada_por_publica().ok_or("sem a chave do boot")?;
    let e = crate::slots::estado_do_journal().ok_or("sem estado")?;
    let candidata =
        atualizacao::estado::Imagem::nova(e.inativo(), e.ativo.geracao + 1, [0xC6; 32], "2.0")
            .ok_or("a imagem do caso")?;
    let novo =
        atualizacao::estado::Estado::novo(e.ativo, Some(candidata)).ok_or("o estado do caso")?;
    let c_a = crate::slots::configuracao_ativa().ok_or("sem a configuracao ativa")?;
    com_o_encenado(Some(nada()), || {
        encenar("caso-i52/so-a-nova-le", Some(b"x\n"))?;
        let c_c = configuracao_nova::c_do_encenado_de_teste()?;
        let hex = crate::slots::hex(&c_c);
        let (ma, mc) = (e.ativo.manifesto, candidata.manifesto);
        let todos = [(ma, c_a), (ma, c_c), (mc, c_a), (mc, c_c)];
        for (pares, bom) in [
            (&todos[..], true),
            (&todos[..3], false),
            (
                &[(ma, c_a), (ma, c_c), (mc, c_a), (mc, [0x22; 32])][..],
                false,
            ),
        ] {
            let r = configuracao_nova::armar_junto(&novo, publica, &hex, pares);
            match (r, bom) {
                (Ok(c), true) if c.candidata == Some(c_c) && c.ativa == c_a => {}
                (Err((_, m)), false) if m.contains("(A9)") => {}
                (outro, _) => {
                    crate::log_error!("teste", "{:?}", outro.map(|_| ()));
                    return Err(
                        "os pares assinados nao foram conferidos contra o conjunto vivo (A9)",
                    );
                }
            }
        }
        // A versão nova assinada por uma chave fora do registro: recusada.
        match configuracao_nova::armar_junto(&novo, [0x33; 32], &hex, &todos) {
            Err((_, m)) if m.contains("(A9)") => Ok(()),
            outro => {
                crate::log_error!("teste", "{:?}", outro.map(|_| ()));
                Err("o registro que vai vigorar nao conferiu a versao nova (A9)")
            }
        }
    })
}

/// A sobreposição de verdade: a gravação de um registro cita o que ele
/// sobrepõe, e o replay cita o mesmo — a mesma classificação nos dois. Um
/// registro com uma `POLITICA` e um agente: depois da gravação, a
/// sobreposição os cita numa posição nova; depois de reabrir, também.
pub fn a_sobreposicao_pela_gravacao_e_pelo_replay() -> Resultado {
    super::com_o_registro_devolvido(a_sobreposicao_de_verdade)
}

fn a_sobreposicao_de_verdade() -> Resultado {
    let antes = crate::persistencia::sobreposicao();
    let politica = crate::autorizacao::com_politica(|p| p.texto());
    let mut entradas = alloc::vec![
        crate::persistencia::entrada_de_teste(
            diario::estado::tipo::POLITICA,
            &[politica.as_bytes()]
        ),
        crate::persistencia::entrada_de_teste(
            diario::estado::tipo::AGENTE_REVOGADO,
            &[&[0x5d; 32]]
        ),
    ];
    crate::persistencia::gravar_a_operacao_de_teste("policy.write", &mut entradas)?;
    let depois = crate::persistencia::sobreposicao();
    let citado = |s: &Sobreposicao| {
        s.politica.is_some() && s.chaves_de_agentes.iter().any(|(k, _)| *k == [0x5d; 32])
    };
    if !citado(&depois) || depois.politica <= antes.politica {
        crate::log_error!("teste", "{:?}", depois.politica);
        return Err("a gravacao nao citou a politica e o agente");
    }
    crate::persistencia::em_ordem(|| {
        crate::persistencia::fechar_de_teste();
        super::de_volta_a_imagem();
        crate::mensagens::como_na_imagem_de_teste();
        crate::persistencia::abrir();
    });
    if !citado(&crate::persistencia::sobreposicao()) {
        return Err("o replay nao citou o que a gravacao citou");
    }
    Ok(())
}

/// A primeira citação de cada pessoa e as registradas pelo journal (a
/// revisão adversarial das correções do lote da troca), pela mesma
/// classificação na gravação e no replay: a linha de agora da primeira
/// pessoa do arquivo — que nada muda — gravada como a troca da credencial
/// e depois como o registro fica com a primeira citação antes da última, e
/// registrada.
pub fn a_primeira_citacao_pela_gravacao_e_pelo_replay() -> Resultado {
    super::com_o_registro_devolvido(a_primeira_citacao_de_verdade)
}

fn a_primeira_citacao_de_verdade() -> Resultado {
    use diario::estado::tipo::{CREDENCIAL_ROTACIONADA, PESSOA_REGISTRADA};
    let id = crate::pessoas::resumidas_do_arquivo()
        .first()
        .map(|r| r.id)
        .ok_or("o arquivo de pessoas da imagem nao tem ninguem")?;
    let mut p = crate::pessoas::todas()
        .into_iter()
        .find(|p| p.id == id)
        .ok_or("a pessoa do arquivo nao esta no registro")?;
    let mut linha = sigilo::pessoas::linha(&p);
    crate::pessoas::zerar_a_credencial(&mut p.credencial);
    let mut gravado = Ok(());
    for (tipo, nome) in [
        (CREDENCIAL_ROTACIONADA, "credential.change_self"),
        (PESSOA_REGISTRADA, "person.register"),
    ] {
        let mut entradas = alloc::vec![crate::persistencia::entrada_de_teste(
            tipo,
            &[linha.as_bytes()]
        )];
        gravado = gravado.and(crate::persistencia::gravar_a_operacao_de_teste(
            nome,
            &mut entradas,
        ));
        for e in &mut entradas {
            sigilo::zeroize::Zeroize::zeroize(e);
        }
    }
    sigilo::zeroize::Zeroize::zeroize(&mut linha);
    gravado?;
    let confere = |s: &Sobreposicao| {
        let ultima = s
            .ids_de_pessoas
            .iter()
            .find(|(x, _)| *x == id.0)
            .map(|c| c.1);
        let primeira = s
            .primeiras_pessoas
            .iter()
            .find(|(x, _)| *x == id.0)
            .map(|c| c.1);
        matches!((primeira, ultima), (Some(a), Some(b)) if a < b)
            && s.pessoas_registradas.contains(&id.0)
    };
    if !confere(&crate::persistencia::sobreposicao()) {
        return Err("a gravacao nao guardou a primeira citacao da pessoa, ou o registro dela");
    }
    crate::persistencia::em_ordem(|| {
        crate::persistencia::fechar_de_teste();
        super::de_volta_a_imagem();
        crate::mensagens::como_na_imagem_de_teste();
        crate::persistencia::abrir();
    });
    if !confere(&crate::persistencia::sobreposicao()) {
        return Err("o replay nao guardou a primeira citacao da pessoa, ou o registro dela");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// A revisão adversarial da I5.2
// ---------------------------------------------------------------------------

/// O `configure` pelo quórum de uma configuração com o agente novo das
/// privadas `[k; 32]` acrescentado: o arquivo de agentes dela e o `C_c`.
fn configurar_com_o_agente(k: u8, nome: &str) -> Result<(String, [u8; 32]), &'static str> {
    let agentes = medidos(Arquivo::Agentes);
    let mais = format!(
        "{}{}",
        core::str::from_utf8(&agentes).unwrap_or(""),
        agente(k, nome)
    );
    // O agente do caso não pode estar citado pelo journal da suíte: outro
    // caso que usasse a mesma semente o deixaria lá, e a conferência
    // recusaria o `configure` por um motivo que não é o do caso.
    if crate::persistencia::sobreposicao().cita_o_agente(&sigilo::publica_de(&[k; 32]), nome, None)
    {
        return Err(
            "o agente do caso ja e citado pelo journal da suite: outro caso usa a mesma semente ou o mesmo nome",
        );
    }
    let mut c_c = [0u8; 32];
    com_o_grupo(["administrador", "administrador", "administrador"], || {
        com_o_encenado(None, || {
            encenar("agentes", Some(mais.as_bytes()))?;
            c_c = configuracao_nova::c_do_encenado_de_teste()?;
            let r = acao("configure", &c_c)?;
            if !r.contains(r#""executed":true"#) {
                crate::log_error!("teste", "{}", r);
                return Err("o configure pelo quorum nao executou");
            }
            Ok(())
        })
    })?;
    Ok((mais, c_c))
}

/// O journal lido de novo, como no boot seguinte.
fn ler_o_journal_de_novo() {
    crate::persistencia::em_ordem(|| {
        crate::persistencia::fechar_de_teste();
        super::de_volta_a_imagem();
        crate::mensagens::como_na_imagem_de_teste();
        crate::persistencia::abrir();
    });
}

/// Roda `f` no boot sob a `C_c` — a instantânea com o arquivo de agentes
/// `agentes` aplicado e a medida `c_c` —, com o grupo de [`com_o_grupo`]
/// no registro para o quórum, e devolve a instantânea e a medida de antes.
fn no_boot_sob_a_c_c(agentes: &str, c_c: [u8; 32], f: impl FnOnce() -> Resultado) -> Resultado {
    let medida = configuracao::medida().ok_or("sem medida")?;
    let (guardado, _) = configuracao::trocar_de_teste();
    configuracao::aplicar_de_teste(&[("agentes", Some(agentes.as_bytes()))]);
    configuracao::trocar_a_medida_de_teste(Some(configuracao::Medida {
        c: c_c,
        evento: medida.evento,
    }));
    let r = com_o_grupo(["administrador", "administrador", "administrador"], f);
    configuracao::trocar_a_medida_de_teste(Some(medida));
    configuracao::devolver_de_teste(guardado);
    r
}

/// A compactação entre o `configure` e a confirmação (a C-COMPACTA-ORDEM,
/// a direção (ii) decidida pelo dono em 14/12/2026). A base leva o estado da
/// atualização no lugar do registro do `configure`, numa parte só dele e
/// marcada, e as entradas de autoridade na ordem da história: a `POLITICA`
/// gravada **depois** do `configure` continua depois dele na leitura da
/// base, e a confirmação no boot sob a `C_c` recusa por ela — e não pela
/// compactação —, com o `C_c` ainda candidato; duas vezes, a segunda
/// compactando a base da primeira. Sem citação nenhuma depois do
/// `configure`, a confirmação depois de duas compactações **passa**. E a
/// base na ordem de antes — a de uma versão anterior, com o estado no fim e
/// sem a marca — continua recusando pela compactação.
pub fn a_compactacao_entre_o_configure_e_a_confirmacao_guarda_a_ordem() -> Resultado {
    if !de_um_slot() {
        return Ok(());
    }
    let original = crate::slots::configuracoes_do_journal();
    // A citação depois do `configure`: a ordem fica, e ela recusa.
    let r = super::com_o_registro_devolvido(|| {
        let (agentes, c_c) = configurar_com_o_agente(0xF5, "caso-adv-compactacao")?;
        let politica = crate::autorizacao::com_politica(|p| p.texto());
        let mut entradas = alloc::vec![crate::persistencia::entrada_de_teste(
            diario::estado::tipo::POLITICA,
            &[politica.as_bytes()]
        )];
        crate::persistencia::gravar_a_operacao_de_teste("policy.write", &mut entradas)?;
        // Ao vivo, antes da compactação, a sobreposição a vê depois dele: a
        // leitura da base tem de dar a mesma ordem (a equivalência da
        // reconstrução).
        let j = crate::persistencia::sobreposicao();
        if !matches!((j.politica, j.configure), (Some(q), Some(p)) if q > p) || j.configure_na_base
        {
            return Err("ao vivo, a sobreposicao nao viu a politica depois do configure");
        }
        for vez in ["primeira", "segunda"] {
            crate::persistencia::compactar_de_teste()?;
            ler_o_journal_de_novo();
            let j = crate::persistencia::sobreposicao();
            if j.configure_na_base
                || !matches!((j.politica, j.configure), (Some(q), Some(p)) if q > p)
            {
                crate::log_error!(
                    "teste",
                    "{} compactacao: politica {:?}, configure {:?}, sem a ordem {}",
                    vez,
                    j.politica,
                    j.configure,
                    j.configure_na_base
                );
                return Err("a base nao guardou a politica depois do configure");
            }
            no_boot_sob_a_c_c(&agentes, c_c, || {
                let r = acao("confirm-configuration", &c_c)?;
                if !r.contains(r#""executed":false"#) || !r.contains("politica depois do configure")
                {
                    crate::log_error!("teste", "{} compactacao: {}", vez, r);
                    return Err(
                        "a confirmacao depois da compactacao nao recusou pela politica gravada depois do configure",
                    );
                }
                if crate::slots::configuracoes_do_journal().and_then(|c| c.candidata) != Some(c_c) {
                    return Err("a confirmacao recusada mudou a configuracao candidata");
                }
                Ok(())
            })?;
        }
        Ok(())
    });
    devolver_as_configuracoes(original).and(r)?;
    // Sem citação: duas compactações, e a confirmação passa.
    let r = super::com_o_registro_devolvido(|| {
        let (agentes, c_c) = configurar_com_o_agente(0xF4, "caso-ordem-sem-citacao")?;
        crate::persistencia::compactar_de_teste()?;
        crate::persistencia::compactar_de_teste()?;
        ler_o_journal_de_novo();
        let j = crate::persistencia::sobreposicao();
        if j.configure.is_none() || j.configure_na_base {
            return Err("a base nao pos o estado no lugar do configure");
        }
        no_boot_sob_a_c_c(&agentes, c_c, || {
            let r = acao("confirm-configuration", &c_c)?;
            if !r.contains(r#""executed":true"#)
                || crate::slots::configuracoes_do_journal()
                    .and_then(|c| c.candidata)
                    .is_some()
            {
                crate::log_error!("teste", "{}", r);
                return Err("depois de duas compactacoes sem citacao, a confirmacao nao passou");
            }
            Ok(())
        })
    });
    devolver_as_configuracoes(original).and(r)?;
    // A base na ordem de antes: a recusa pela compactação fica.
    let r = super::com_o_registro_devolvido(|| {
        let (agentes, c_c) = configurar_com_o_agente(0xF3, "caso-ordem-de-antes")?;
        crate::persistencia::compactar_na_ordem_de_antes_de_teste()?;
        ler_o_journal_de_novo();
        if !crate::persistencia::sobreposicao().configure_na_base {
            return Err("a base na ordem de antes nao ficou marcada como sem a ordem");
        }
        no_boot_sob_a_c_c(&agentes, c_c, || {
            let r = acao("confirm-configuration", &c_c)?;
            if !r.contains(r#""executed":false"#) || !r.contains("compactado depois do configure") {
                crate::log_error!("teste", "{}", r);
                return Err("a base na ordem de antes nao recusou a confirmacao");
            }
            Ok(())
        })
    });
    devolver_as_configuracoes(original).and(r)?;
    // A base sem a marca, compactada de novo na ordem nova — e a ida e volta
    // A/B, a base marcada recompactada na ordem de antes —: a ordem perdida
    // não ganha a marca, e a recusa pela compactação fica.
    for (semente, ida_e_volta) in [(0xF2u8, false), (0xF1u8, true)] {
        let r = super::com_o_registro_devolvido(|| {
            let (agentes, c_c) = configurar_com_o_agente(semente, "caso-ordem-lavada")?;
            let politica = crate::autorizacao::com_politica(|p| p.texto());
            let mut entradas = alloc::vec![crate::persistencia::entrada_de_teste(
                diario::estado::tipo::POLITICA,
                &[politica.as_bytes()]
            )];
            crate::persistencia::gravar_a_operacao_de_teste("policy.write", &mut entradas)?;
            if ida_e_volta {
                crate::persistencia::compactar_de_teste()?;
            }
            crate::persistencia::compactar_na_ordem_de_antes_de_teste()?;
            crate::persistencia::compactar_de_teste()?;
            crate::persistencia::compactar_de_teste()?;
            ler_o_journal_de_novo();
            if !crate::persistencia::sobreposicao().configure_na_base {
                return Err("a base sem a marca ganhou a marca numa compactacao seguinte");
            }
            no_boot_sob_a_c_c(&agentes, c_c, || {
                let r = acao("confirm-configuration", &c_c)?;
                if !r.contains(r#""executed":false"#)
                    || !r.contains("compactado depois do configure")
                {
                    crate::log_error!("teste", "{}", r);
                    return Err(
                        "a base sem a marca, compactada de novo, nao recusou a confirmacao",
                    );
                }
                Ok(())
            })
        });
        devolver_as_configuracoes(original).and(r)?;
    }
    Ok(())
}

/// Sem compactação, o journal lido de novo guarda a ordem (a revisão
/// adversarial da I5.2, M-1): o `configure` vem do registro dele, e não de
/// uma base, e a confirmação no boot sob a `C_c` passa — `C_a := C_c`. A
/// recusa da compactação não alcança o fluxo de sempre.
pub fn sem_compactacao_a_confirmacao_passa_com_o_journal_lido_de_novo() -> Resultado {
    if !de_um_slot() {
        return Ok(());
    }
    let original = crate::slots::configuracoes_do_journal();
    let r = super::com_o_registro_devolvido(|| {
        let (agentes, c_c) = configurar_com_o_agente(0xF6, "caso-adv-sem-compactacao")?;
        ler_o_journal_de_novo();
        let j = crate::persistencia::sobreposicao();
        if j.configure.is_none() || j.configure_na_base {
            crate::log_error!(
                "teste",
                "configure {:?}, da base {}",
                j.configure,
                j.configure_na_base
            );
            return Err("sem compactacao, o configure lido de novo nao veio do registro dele");
        }
        no_boot_sob_a_c_c(&agentes, c_c, || {
            let r = acao("confirm-configuration", &c_c)?;
            if !r.contains(r#""executed":true"#)
                || crate::slots::configuracoes_do_journal()
                    != Some(crate::slots::Configuracoes {
                        ativa: c_c,
                        candidata: None,
                        plataformas: crate::slots::Plataformas::DE_AGORA,
                    })
            {
                crate::log_error!("teste", "{}", r);
                return Err("sem compactacao, a confirmacao com o journal lido de novo nao passou");
            }
            Ok(())
        })
    });
    devolver_as_configuracoes(original).and(r)
}

// ---------------------------------------------------------------------------
// A revisão adversarial do lote da troca
// ---------------------------------------------------------------------------

/// Grava a citação da primeira pessoa do arquivo deste boot como a troca
/// da própria senha a grava (`CREDENCIAL_ROTACIONADA`, com a linha
/// inteira), com a credencial de agora — o journal a cita pelo
/// identificador e pelo nome, e nada muda.
fn citar_a_pessoa_do_arquivo() -> Resultado {
    let r = crate::pessoas::resumidas_do_arquivo()
        .into_iter()
        .next()
        .ok_or("o arquivo de pessoas da imagem nao tem ninguem")?;
    let mut p = crate::pessoas::todas()
        .into_iter()
        .find(|p| p.id == r.id)
        .ok_or("a pessoa do arquivo nao esta no registro")?;
    let mut linha = sigilo::pessoas::linha(&p);
    let mut entradas = alloc::vec![crate::persistencia::entrada_de_teste(
        diario::estado::tipo::CREDENCIAL_ROTACIONADA,
        &[linha.as_bytes()]
    )];
    sigilo::zeroize::Zeroize::zeroize(&mut linha);
    let gravado =
        crate::persistencia::gravar_a_operacao_de_teste("credential.change_self", &mut entradas);
    for e in &mut entradas {
        sigilo::zeroize::Zeroize::zeroize(e);
    }
    // A cópia da credencial se zera no lugar, como a conferência zera a
    // dela (a revisão adversarial do lote da troca, I-3).
    crate::pessoas::zerar_a_credencial(&mut p.credencial);
    let sigilo::credencial::Credencial::Senha {
        sal, verificador, ..
    } = &p.credencial;
    if sal.iter().chain(verificador.iter()).any(|b| *b != 0) {
        return Err("a credencial da copia nao se zerou");
    }
    gravado
}

/// Grava a política de agora, como o `policy.write` a grava.
fn gravar_a_politica() -> Resultado {
    let politica = crate::autorizacao::com_politica(|p| p.texto());
    let mut entradas = alloc::vec![crate::persistencia::entrada_de_teste(
        diario::estado::tipo::POLITICA,
        &[politica.as_bytes()]
    )];
    crate::persistencia::gravar_a_operacao_de_teste("policy.write", &mut entradas)
}

/// O que cada boot grava antes da confirmação, num cenário de
/// [`a_citacao_do_boot_sob_a_c_c_nao_tranca_a_confirmacao`].
#[derive(Clone, Copy)]
enum Gravar {
    Nada,
    APessoa,
    APolitica,
}

impl Gravar {
    fn fazer(self) -> Resultado {
        match self {
            Gravar::Nada => Ok(()),
            Gravar::APessoa => citar_a_pessoa_do_arquivo(),
            Gravar::APolitica => gravar_a_politica(),
        }
    }
}

/// Um cenário: o `configure` (num boot da `C_a`), o que esse boot grava
/// depois dele (`no_c_a`), o journal lido de novo — o boot sob a `C_c`, e a
/// fotografia do replay —, o que este boot grava (`no_c_c`), e a
/// confirmação: passa, ou recusa com `recusa` no motivo e o `C_c` ainda
/// candidato.
fn cenario_da_janela(k: u8, no_c_a: Gravar, no_c_c: Gravar, recusa: Option<&str>) -> Resultado {
    let original = crate::slots::configuracoes_do_journal();
    let r = super::com_o_registro_devolvido(|| {
        let nome = format!("caso-lote-janela-{k:02x}");
        let (agentes, c_c) = configurar_com_o_agente(k, &nome)?;
        no_c_a.fazer()?;
        ler_o_journal_de_novo();
        no_boot_sob_a_c_c(&agentes, c_c, || {
            no_c_c.fazer()?;
            let r = acao("confirm-configuration", &c_c)?;
            let confirmada = crate::slots::configuracoes_do_journal()
                == Some(crate::slots::Configuracoes {
                    ativa: c_c,
                    candidata: None,
                    plataformas: crate::slots::Plataformas::DE_AGORA,
                });
            match recusa {
                None if r.contains(r#""executed":true"#) && confirmada => Ok(()),
                None => {
                    crate::log_error!("teste", "{:02x}: {}", k, r);
                    Err("o que o boot sob a C_c gravou trancou a confirmacao: so o replay conta")
                }
                Some(m)
                    if r.contains(r#""executed":false"#)
                        && r.contains(m)
                        && crate::slots::configuracoes_do_journal().and_then(|c| c.candidata)
                            == Some(c_c) =>
                {
                    Ok(())
                }
                Some(_) => {
                    crate::log_error!("teste", "{:02x}: {}", k, r);
                    Err("a confirmacao nao recusou o que um boot da C_a citou depois do configure")
                }
            }
        })
    });
    devolver_as_configuracoes(original).and(r)
}

/// A confirmação confere contra a **fotografia** da sobreposição tirada
/// quando o replay termina, e não contra a de agora (a revisão adversarial
/// do lote da troca, M-1): o que o próprio boot sob a `C_c` grava — a troca
/// da senha de uma pessoa da `C_c`, um `policy.write` — parte do efetivo e
/// não desfaz nada, e não tranca a confirmação; a pessoa citada num boot
/// da `C_a` depois do `configure` a recusa, e citada lá e de novo no boot
/// sob a `C_c` também — a fotografia guarda a citação do boot da `C_a`, que
/// a de agora esconderia sob a nova, se só a deste boot se tirasse dela.
pub fn a_citacao_do_boot_sob_a_c_c_nao_tranca_a_confirmacao() -> Resultado {
    if !de_um_slot() {
        return Ok(());
    }
    let pessoa = "uma pessoa que a configuracao nova traz";
    cenario_da_janela(0xF7, Gravar::Nada, Gravar::APessoa, None)?;
    cenario_da_janela(0xF8, Gravar::Nada, Gravar::APolitica, None)?;
    cenario_da_janela(0xF9, Gravar::APessoa, Gravar::Nada, Some(pessoa))?;
    cenario_da_janela(0xFA, Gravar::APessoa, Gravar::APessoa, Some(pessoa))
}

/// O `cancel` da `C_c` num boot que roda sob ela, com uma versão nova
/// armada, recusa, com o motivo (a revisão adversarial do lote da troca,
/// B-4): ele forçaria o reinício (A4 (c)) com o controle na tentativa da
/// versão, que bootaria fora do conjunto vivo, acabaria, e a volta
/// desfaria a versão que o quórum não cancelou. A recusa não muda nada; o
/// `cancel` num boot da `C_a`, sem a versão, passa.
pub fn o_cancel_da_c_c_sob_ela_com_uma_versao_armada_recusa() -> Resultado {
    if !de_um_slot() {
        return Ok(());
    }
    let original = crate::slots::configuracoes_do_journal();
    let r = super::com_o_registro_devolvido(|| {
        let (agentes, c_c) = configurar_com_o_agente(0xFB, "caso-lote-cancel")?;
        let armadas = crate::slots::configuracoes_do_journal();
        no_boot_sob_a_c_c(&agentes, c_c, || {
            let e = crate::slots::estado_do_journal().ok_or("sem estado")?;
            let candidata = atualizacao::estado::Imagem::nova(
                e.inativo(),
                e.ativo.geracao + 1,
                [0xC6; 32],
                "2.0",
            )
            .ok_or("a imagem do caso")?;
            let com_v = atualizacao::estado::Estado::novo(e.ativo, Some(candidata))
                .ok_or("o estado do caso")?;
            let antes = crate::slots::trocar_o_estado_de_teste(Some(com_v), armadas);
            let r = acao("cancel", &c_c);
            let depois = (
                crate::slots::estado_do_journal(),
                crate::slots::configuracoes_do_journal(),
            );
            crate::slots::trocar_o_estado_de_teste(antes.0, antes.1);
            let r = r?;
            if !r.contains(r#""executed":false"#) || !r.contains("cancele a versao antes") {
                crate::log_error!("teste", "{}", r);
                return Err(
                    "o cancel da C_c sob ela com uma versao armada nao recusou: o reinicio desfaria a versao",
                );
            }
            if depois != (Some(com_v), armadas) {
                return Err("o cancel recusado mudou o estado da atualizacao");
            }
            Ok(())
        })?;
        // Num boot da `C_a`, sem a versão: o `cancel` passa, como sempre.
        com_o_grupo(["administrador", "administrador", "administrador"], || {
            let r = acao("cancel", &c_c)?;
            if !r.contains(r#""executed":true"#) {
                crate::log_error!("teste", "{}", r);
                return Err("o cancel da C_c num boot da C_a nao passou");
            }
            Ok(())
        })
    });
    devolver_as_configuracoes(original).and(r)
}

/// O `cancel` da `C_c` num boot que roda sob ela, quando ela muda o PCR 7,
/// recusa (a C-CANCEL7, aprovada pelo dono em 14/12/2026): o avanço deixaria
/// viva só a `C_a`, selada para as variáveis do Secure Boot de antes, que o
/// kernel não grava. A recusa diz o motivo e as saídas, e não escreve nada
/// — o estado da atualização, as configurações e a geração ficam. A mesma
/// `C_c`, cancelada num boot da `C_a`, passa. A condição pura — a que muda
/// só o PCR 4 não recusa por aqui — está em `o_conjunto_vivo_e_o_gatilho_puros`:
/// aqui, sob ela, o `cancel` passaria e forçaria o reinício.
pub fn o_cancel_da_c_c_que_muda_o_pcr7_so_sob_a_c_a() -> Resultado {
    if !de_um_slot() {
        return Ok(());
    }
    let original = crate::slots::configuracoes_do_journal();
    let r = super::com_o_registro_devolvido(|| {
        let (agentes, c_c) = configurar_com_o_agente(0xFC, "caso-lote-cancel7")?;
        let armadas = crate::slots::configuracoes_do_journal().ok_or("sem as configuracoes")?;
        let com = |p7a: u8, p7c: u8, p4c: u8| crate::slots::Configuracoes {
            ativa: armadas.ativa,
            candidata: Some(c_c),
            plataformas: crate::slots::Plataformas {
                ativa: crate::slots::Plataforma {
                    pcr4: Some([0x40; 32]),
                    pcr7: Some([p7a; 32]),
                },
                candidata: crate::slots::Plataforma {
                    pcr4: Some([p4c; 32]),
                    pcr7: Some([p7c; 32]),
                },
            },
        };
        let muda_o_7 = com(0x70, 0x71, 0x40);
        no_boot_sob_a_c_c(&agentes, c_c, || {
            let e = crate::slots::estado_do_journal().ok_or("sem estado")?;
            let antes = crate::slots::trocar_o_estado_de_teste(Some(e), Some(muda_o_7));
            let k = crate::persistencia::geracao_da_selagem_de_teste()?;
            let r = acao("cancel", &c_c);
            let depois = (
                crate::slots::estado_do_journal(),
                crate::slots::configuracoes_do_journal(),
                crate::persistencia::geracao_da_selagem_de_teste()?,
            );
            crate::slots::trocar_o_estado_de_teste(antes.0, antes.1);
            let r = r?;
            if !r.contains(r#""executed":false"#)
                || !r.contains("muda o PCR 7")
                || !r.contains("reinicie sob a C_a e cancele")
            {
                crate::log_error!("teste", "{}", r);
                return Err(
                    "o cancel da C_c que muda o PCR 7 sob ela nao recusou com o motivo e as saidas",
                );
            }
            if depois != (Some(e), Some(muda_o_7), k) {
                return Err("o cancel recusado sob o PCR 7 escreveu alguma coisa");
            }
            Ok(())
        })?;
        // Num boot da `C_a`, a mesma `C_c` que muda o PCR 7: o `cancel` passa.
        com_o_grupo(["administrador", "administrador", "administrador"], || {
            let e = crate::slots::estado_do_journal().ok_or("sem estado")?;
            crate::slots::trocar_o_estado_de_teste(Some(e), Some(muda_o_7));
            let r = acao("cancel", &c_c)?;
            if !r.contains(r#""executed":true"#) {
                crate::log_error!("teste", "{}", r);
                return Err("o cancel da C_c que muda o PCR 7 num boot da C_a nao passou");
            }
            Ok(())
        })
    });
    devolver_as_configuracoes(original).and(r)
}

/// A janela entre o `configure` e a confirmação (a C-JANELA, aprovada pelo
/// dono em 14/12/2026): com a `C_c` armada, o `policy.write` e o
/// `policy.assign` recusam com `CONFLICT` e o motivo, antes de mudar
/// qualquer coisa — também o pedido cujo desafio foi tirado antes do
/// `configure` (a operação começada antes de a janela abrir: a conferência
/// é a da execução, com a ordem das gravações na mão). A revogação de um
/// agente passa na janela. Depois do `cancel`, os dois voltam às regras de
/// sempre (a recusa é a do papel protegido, e a do agente desconhecido).
pub fn a_janela_recusa_a_politica_e_o_papel() -> Resultado {
    if !de_um_slot() {
        return Ok(());
    }
    let original = crate::slots::configuracoes_do_journal();
    let chave = super::GRUPO_DA_CONFIGURACAO[0].0;
    let protegida = r#"{"line":"mensagens sistema 1 1"}"#;
    let papel = r#"{"agent":"caso-janela-ninguem","role":"observador"}"#;
    let (k, nome) = (0xFD, "caso-lote-janela-politica");
    if crate::persistencia::sobreposicao().cita_o_agente(&sigilo::publica_de(&[k; 32]), nome, None)
    {
        return Err("o agente do caso ja e citado pelo journal da suite");
    }
    let mais = format!(
        "{}{}",
        core::str::from_utf8(&medidos(Arquivo::Agentes)).unwrap_or(""),
        agente(k, nome)
    );
    let r = super::com_o_registro_devolvido(|| {
        com_o_grupo(["administrador", "administrador", "administrador"], || {
            // O desafio de antes da janela: a operação começa antes do
            // `configure`, e executa depois dele — noutra sessão, porque o
            // desafio do quórum do `configure` toma o lugar do da sessão 0.
            let cedo = super::com_sessao_de_teste(1, super::desafio)?;
            let mut c_c = [0u8; 32];
            com_o_encenado(None, || {
                encenar("agentes", Some(mais.as_bytes()))?;
                c_c = configuracao_nova::c_do_encenado_de_teste()?;
                let r = acao("configure", &c_c)?;
                if !r.contains(r#""executed":true"#) {
                    crate::log_error!("teste", "{}", r);
                    return Err("o configure pelo quorum nao executou");
                }
                Ok(())
            })?;
            let politica = crate::autorizacao::com_politica(|p| p.texto());
            let r =
                super::executar_admin_de(1, cedo, &chave, "policy.write", protegida, protegida)?;
            if !r.contains(r#""executed":false"#)
                || !r.contains(r#""code":"CONFLICT""#)
                || !r.contains("janela da configuracao")
            {
                crate::log_error!("teste", "{}", r);
                return Err("o policy.write de um desafio de antes da janela nao recusou nela");
            }
            super::admin_espera(0, &chave, "policy.write", protegida, Some("CONFLICT"))?;
            super::admin_espera(0, &chave, "policy.assign", papel, Some("CONFLICT"))?;
            if crate::autorizacao::com_politica(|p| p.texto()) != politica {
                return Err("a politica mudou na janela da configuracao");
            }
            // A revogação passa na janela: um agente registrado e revogado.
            let publica = sigilo::hex(&sigilo::publica_de(&[0xFE; 32]));
            super::admin_espera(
                0,
                &chave,
                "agent.register",
                &format!(
                    r#"{{"key":"{publica}","name":"caso-janela-revogado","role":"observador"}}"#
                ),
                None,
            )?;
            super::admin_espera(
                0,
                &chave,
                "agent.revoke",
                &format!(r#"{{"key":"{publica}"}}"#),
                None,
            )?;
            let r = acao("cancel", &c_c)?;
            if !r.contains(r#""executed":true"#) {
                crate::log_error!("teste", "{}", r);
                return Err("o cancel da C_c num boot da C_a nao passou na janela");
            }
            // Fora da janela: as recusas de sempre, e não a dela.
            super::admin_espera(0, &chave, "policy.write", protegida, Some("DENY_POLICY"))?;
            super::admin_espera(0, &chave, "policy.assign", papel, Some("INVALID_ARGUMENT"))
        })
    });
    devolver_as_configuracoes(original).and(r)
}

/// O pedido do quórum recusa os parâmetros assinados que a ação não usa (a
/// revisão adversarial do lote da troca, I-2), antes de qualquer efeito e
/// com o motivo: `pairs` sem `configuration` numa instalação, e fora dela;
/// `configuration` num `cancel` com `manifest`; `paths` fora do
/// `configure`; `manifest` no `configure` e no `confirm-configuration` (a
/// revisão adversarial das correções do lote da troca: o alvo seria ele).
/// O estado da atualização e as configurações não mudam.
pub fn os_parametros_que_a_acao_nao_usa_recusam() -> Resultado {
    let m = crate::slots::hex(&[0xC7; 32]);
    let c = crate::slots::hex(&[0xC8; 32]);
    let par = format!("{m}:{c}");
    let casos: [(String, &String, &str); 8] = [
        (
            format!(r#"{{"action":"install","manifest":"{m}","pairs":["{par}"]}}"#),
            &m,
            "`pairs` so vai na instalacao conjunta",
        ),
        (
            format!(r#"{{"action":"configure","configuration":"{c}","pairs":["{par}"]}}"#),
            &c,
            "`pairs` so vai na instalacao conjunta",
        ),
        (
            format!(r#"{{"action":"cancel","manifest":"{m}","configuration":"{c}"}}"#),
            &m,
            "cancela so a versao",
        ),
        (
            format!(
                r#"{{"action":"confirm-configuration","configuration":"{c}","paths":["politica"]}}"#
            ),
            &c,
            "`paths` so vai no `configure`",
        ),
        (
            format!(r#"{{"action":"cancel","configuration":"{c}","paths":["politica"]}}"#),
            &c,
            "`paths` so vai no `configure`",
        ),
        (
            format!(r#"{{"action":"install","manifest":"{m}","paths":["politica"]}}"#),
            &m,
            "`paths` so vai no `configure`",
        ),
        (
            format!(r#"{{"action":"configure","configuration":"{c}","manifest":"{m}"}}"#),
            &m,
            "`manifest` nao vai no `configure`",
        ),
        (
            format!(
                r#"{{"action":"confirm-configuration","configuration":"{c}","manifest":"{m}"}}"#
            ),
            &m,
            "`manifest` nao vai no `configure`",
        ),
    ];
    com_o_grupo(["administrador", "administrador", "administrador"], || {
        for (params, alvo, motivo) in &casos {
            let antes = (
                crate::slots::estado_do_journal(),
                crate::slots::configuracoes_do_journal(),
            );
            let r = pelo_quorum(params, alvo)?;
            let depois = (
                crate::slots::estado_do_journal(),
                crate::slots::configuracoes_do_journal(),
            );
            if !r.contains(r#""executed":false"#) || !r.contains(motivo) {
                crate::log_error!("teste", "{}: {}", params, r);
                return Err(
                    "um parametro assinado que a acao nao usa nao foi recusado pelo motivo",
                );
            }
            if antes != depois {
                return Err("o pedido recusado pelos parametros mudou o estado da atualizacao");
            }
        }
        Ok(())
    })
}

/// O arquivo de administradores de agora com o último trocado por um novo,
/// das privadas `[k; 32]`, com o papel `papel`.
fn com_o_ultimo_administrador(k: u8, nome: &str, papel: &str) -> Result<String, &'static str> {
    let administradores = medidos(Arquivo::Administradores);
    let linhas: Vec<&str> = core::str::from_utf8(&administradores)
        .unwrap_or("")
        .lines()
        .filter(|l| chaves(l.as_bytes(), true).len() == 1)
        .collect();
    if linhas.len() < 2 {
        return Err("o arquivo de administradores da suite tem menos de dois");
    }
    let novo = sigilo::registro::linha_de_administrador(
        &sigilo::publica_de(&[k; 32]),
        nome,
        papel,
        &sigilo::quorum::publica_de_assinatura(&[k; 32]),
    );
    Ok(linhas[..linhas.len() - 1]
        .iter()
        .map(|l| format!("{l}\n"))
        .chain(core::iter::once(novo))
        .collect())
}

/// Com uma `POLITICA` no journal, a política que vai vigorar é a dele, e as
/// invariantes que nenhuma imagem desliga — o alcance aos administradores e
/// os tetos — valem com os papéis do grupo que vai vigorar, como sem ela (a
/// revisão adversarial da I5.2, M-2): um administrador novo com o papel da
/// serial — um teto exercido — é recusado nos dois casos. Sem a conferência,
/// o boot sob a configuração nova repõe a política do journal sem conferir
/// nada, e o teto do administrador novo é a autoridade da serial.
pub fn a_politica_do_journal_confere_os_tetos_do_grupo_novo() -> Resultado {
    if !de_um_slot() {
        return Ok(());
    }
    // A política do arquivo, que vigora sem `POLITICA` no journal.
    let do_arquivo = politica::arquivo::Politica::ler(
        core::str::from_utf8(&medidos(Arquivo::Politica)).unwrap_or(""),
    )
    .map_err(|_| "a politica do arquivo da suite nao se le")?;
    let trocado = com_o_ultimo_administrador(0x6e, "caso-adv-teto", do_arquivo.serial())?;
    com_o_encenado(Some(nada()), || {
        encenar("administradores", Some(trocado.as_bytes()))?;
        recusa("a politica que vai vigorar nao vale", false, None)
    })?;
    // A de agora, que vigora com uma `POLITICA` no journal.
    let serial = crate::autorizacao::com_politica(|p| String::from(p.serial()));
    let trocado = com_o_ultimo_administrador(0x6e, "caso-adv-teto", &serial)?;
    com_o_encenado(Some(com(nada(), |s| s.politica = Some(1))), || {
        encenar("administradores", Some(trocado.as_bytes()))?;
        recusa("a politica que vai vigorar nao vale", false, None)
    })
}

/// A auditoria do `configure` de um arquivo sob `privado/` diz só o caminho
/// e o estado — nem o tamanho, nem o resumo (o desenho, §1.2 e §3.2; a
/// revisão adversarial da I5.2).
pub fn a_auditoria_do_privado_so_o_caminho_e_o_estado() -> Resultado {
    if !de_um_slot() {
        return Ok(());
    }
    let original = crate::slots::configuracoes_do_journal();
    let novo = b"# o registro de pessoas do caso adversario\n";
    let r = com_o_grupo(["administrador", "administrador", "administrador"], || {
        com_o_encenado(Some(nada()), || {
            encenar("privado/pessoas", Some(&novo[..]))?;
            let c_c = configuracao_nova::c_do_encenado_de_teste()?;
            let r = acao("configure", &c_c)?;
            if !r.contains(r#""executed":true"#) {
                crate::log_error!("teste", "{}", r);
                return Err("o configure pelo quorum nao executou");
            }
            let registros = super::registros_depois(0, |e| {
                e.metodo == "system.update.configuration" && e.recurso == "privado/pessoas"
            });
            let resumo = sigilo::hex(&resumo(novo));
            let r = if registros.is_empty() {
                Err("o arquivo sob privado/ nao foi para a auditoria do configure")
            } else if registros
                .iter()
                .any(|(_, e)| e.detalhe.contains(&resumo) || e.detalhe.contains("bytes"))
            {
                crate::log_error!("teste", "{:?}", registros.last().map(|(_, e)| &e.detalhe));
                Err(
                    "a auditoria do configure publicou o tamanho ou o resumo de um arquivo sob privado/",
                )
            } else {
                Ok(())
            };
            let c = acao("cancel", &c_c)?;
            if !c.contains(r#""executed":true"#) {
                crate::log_error!("teste", "{}", c);
                return Err("o cancel da configuracao do caso nao executou");
            }
            r
        })
    });
    devolver_as_configuracoes(original).and(r)
}

/// As lápides do journal tiram do quórum (a revisão adversarial da I5.2):
/// com todas as credenciais do arquivo menos M-1 com lápide, a política que
/// vai vigorar dá `system.update` a menos administradores ativos que o M da
/// linha do quórum — recusado; o quórum trancaria a governança.
pub fn a_governanca_conta_so_os_administradores_ativos() -> Resultado {
    if !de_um_slot() {
        return Ok(());
    }
    let do_arquivo = politica::arquivo::Politica::ler(
        core::str::from_utf8(&medidos(Arquivo::Politica)).unwrap_or(""),
    )
    .map_err(|_| "a politica do arquivo da suite nao se le")?;
    let q = do_arquivo
        .quorum("system.update")
        .ok_or("a politica da suite nao tem o quorum de system.update")?;
    let do_registro: Vec<[u8; 32]> = chaves(&medidos(Arquivo::Administradores), true)
        .into_iter()
        .map(|e| e.0)
        .collect();
    let com_lapide = (do_registro.len() + 1).saturating_sub(usize::from(q.m));
    if q.m == 0 || com_lapide == 0 || com_lapide > do_registro.len() {
        return Err("o grupo da suite nao deixa o caso tirar administradores do quorum");
    }
    let lapides = do_registro[..com_lapide].to_vec();
    let agentes = medidos(Arquivo::Agentes);
    let mais = format!(
        "{}{}",
        core::str::from_utf8(&agentes).unwrap_or(""),
        agente(0xF3, "caso-adv-ativos")
    );
    com_o_encenado(Some(com(nada(), |s| s.lapides = lapides)), || {
        encenar("agentes", Some(mais.as_bytes()))?;
        recusa("administradores ativos", false, None)
    })
}

/// A compactação confere as duas leituras do journal (a revisão adversarial
/// da C-COMPACTA-ORDEM, A2): a segunda com um registro a menos que a
/// primeira, ou as duas com um a menos que o gravado — um disco que devolve
/// outra coisa numa leitura — e a
/// compactação falha, sem fechar nem ancorar a base: a região, as
/// compactações e os registros ficam, e a persistência fica indisponível,
/// como em qualquer falha do disco. Devolvida a disponibilidade, a
/// compactação seguinte passa.
pub fn a_compactacao_recusa_as_duas_leituras_diferentes() -> Resultado {
    // As duas leituras diferentes; e as duas iguais, com um registro a menos
    // que o gravado.
    leituras_diferentes(false)?;
    leituras_diferentes(true)
}

fn leituras_diferentes(as_duas: bool) -> Resultado {
    use crate::persistencia::{self, Estado};
    let antes = persistencia::relatorio();
    let r = persistencia::compactar_com_as_leituras_diferentes_de_teste(as_duas);
    let depois = persistencia::relatorio();
    let rebaixada = !matches!(depois.estado, Estado::Disponivel);
    persistencia::forcar_estado_de_teste(Estado::Disponivel);
    if r.is_ok() {
        return Err("a compactacao com as duas leituras diferentes passou");
    }
    if (depois.regiao, depois.compactacoes, depois.registros)
        != (antes.regiao, antes.compactacoes, antes.registros)
        || !rebaixada
    {
        crate::log_error!(
            "teste",
            "regiao {} -> {}, compactacoes {} -> {}, registros {} -> {}, rebaixada {}",
            antes.regiao,
            depois.regiao,
            antes.compactacoes,
            depois.compactacoes,
            antes.registros,
            depois.registros,
            rebaixada
        );
        return Err("a compactacao recusada mudou a regiao ou nao rebaixou a persistencia");
    }
    persistencia::compactar_de_teste()?;
    if persistencia::relatorio().compactacoes != antes.compactacoes + 1 {
        return Err("a compactacao seguinte nao passou");
    }
    Ok(())
}
