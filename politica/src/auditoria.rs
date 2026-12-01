//! A auditoria encadeada.
//!
//! # O que um registro diz
//!
//! Quem (que tipo de titular, sessão, identificador, chave pública, papel),
//! o quê (método e recurso),
//! o desfecho (o resultado em uma palavra e o código), quando (sequência e
//! milissegundos desde o boot), um BLAKE2s dos parâmetros e um detalhe curto.
//! Os parâmetros não entram por inteiro: podem trazer o que um agente
//! escreveu num campo, ou uma prova administrativa. O resumo prova o que foi
//! pedido para quem tem o pedido, e não o revela para quem só tem a
//! auditoria.
//!
//! # Pessoa não é agente
//!
//! O [`Titular`] diz que tipo de identidade agiu, e entra no elo: um
//! registro de pessoa não vira um de agente trocando o texto do nome. O
//! identificador de uma pessoa é `pessoa:<16 hex>` — com um `:` que nenhum
//! nome de agente tem — e a sessão dela, sorteada no login, vai no campo
//! próprio: a mesma pessoa em dois consoles são duas sessões, e duas
//! pessoas no mesmo console, uma depois da outra, também.
//!
//! # A cadeia
//!
//! Cada registro carrega o elo do anterior, e o seu elo é o BLAKE2s do elo
//! anterior com a codificação do registro:
//!
//! ```text
//! elo(n) = BLAKE2s("Duke auditoria v2" || elo(n-1) || codificacao(n))
//! ```
//!
//! Mudar, tirar ou reordenar um registro muda todos os elos dali para a
//! frente. A cabeça — o elo do último — é o que se ancora fora da máquina:
//! quem guardou a cabeça de ontem confere que a cadeia de hoje a contém.
//!
//! # A memória e o disco
//!
//! A cadeia mora num anel de tamanho fixo; quando um registro sai pela
//! ponta, o elo dele fica guardado como **âncora**, e a janela que sobra
//! continua verificável a partir dela.
//!
//! Com a persistência, cada registro vai também para o journal — ver
//! [`codificar`] e [`Cadeia::a_gravar`] —, e o boot refaz a cadeia a partir
//! dele com a conta de [`Cadeia::repor`] — no kernel, pelo
//! [`Cadeia::repor_lido`] —: a mesma sequência, os mesmos elos, e a cadeia
//! continua de onde parou. O que saiu do anel antes de chegar ao
//! journal não some em silêncio: vira uma **lacuna**, com a primeira e a
//! última sequência perdidas e o elo da última — ver [`Cadeia::pular`].
//! A cadeia continua verificável depois dela, como depois da âncora do
//! anel, e a lacuna diz exatamente o que falta.
//!
//! # O anel e a trava de quem o guarda
//!
//! Quem guarda a cadeia a guarda atrás de uma trava, e todo registro novo a
//! toma: no kernel, é a trava do gate, tomada com as interrupções
//! mascaradas. Por isso o anel guarda cada registro num [`Arc`], e um
//! registro nunca muda depois de entrar: quem lê pode copiar, com a trava
//! na mão, só os ponteiros ([`Cadeia::compartilhados_depois_de`],
//! [`Cadeia::compartilhados_ate`], [`Cadeia::ultimos_compartilhados`]) —
//! sem pedir memória, num vetor reservado antes — e ler os registros,
//! codificar, escrever, refazer elos, depois de soltá-la. O registro que
//! sai pela ponta continua inteiro para quem ainda o segura; o anel, a
//! âncora e a lacuna não sabem disso. No kernel, assim leem os relatórios
//! da auditoria, a declaração que cita uma decisão, a cópia para o journal
//! e a compactação — a cópia decide com a trava o que cabe no registro do
//! journal pelo [`tamanho_codificado`], que só soma tamanhos, e codifica
//! depois —; só o relatório que confere a cadeia — sem memória para a
//! fotografia, com um anel maior que o lugar dela ou no post-mortem —
//! refaz os elos com ela.
//!
//! Do outro lado, quem anexa pode montar o registro e pedir a memória dele
//! antes da trava ([`Preparado`]); com ela, [`Cadeia::anexar_preparado`] só
//! dá a sequência, o tempo, o anterior e o elo — o elo é a conta que não
//! sai dali: ele é o do anterior, e o anterior só existe quando o registro
//! de antes entrou —, e devolve o registro que saiu pela ponta, para quem
//! anexa soltá-lo depois de soltar a trava. Assim anexa o gate.
//!
//! O boot também: a cadeia que o journal refaz recebe cada registro já
//! montado ([`Lido`], pelo [`Cadeia::repor_lido`]) e cada lacuna trocando o
//! anel por um vazio reservado antes ([`Anel`], pelo
//! [`Cadeia::pular_trocando`]); e a adoção continua a cadeia do journal com
//! a do boot tirando dela os registros em vez de copiá-los
//! ([`Cadeia::continuar_tirando_de`]) — o que sai pela ponta, ou o que
//! alguém ainda segura, vai para um vetor reservado antes, e é solto
//! depois da trava. [`Cadeia::anexar`], [`Cadeia::repor`],
//! [`Cadeia::pular`] e [`Cadeia::continuar_com`] pedem e devolvem a memória
//! ali mesmo: o kernel não os usa mais com a trava, e eles ficam como a
//! referência que os testes comparam. A ordem, os elos e o formato são os
//! de sempre: o que muda é só onde a memória é pedida e devolvida.
//!
//! # O tempo não volta
//!
//! O tempo de um registro nunca é menor que o do anterior: o anel o sobe
//! até lá, se for preciso. Com o tempo lógico da persistência — o relógio
//! civil com o piso do journal — isso só acontece com os registros de um
//! boot feitos antes de o journal ser lido, e garante que uma cadeia que
//! atravessa boots nunca anda para trás no tempo. A reposição recusa um
//! tempo que volte: ele não sai de um journal autêntico.

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use blake2::{Blake2s256, Digest};

use crate::codigo::Codigo;

/// O rótulo do elo, para ele nunca coincidir com outro resumo do sistema.
///
/// A v2 acrescentou o titular e a sessão de pessoa: um elo da v1 não é
/// refeito pela conta da v2, e nem deve ser.
const ROTULO: &[u8] = b"Duke auditoria v2";

/// O elo antes do primeiro registro.
pub const GENESE: [u8; 32] = [0; 32];

/// O maior detalhe, em bytes.
pub const MAIOR_DETALHE: usize = 96;

/// O maior identificador de quem agiu — o `agente` de um registro —, em
/// bytes: o de uma operação de quórum, que grava em nome de todas as
/// credenciais que assinaram, pelo nome, com `+` entre eles
/// (`adm-1+adm-2`). O maior grupo ([`crate::arquivo::MAIOR_GRUPO`]
/// credenciais), cada uma com o maior nome ([`crate::arquivo::MAIOR_NOME`]
/// bytes), chega a ele: 527 bytes. Todo outro identificador é um nome só —
/// de agente, de administrador, de dispositivo, de serviço — ou
/// `pessoa:<16 hex>`, e cabe com folga.
///
/// Não corta nada, e o registro não muda por ele: é o teto que quem lê a
/// auditoria reserva para o identificador — o tecido de segurança, que lê
/// cada registro de `audit.tail` (ver `seguranca::evento`). O kernel
/// confere, ao compilar, que o identificador do maior quórum cabe aqui: um
/// leitor com um teto menor não leria o registro de um quórum grande.
pub const MAIOR_AGENTE: usize =
    crate::arquivo::MAIOR_GRUPO as usize * (crate::arquivo::MAIOR_NOME + 1) - 1;

/// O que fica, na descrição do programa que pediu, no lugar do nome — e do
/// editor — que [`detalhe_composto`] tirou acima do teto; e, no fim de um
/// texto que perdeu o fim, no lugar das palavras que saíram (ver
/// [`MARCA_DO_CORTE`]). Nenhum nome de programa nem de editor é `?`: os
/// dois são de `a-z`, `0-9`, `-`, `_` e `.`. Por isso a descrição abreviada
/// nunca é a inteira de outro programa — ver [`descricao_abreviada`] —, e o
/// texto cortado nunca termina num nome, nem num número, que não estava lá.
pub const OMITIDO: &str = "?";

/// O fim de um texto que [`detalhe_composto`] cortou no teto: um espaço e
/// [`OMITIDO`], depois da última palavra que coube inteira. Quem lê o
/// texto para reconhecer o que ele diz tira a marca antes — ver
/// [`crate::procedencia::Falta::do_motivo`].
pub const MARCA_DO_CORTE: &str = " ?";

/// O método do registro da morte de um processo por uma falha selecionada —
/// a leitura de um contador ou uma instrução privilegiada — e do resumo das
/// que o limite de frequência suprimiu (a AUD-FALHA, decidida em
/// 30/11/2026). É do kernel, que o grava pelo coletor, depois da morte; não
/// é um comando, nem uma permissão ([`crate::Permissao::de_nome`] não o
/// conhece), e o registro não é uma decisão: nada é permitido nem negado
/// por ele. A cadeia, o `audit.verify` e a reconstrução do boot o tratam
/// como a qualquer outro registro — o formato não muda.
///
/// O nome não é reservado: um pedido com ele — de um processo, de um
/// agente, de outro dispositivo — é um método desconhecido, e fica como o
/// `INVALID_ARGUMENT` de quem pediu, sem recurso, com o mesmo método. A
/// morte se reconhece pelo método **e** pelo código `ERROR`, que nenhum
/// pedido escreve com este nome.
pub const MORTE_POR_FALHA: &str = "process.fault";

/// Quantos dígitos hexadecimais do começo do resumo do executável a
/// descrição de um programa leva — `<nome> <resumo>[ de <editor>]`: 16, os
/// oito primeiros bytes do BLAKE2s, 64 bits. Ver [`comeco_do_resumo`].
///
/// Eram 8, 32 bits ([`DIGITOS_DO_RESUMO_ANTIGO`]): com o mesmo nome e o
/// mesmo editor, dois executáveis com os mesmos quatro primeiros bytes do
/// resumo tinham a mesma descrição, byte a byte — uma segunda pré-imagem de
/// uns 2^32 resumos (o achado 9 do adversário do passo 1; o A9-RESUMO). Com
/// 64 bits, ela custa uns 2^64. A descrição diz a mesma coisa, com mais
/// bits; o texto do detalhe não é contrato.
pub const DIGITOS_DO_RESUMO: usize = 16;

/// Quantos dígitos do resumo a descrição de um programa levava antes do
/// A9-RESUMO: 8. As descrições gravadas assim ficam no journal da
/// auditoria, e quem lê uma descrição — [`resumo_da_descricao`],
/// [`editor_da_descricao`], [`detalhe_composto`] ao compor de novo — as
/// reconhece como reconhece as de [`DIGITOS_DO_RESUMO`]. O kernel não
/// escreve mais nenhuma.
pub const DIGITOS_DO_RESUMO_ANTIGO: usize = 8;

/// O começo do `resumo` de um executável como a descrição de um programa o
/// escreve: os [`DIGITOS_DO_RESUMO`] primeiros dígitos hexadecimais, em
/// minúsculas — os do nascimento de um código selado (`codigo <resumo> de
/// <editor>`) também. A mesma conta para quem escreve e para quem confere
/// o que foi escrito.
pub fn comeco_do_resumo(resumo: &[u8; 32]) -> String {
    const DIGITOS: &[u8; 16] = b"0123456789abcdef";
    let mut texto = String::with_capacity(DIGITOS_DO_RESUMO);
    for &b in &resumo[..DIGITOS_DO_RESUMO / 2] {
        texto.push(char::from(DIGITOS[usize::from(b >> 4)]));
        texto.push(char::from(DIGITOS[usize::from(b & 0xf)]));
    }
    texto
}

/// Se `resumo` tem a forma do começo de um resumo numa descrição: 16
/// dígitos hexadecimais em minúsculas — ou os 8 de uma descrição gravada
/// antes do A9-RESUMO ([`DIGITOS_DO_RESUMO_ANTIGO`]). Nenhum outro tamanho:
/// o pedaço de um resumo não é o resumo de ninguém.
fn forma_do_resumo(resumo: &str) -> bool {
    matches!(resumo.len(), DIGITOS_DO_RESUMO | DIGITOS_DO_RESUMO_ANTIGO)
        && resumo
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// O detalhe de um registro, composto: quem pediu, quando foi um processo
/// (`pelo`, o processo e o programa), o `texto` e a `citacao` no fim — o
/// número da decisão que uma execução cita. É o formato de sempre: `pelo`
/// sozinho, `pelo: texto` ou `texto`, com a citação colada no texto.
///
/// # Acima do teto
///
/// Acima de [`MAIOR_DETALHE`], o detalhe encolhe aqui, com a citação ou
/// sem ela, e nunca chega ao corte do anel ([`Cadeia::anexar`]), que leva o
/// fim às cegas. A citação fica inteira no fim: um pedaço do número é o
/// número de outro registro. O que encolhe é o que vem antes dela, e nesta
/// ordem — cada passo só quando o anterior não bastou:
///
/// 1. o **nome** do programa sai da descrição de quem pediu: `pelo
///    processo N (<nome> <resumo> de <editor>)` vira `pelo processo N (?
///    <resumo> de <editor>)`. O nome é o que o programa diz ser, escolhido
///    por quem o escreveu, até 32 bytes: um nome longo não tira da
///    auditoria nem o texto nem quem selou o código;
/// 2. o **editor** sai também: `(? <resumo> de ?)`. O `de` fica — o código
///    de fora da imagem não passa pelo da imagem;
/// 3. o **texto** perde o fim, numa fronteira de palavra: o corte recua até
///    o espaço antes da palavra que não coube, e [`MARCA_DO_CORTE`] fica no
///    lugar do que saiu — `…no editor ?`, `…de ?`. Nenhuma palavra fica pela
///    metade: o pedaço de um nome é o nome válido de outro editor ou
///    programa, e o de um número, outro número. Um texto de uma palavra só,
///    maior que o lugar, vira [`OMITIDO`].
///
/// O texto vem antes da descrição porque é ele que diz o que o registro
/// conta, e quem lê a auditoria o reconhece — o NSF vê o código adulterado
/// pelo motivo (ver [`crate::procedencia::Falta::do_motivo`]), a recusa do
/// manifesto por `o manifesto nao declara`, o nascimento pelo `processo N
/// lancado` e pelo `filho N` —, e o `)` da descrição, mesmo abreviada, é o
/// que diz de que processo o registro é. O começo do resumo — o que o
/// programa **é** — fica sempre, e o lugar do que saiu fica com
/// [`OMITIDO`]: a abreviada nunca é a descrição inteira de outro programa,
/// nem a de um código da imagem. Quem pediu sem a forma `pelo processo N
/// (…)` com o resumo — a relação de outro dispositivo, o processo
/// `(kernel)` ou `(sem imagem)` — não encolhe: o texto encolhe direto.
///
/// # Com e sem citação
///
/// A regra é a mesma. Com a citação — a execução de uma decisão —, a
/// descrição inteira está no registro da decisão que ela aponta. Sem
/// citação — a decisão do gate, a bifurcação, o pedido inválido —, a
/// decisão que permite tem o texto vazio e guarda a descrição inteira
/// sempre que ela cabe no teto; o `pelo` sozinho passa dele só no código de
/// fora da imagem com nome e editor longos, e então vai abreviado, com o
/// `)`. A recusa guarda o motivo antes da descrição: é ele que diz o que
/// faltou.
///
/// Quem confere uma decisão pelo começo do detalhe — a âncora de uma
/// declaração, `autorizacao::decisao_de_quem_pede` no kernel — a compara
/// com o `pelo` inteiro: um registro abreviado não serve de âncora, e o
/// processo cuja descrição passa do teto não se ancora em decisão
/// nenhuma — como já não se ancorava quando o anel cortava a decisão dele.
///
/// Um `pelo` que não cabe nem com o texto todo omitido — o kernel não
/// escreve um: o maior, abreviado, tem 60 bytes — perde o fim numa
/// fronteira de caractere, antes da citação.
///
/// # O pior caso, medido
///
/// Com o resumo de 16 dígitos ([`DIGITOS_DO_RESUMO`]), o maior `pelo` — o
/// nome e o editor de 32 bytes, o fio de 20 dígitos — tem 122 bytes; sem o
/// nome, 91, e cabe sozinho: a decisão que permite, de texto vazio, nunca
/// perde o editor; sem o nome e o editor, 60 (55 no código da imagem, sem
/// o `de`). Ao lado da descrição toda encolhida e da citação `; decisao
/// D`, o texto tem 44 − F − D bytes no código de fora (49 − F − D no da
/// imagem), com F e D os dígitos do fio e da decisão: o motivo de toda falta
/// da procedência — o começo essencial dele e a marca, 24 bytes no maior —
/// fica reconhecido enquanto F + D ≤ 20, um fio de 7 dígitos e uma decisão
/// de 13, por exemplo. Com o resumo de 8 dígitos eram 8 bytes a mais — F +
/// D ≤ 28 —, e o maior `pelo` tinha 114, 83 e 52 bytes. No pior de todos, o
/// fio e a decisão de 20 dígitos, o motivo fica na primeira palavra, com a
/// marca; com 8, ficava nas duas ou três primeiras — nas duas larguras, sem
/// o começo essencial: o detalhe cabe sempre, e o que encolhe é o texto.
///
/// Quem reconhece um texto pelo **fim** dele — o número de uma regra, o
/// fio de um filho — o perde primeiro: o NSF lê o bloqueio do firewall e o
/// nascimento também nas formas cortadas, e diz até onde cada um vale
/// (`seguranca::evento::bloqueio_do_firewall`; o lote B2 do #448).
pub fn detalhe_composto(pelo: Option<&str>, texto: &str, citacao: &str) -> String {
    let inteiro = composto(pelo, texto, citacao);
    if inteiro.len() <= MAIOR_DETALHE || citacao.len() > MAIOR_DETALHE {
        return inteiro;
    }
    // A descrição do programa encolhe antes do texto: o nome, depois o
    // editor — cada passo só se o anterior não coube.
    let mut pelo = pelo.map(String::from);
    for sem_o_editor in [false, true] {
        let Some(curto) = pelo.as_deref().and_then(|p| abreviado(p, sem_o_editor)) else {
            continue;
        };
        let d = composto(Some(&curto), texto, citacao);
        if d.len() <= MAIOR_DETALHE {
            return d;
        }
        pelo = Some(curto);
    }
    // Ainda acima do teto: o texto perde o fim numa fronteira de palavra, e
    // a citação fica inteira. O lugar do texto é o que sobra de quem pediu
    // — com o `: ` — e da citação.
    let de_quem_pediu = pelo.as_deref().map_or(0, |p| p.len() + ": ".len());
    if let Some(lugar) = MAIOR_DETALHE.checked_sub(de_quem_pediu + citacao.len())
        && lugar >= OMITIDO.len()
    {
        return composto(pelo.as_deref(), &sem_o_fim(texto, lugar), citacao);
    }
    // Quem pediu não cabe nem sem o texto: perde o fim, antes da citação.
    let inteiro = composto(pelo.as_deref(), texto, citacao);
    let mut antes = String::from(&inteiro[..inteiro.len() - citacao.len()]);
    let mut fim = MAIOR_DETALHE - citacao.len();
    while !antes.is_char_boundary(fim) {
        fim -= 1;
    }
    antes.truncate(fim);
    antes.push_str(citacao);
    antes
}

/// `texto` sem o fim, em até `lugar` bytes — `texto` não cabe nele, e o
/// lugar tem pelo menos o de [`OMITIDO`]: as palavras inteiras que cabem
/// com [`MARCA_DO_CORTE`] depois delas, ou só [`OMITIDO`], quando nem a
/// primeira cabe. A palavra vai até o espaço: o corte cai sempre num
/// espaço, que é ASCII — uma fronteira de caractere.
fn sem_o_fim(texto: &str, lugar: usize) -> String {
    let fim = texto
        .bytes()
        .enumerate()
        .take_while(|&(i, _)| i + MARCA_DO_CORTE.len() <= lugar)
        .filter(|&(_, b)| b == b' ')
        .map(|(i, _)| i)
        .last();
    match fim
        .map(|i| texto[..i].trim_end_matches(' '))
        .filter(|antes| !antes.is_empty())
    {
        Some(antes) => alloc::format!("{antes}{MARCA_DO_CORTE}"),
        None => String::from(OMITIDO),
    }
}

/// `pelo: texto`, com a citação colada no texto — o formato de sempre, sem
/// teto.
fn composto(pelo: Option<&str>, texto: &str, citacao: &str) -> String {
    let corpo = alloc::format!("{texto}{citacao}");
    match pelo {
        Some(p) if corpo.is_empty() => String::from(p),
        Some(p) => alloc::format!("{p}: {corpo}"),
        None => corpo,
    }
}

/// `pelo`, com a descrição do programa abreviada: o nome no lugar de
/// [`OMITIDO`] e, com `sem_o_editor`, o editor também. `None` quando não
/// muda nada, ou quando `pelo` não é `pelo processo N (<descrição>)` com
/// uma descrição que tem o resumo — ver [`resumo_e_editor`].
fn abreviado(pelo: &str, sem_o_editor: bool) -> Option<String> {
    let (fio, descricao) = do_processo(pelo)?;
    let (resumo, editor) = resumo_e_editor(descricao)?;
    let editor = if sem_o_editor {
        editor.map(|_| OMITIDO)
    } else {
        editor
    };
    let mut curto = alloc::format!("pelo processo {fio} ({OMITIDO} {resumo}");
    if let Some(e) = editor {
        curto.push_str(" de ");
        curto.push_str(e);
    }
    curto.push(')');
    (curto != pelo).then_some(curto)
}

/// O fio e a descrição do programa de `pelo processo <fio> (<descrição>)`,
/// a forma com que o kernel grava um processo.
fn do_processo(pelo: &str) -> Option<(&str, &str)> {
    let (fio, descricao) = pelo.strip_prefix("pelo processo ")?.split_once(" (")?;
    let descricao = descricao.strip_suffix(')')?;
    let fio_certo = !fio.is_empty() && fio.bytes().all(|b| b.is_ascii_digit());
    (fio_certo && !descricao.contains(['(', ')'])).then_some((fio, descricao))
}

/// O começo do resumo e o editor de uma descrição de programa com imagem:
/// `<nome> <resumo>[ de <editor>]`, em que o nome pode ser `sem
/// manifesto`, ou [`OMITIDO`] numa já abreviada, e o resumo tem 16 dígitos
/// — ou 8, numa descrição gravada antes do A9-RESUMO ([`forma_do_resumo`]).
/// `None` para a descrição sem resumo — `kernel`, `sem imagem` — e para o
/// que não tem essa forma.
fn resumo_e_editor(descricao: &str) -> Option<(&str, Option<&str>)> {
    let depois_do_nome = match descricao.strip_prefix("sem manifesto ") {
        Some(resto) => resto,
        None => descricao.split_once(' ')?.1,
    };
    let (resumo, editor) = match depois_do_nome.split_once(' ') {
        None => (depois_do_nome, None),
        Some((resumo, resto)) => (resumo, Some(resto.strip_prefix("de ")?)),
    };
    let editor_certo = editor.is_none_or(|e| !e.is_empty() && !e.contains(' '));
    (forma_do_resumo(resumo) && editor_certo).then_some((resumo, editor))
}

/// Se a descrição de um programa — a de `pelo processo N (<descrição>)` —
/// é uma que [`detalhe_composto`] abreviou: o nome, ou também o editor, no
/// lugar de [`OMITIDO`]. A descrição inteira nunca é: nenhum nome é `?`.
///
/// Quem lê a auditoria a usa para não tomar a abreviada por outro programa:
/// é o mesmo processo, com o programa que o registro da decisão citada
/// descreve inteiro.
pub fn descricao_abreviada(descricao: &str) -> bool {
    descricao.split(' ').any(|parte| parte == OMITIDO)
}

/// O começo do resumo — os 16 dígitos hexadecimais ([`DIGITOS_DO_RESUMO`]),
/// ou os 8 de uma descrição gravada antes do A9-RESUMO
/// ([`DIGITOS_DO_RESUMO_ANTIGO`]) — da descrição de um programa com imagem,
/// inteira ou abreviada: `<nome> <resumo>[ de <editor>]`, `sem manifesto
/// <resumo>…` ou `? <resumo>…`. `None` para a descrição sem resumo —
/// `kernel`, `sem imagem` — e para o que não tem essa forma, também a de um
/// resumo de outro tamanho.
///
/// É o que o programa **é**, e fica na abreviada: quem lê a auditoria
/// compara uma descrição abreviada com a inteira que já conhece por ele —
/// o mesmo resumo é o mesmo programa; outro resumo, outro programa. Um
/// resumo de 8 e um de 16 se comparam pelos 8 do começo: é o que o de 8
/// diz — ver `seguranca::grafo`.
pub fn resumo_da_descricao(descricao: &str) -> Option<&str> {
    resumo_e_editor(descricao).map(|(resumo, _)| resumo)
}

/// O editor da descrição de um programa com imagem, inteira ou abreviada —
/// o que vem depois do ` de ` —: `Some(None)` para a descrição sem `de` (o
/// código da imagem), `Some(Some(editor))` para a do código de fora — o
/// editor, ou [`OMITIDO`] na abreviada que o tirou —, e `None` para o que
/// não tem a forma de [`resumo_da_descricao`].
///
/// O resumo tem 64 bits — 32 numa descrição de antes do A9-RESUMO —: dois
/// programas com o mesmo nome, o mesmo editor e os mesmos oito primeiros
/// bytes do resumo têm a mesma descrição. Quem compara uma abreviada com a
/// que já conhece confere também o `de` e o editor — ver
/// `seguranca::grafo`.
pub fn editor_da_descricao(descricao: &str) -> Option<Option<&str>> {
    resumo_e_editor(descricao).map(|(_, editor)| editor)
}

/// Que tipo de identidade agiu.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Titular {
    /// O próprio kernel, no boot: carregar a chave, o registro e a política.
    Kernel = 0,
    /// Um processo do sistema — o servidor de janelas, o Terminal.
    Sistema = 1,
    /// A serial: o canal de controle e emergência, sem identidade de pessoa.
    Serial = 2,
    /// Um agente, pela chave que provou o aperto.
    Agente = 3,
    /// Uma pessoa do registro, pela sessão que abriu com a credencial dela.
    Pessoa = 4,
    /// Um administrador, pela prova de uma operação administrativa.
    Administrador = 5,
    /// Ninguém ainda: uma porta sem aperto, um console sem login.
    Anonimo = 6,
    /// Um serviço do sistema com identidade própria — o tecido de
    /// segurança, `nsf`, e o de hora, `hora` —, pelo papel que a linha
    /// `servico` da política lhe dá. Entrou depois dos outros, no fim: o
    /// número de cada um é o que já está nos journals.
    Servico = 7,
    /// Outro dispositivo, pela chave que provou o aperto do enlace e pela
    /// relação dele com uma pessoa desta máquina — um pedido remoto. Também
    /// no fim, pelo mesmo motivo.
    Dispositivo = 8,
}

impl Titular {
    /// Todos, na ordem do número.
    pub const TODOS: [Titular; 9] = [
        Titular::Kernel,
        Titular::Sistema,
        Titular::Serial,
        Titular::Agente,
        Titular::Pessoa,
        Titular::Administrador,
        Titular::Anonimo,
        Titular::Servico,
        Titular::Dispositivo,
    ];

    /// O nome, como `audit.tail` o escreve.
    pub const fn nome(self) -> &'static str {
        match self {
            Titular::Kernel => "kernel",
            Titular::Sistema => "system",
            Titular::Serial => "serial",
            Titular::Agente => "agent",
            Titular::Pessoa => "person",
            Titular::Administrador => "admin",
            Titular::Anonimo => "anonymous",
            Titular::Servico => "service",
            Titular::Dispositivo => "device",
        }
    }

    /// O caminho de volta de [`Titular::nome`].
    pub fn de_nome(nome: &str) -> Option<Titular> {
        Titular::TODOS.into_iter().find(|t| t.nome() == nome)
    }
}

/// O que um registro diz, antes de entrar na cadeia.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Evento {
    pub ts_ms: u64,
    pub titular: Titular,
    /// A sessão do canal: a serial, uma porta, ou a da autoridade local.
    pub sessao: u8,
    /// A sessão de pessoa, sorteada no login. Só para [`Titular::Pessoa`],
    /// e para o login recusado de um console, que diz qual console era.
    pub sessao_de_pessoa: Option<[u8; 8]>,
    /// O identificador de quem agiu: o nome do agente ou do administrador,
    /// `pessoa:<16 hex>`, `serial`, `kernel`.
    pub agente: String,
    pub chave: Option<[u8; 32]>,
    pub papel: String,
    pub metodo: String,
    pub recurso: String,
    pub codigo: Codigo,
    pub parametros: [u8; 32],
    pub detalhe: String,
}

/// Um registro na cadeia.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Registro {
    pub seq: u64,
    pub evento: Evento,
    /// O elo do registro anterior.
    pub anterior: [u8; 32],
    /// O elo deste.
    pub elo: [u8; 32],
}

/// O BLAKE2s dos parâmetros de um pedido.
pub fn resumo_dos_parametros(parametros: &[u8]) -> [u8; 32] {
    Blake2s256::digest(parametros).into()
}

/// Um registro como vai para o journal: a sequência e o evento, campo a
/// campo, os variáveis com dois bytes de tamanho. O elo não vai: quem lê
/// refaz a conta, e um elo gravado seria só mais um campo a conferir.
pub fn codificar(seq: u64, e: &Evento) -> Vec<u8> {
    let mut v = Vec::with_capacity(tamanho_codificado(e));
    codificar_em(&mut v, seq, e);
    v
}

/// [`codificar`], acrescentando ao fim de `v` em vez de num vetor novo — a
/// mesma codificação, byte a byte: [`codificar`] é esta, num vetor do
/// tamanho certo, e não há outra.
///
/// # O lugar reservado
///
/// Com o lugar reservado antes — ao menos [`tamanho_codificado`] bytes
/// livres em `v` —, nada aqui pede memória: são só cópias de campos para
/// dentro do que já existe. O journal codifica assim cada registro que
/// copiou do anel da auditoria — o ponteiro dele, com a trava na mão —,
/// num lugar só, esvaziado de um registro para o seguinte, já com a trava
/// solta: ver "A cópia", em `kernel/src/persistencia.rs`.
pub fn codificar_em(v: &mut Vec<u8>, seq: u64, e: &Evento) {
    // Os textos do kernel têm teto bem abaixo disso; o corte, se um dia
    // acontecer, fica numa fronteira de caractere, para o registro
    // continuar se lendo — ver [`corte_do_texto`].
    fn texto(v: &mut Vec<u8>, t: &str) {
        let n = corte_do_texto(t);
        v.extend_from_slice(&(n as u16).to_le_bytes());
        v.extend_from_slice(&t.as_bytes()[..n]);
    }
    v.extend_from_slice(&seq.to_le_bytes());
    v.extend_from_slice(&e.ts_ms.to_le_bytes());
    v.push(e.titular as u8);
    v.push(e.sessao);
    match &e.sessao_de_pessoa {
        Some(s) => {
            v.push(1);
            v.extend_from_slice(s);
        }
        None => v.push(0),
    }
    match &e.chave {
        Some(k) => {
            v.push(1);
            v.extend_from_slice(k);
        }
        None => v.push(0),
    }
    v.push(e.codigo as u8);
    v.extend_from_slice(&e.parametros);
    texto(v, &e.agente);
    texto(v, &e.papel);
    texto(v, &e.metodo);
    texto(v, &e.recurso);
    texto(v, &e.detalhe);
}

/// Quantos bytes de um texto vão ao journal: ele inteiro, ou cortado no
/// teto de um campo de dois bytes de tamanho, numa fronteira de caractere.
fn corte_do_texto(t: &str) -> usize {
    let mut n = t.len().min(u16::MAX as usize);
    while !t.is_char_boundary(n) {
        n -= 1;
    }
    n
}

/// O menor registro codificado: os campos fixos — a sequência, o tempo, o
/// titular, a sessão, as duas marcas de presença, o código e o resumo dos
/// parâmetros — e os cinco textos vazios, só com o tamanho.
pub const MENOR_CODIFICADO: usize = 8 + 8 + 1 + 1 + 1 + 1 + 1 + 32 + 5 * 2;

/// Quantos bytes [`codificar`] dá para `e`, sem codificar: a conta dos
/// mesmos campos, com o mesmo corte dos textos. É o que deixa quem copia
/// registros saber, registro a registro, se o próximo ainda cabe — no
/// kernel, com a trava da auditoria na mão: a conta só soma os tamanhos dos
/// campos —, e reservar o lugar antes.
pub fn tamanho_codificado(e: &Evento) -> usize {
    let texto = |t: &str| 2 + corte_do_texto(t);
    MENOR_CODIFICADO - 5 * 2
        + e.sessao_de_pessoa.map_or(0, |s| s.len())
        + e.chave.map_or(0, |k| k.len())
        + texto(&e.agente)
        + texto(&e.papel)
        + texto(&e.metodo)
        + texto(&e.recurso)
        + texto(&e.detalhe)
}

/// O caminho de volta de [`codificar`]. Recusa o que não termina
/// exatamente no fim, um titular ou um código que não existem, uma marca
/// de presença que não é 0 nem 1, e texto que não é UTF-8.
pub fn decodificar(b: &[u8]) -> Result<(u64, Evento), &'static str> {
    struct Leitor<'a>(&'a [u8]);
    impl<'a> Leitor<'a> {
        fn bytes(&mut self, n: usize) -> Result<&'a [u8], &'static str> {
            if self.0.len() < n {
                return Err("registro da auditoria cortado");
            }
            let (a, b) = self.0.split_at(n);
            self.0 = b;
            Ok(a)
        }
        fn u8(&mut self) -> Result<u8, &'static str> {
            Ok(self.bytes(1)?[0])
        }
        fn u64(&mut self) -> Result<u64, &'static str> {
            let mut a = [0u8; 8];
            a.copy_from_slice(self.bytes(8)?);
            Ok(u64::from_le_bytes(a))
        }
        fn opcional<const N: usize>(&mut self) -> Result<Option<[u8; N]>, &'static str> {
            match self.u8()? {
                0 => Ok(None),
                1 => {
                    let mut a = [0u8; N];
                    a.copy_from_slice(self.bytes(N)?);
                    Ok(Some(a))
                }
                _ => Err("marca de presenca invalida no registro da auditoria"),
            }
        }
        fn texto(&mut self) -> Result<String, &'static str> {
            let n = self.bytes(2)?;
            let n = u16::from_le_bytes([n[0], n[1]]) as usize;
            let t = core::str::from_utf8(self.bytes(n)?)
                .map_err(|_| "texto que nao e UTF-8 no registro da auditoria")?;
            Ok(String::from(t))
        }
    }
    let mut l = Leitor(b);
    let seq = l.u64()?;
    let ts_ms = l.u64()?;
    let titular = *Titular::TODOS
        .get(l.u8()? as usize)
        .ok_or("titular desconhecido no registro da auditoria")?;
    let sessao = l.u8()?;
    let sessao_de_pessoa = l.opcional::<8>()?;
    let chave = l.opcional::<32>()?;
    let codigo = *Codigo::TODOS
        .get(l.u8()? as usize)
        .ok_or("codigo desconhecido no registro da auditoria")?;
    let mut parametros = [0u8; 32];
    parametros.copy_from_slice(l.bytes(32)?);
    let evento = Evento {
        ts_ms,
        titular,
        sessao,
        sessao_de_pessoa,
        agente: l.texto()?,
        chave,
        papel: l.texto()?,
        metodo: l.texto()?,
        recurso: l.texto()?,
        codigo,
        parametros,
        detalhe: l.texto()?,
    };
    if !l.0.is_empty() {
        return Err("bytes sobrando no registro da auditoria");
    }
    Ok((seq, evento))
}

fn campo(h: &mut Blake2s256, bytes: &[u8]) {
    h.update((bytes.len() as u32).to_le_bytes());
    h.update(bytes);
}

/// O elo de um registro, dado o anterior.
///
/// A codificação é a mesma de [`crate::Politica`] para os dois lados: cada
/// campo variável com o tamanho na frente, para dois registros diferentes
/// nunca virarem os mesmos bytes.
pub fn elo(anterior: &[u8; 32], seq: u64, e: &Evento) -> [u8; 32] {
    let mut h = Blake2s256::new();
    h.update(ROTULO);
    h.update(anterior);
    h.update(seq.to_le_bytes());
    h.update(e.ts_ms.to_le_bytes());
    h.update([e.titular as u8]);
    h.update([e.sessao]);
    match &e.sessao_de_pessoa {
        Some(s) => {
            h.update([1]);
            h.update(s);
        }
        None => h.update([0]),
    }
    campo(&mut h, e.agente.as_bytes());
    match &e.chave {
        Some(k) => {
            h.update([1]);
            h.update(k);
        }
        None => h.update([0]),
    }
    campo(&mut h, e.papel.as_bytes());
    campo(&mut h, e.metodo.as_bytes());
    campo(&mut h, e.recurso.as_bytes());
    h.update([e.codigo as u8]);
    h.update(e.parametros);
    campo(&mut h, e.detalhe.as_bytes());
    h.finalize().into()
}

/// Os registros que perderam o anel antes de chegar ao journal: da
/// sequência `primeira` à `ultima`, e o elo da última.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lacuna {
    pub primeira: u64,
    pub ultima: u64,
    pub elo: [u8; 32],
}

/// O que falta gravar: a lacuna, se o anel perdeu algum registro antes de
/// ele ser gravado, e os registros que ainda estão no anel, em ordem.
pub struct AGravar<'a> {
    pub lacuna: Option<Lacuna>,
    pub registros: alloc::vec::Vec<&'a Registro>,
}

/// Um registro montado antes de a trava de quem guarda a cadeia ser
/// tomada: o evento com o detalhe já no teto, e a memória do registro já
/// pedida ao alocador. [`Cadeia::anexar_preparado`] o completa sem pedir
/// memória nenhuma — ver "O anel e a trava de quem o guarda", no começo do
/// módulo.
///
/// O `Arc` dele não tem outra referência: o campo é privado, e nada aqui o
/// clona antes de ele entrar no anel.
pub struct Preparado(Arc<Registro>);

impl Preparado {
    /// O registro de `evento`, ainda sem sequência, anterior e elo — que só
    /// a cadeia dá —, com o detalhe cortado no teto ([`MAIOR_DETALHE`]),
    /// numa fronteira de caractere.
    pub fn novo(mut evento: Evento) -> Preparado {
        if evento.detalhe.len() > MAIOR_DETALHE {
            let mut fim = MAIOR_DETALHE;
            while !evento.detalhe.is_char_boundary(fim) {
                fim -= 1;
            }
            evento.detalhe.truncate(fim);
        }
        Preparado(Arc::new(Registro {
            seq: 0,
            evento,
            anterior: GENESE,
            elo: GENESE,
        }))
    }
}

/// Um registro da auditoria lido do journal, com a memória dele já pedida —
/// fora da trava de quem refaz a cadeia —, ainda sem o anterior e o elo,
/// que só a cadeia dá. O par de [`Cadeia::repor_lido`].
///
/// O detalhe vem como estava no journal, sem corte: a reposição recusa o
/// que passa do teto, e não o conserta — consertar daria outro elo.
#[derive(Debug)]
pub struct Lido {
    seq: u64,
    /// Único: o campo é privado, e nada aqui o clona antes de ele entrar no
    /// anel.
    registro: Arc<Registro>,
}

impl Lido {
    /// O registro `seq` do journal, com o `evento` dele.
    pub fn novo(seq: u64, evento: Evento) -> Lido {
        Lido {
            seq,
            registro: Arc::new(Registro {
                seq: 0,
                evento,
                anterior: GENESE,
                elo: GENESE,
            }),
        }
    }
}

/// Um anel vazio, com o lugar de uma cadeia reservado: o que
/// [`Cadeia::pular_trocando`] põe no lugar do anel que uma lacuna esvazia,
/// e o anel que volta dela, com os registros que a lacuna tirou da cadeia.
#[derive(Debug)]
pub struct Anel(VecDeque<Arc<Registro>>);

impl Anel {
    /// Um anel vazio com o lugar de `capacidade` registros reservado — o
    /// de [`Cadeia::nova`].
    pub fn vazio(capacidade: usize) -> Anel {
        Anel(VecDeque::with_capacity(capacidade.max(1)))
    }

    /// Quantos registros ele guarda.
    pub fn guardados(&self) -> usize {
        self.0.len()
    }
}

/// A cadeia, num anel.
pub struct Cadeia {
    /// Cada registro num [`Arc`], que nunca muda depois de entrar: quem lê
    /// copia o ponteiro — ver "O anel e a trava de quem o guarda".
    registros: VecDeque<Arc<Registro>>,
    capacidade: usize,
    /// O elo do último que saiu pela ponta; [`GENESE`] enquanto nenhum saiu.
    ancora: [u8; 32],
    proximo_seq: u64,
    /// O tempo do último registro, mesmo que ele tenha saído do anel.
    ultimo_ts: u64,
}

impl Cadeia {
    /// Uma cadeia vazia que guarda até `capacidade` registros. O lugar dos
    /// ponteiros do anel cheio — um ponteiro por registro — é reservado
    /// aqui, inteiro: anexar nunca faz o anel crescer — e pedir memória —
    /// com a trava na mão. Por isso `nova` pede memória, e uma capacidade
    /// que não cabe no endereçamento é um pânico, como a de todo vetor; quem
    /// tem uma trava cria a cadeia antes de tomá-la.
    pub fn nova(capacidade: usize) -> Cadeia {
        let capacidade = capacidade.max(1);
        Cadeia {
            registros: VecDeque::with_capacity(capacidade),
            capacidade,
            ancora: GENESE,
            proximo_seq: 1,
            ultimo_ts: 0,
        }
    }

    /// A cabeça: o elo do último registro.
    pub fn cabeca(&self) -> [u8; 32] {
        self.registros.back().map_or(self.ancora, |r| r.elo)
    }

    /// O número do último registro, zero sem nenhum.
    pub fn ultima_seq(&self) -> u64 {
        self.proximo_seq - 1
    }

    /// O elo de onde a janela guardada parte.
    pub fn ancora(&self) -> [u8; 32] {
        self.ancora
    }

    /// Acrescenta um registro e devolve o número dele. A memória do registro
    /// é pedida aqui, e o que sai pela ponta, com o anel cheio, é solto aqui
    /// — quem tem uma trava na mão e não quer pedir nem devolver memória com
    /// ela prepara o registro antes ([`Preparado`]) e usa
    /// [`Cadeia::anexar_preparado`].
    pub fn anexar(&mut self, evento: Evento) -> u64 {
        let (seq, saiu) = self.anexar_preparado(Preparado::novo(evento));
        drop(saiu);
        seq
    }

    /// Acrescenta o registro preparado e devolve o número dele e o registro
    /// que saiu pela ponta — com o anel cheio —, para quem anexa soltá-lo
    /// depois de soltar a trava.
    ///
    /// Nada aqui pede ou devolve memória: o lugar do registro veio com o
    /// [`Preparado`] — o `Arc` dele é único, e [`Arc::make_mut`] num `Arc`
    /// único só dá a referência, sem copiar —, o do ponteiro no anel foi
    /// reservado em [`Cadeia::nova`], e o que sai é devolvido a quem chamou.
    /// A conta é a de sempre: o tempo que não volta, a sequência seguinte, o
    /// anterior — a cabeça —, e o elo.
    #[must_use = "o registro que saiu pela ponta é solto por quem anexa, depois de soltar a trava"]
    pub fn anexar_preparado(&mut self, preparado: Preparado) -> (u64, Option<Arc<Registro>>) {
        let Preparado(mut novo) = preparado;
        let anterior = self.cabeca();
        let seq = self.proximo_seq;
        let r = Arc::make_mut(&mut novo);
        // O tempo não volta: um registro feito antes de o piso do relógio
        // ser conhecido sobe até o do anterior.
        r.evento.ts_ms = r.evento.ts_ms.max(self.ultimo_ts);
        self.ultimo_ts = r.evento.ts_ms;
        r.seq = seq;
        r.anterior = anterior;
        r.elo = elo(&anterior, seq, &r.evento);
        let saiu = if self.registros.len() == self.capacidade {
            self.registros.pop_front()
        } else {
            None
        };
        if let Some(s) = &saiu {
            self.ancora = s.elo;
        }
        self.registros.push_back(novo);
        self.proximo_seq += 1;
        (seq, saiu)
    }

    /// Repõe um registro lido do journal, no boot: a sequência tem de ser a
    /// seguinte, o tempo não pode voltar, e o detalhe cabe no teto. Um
    /// journal autêntico nunca traz outra coisa — a cadeia foi gravada por
    /// [`Cadeia::anexar`] —, e o que não confere é recusado, e não
    /// consertado: consertar daria outro elo.
    ///
    /// No kernel, o boot repõe pelo [`Cadeia::repor_lido`] — a mesma conta,
    /// com o registro montado fora da trava —; esta fica como a referência
    /// dos testes.
    pub fn repor(&mut self, seq: u64, evento: Evento) -> Result<(), &'static str> {
        if seq != self.proximo_seq {
            return Err("registro da auditoria fora de sequencia");
        }
        if evento.ts_ms < self.ultimo_ts {
            return Err("registro da auditoria com o tempo voltando");
        }
        if evento.detalhe.len() > MAIOR_DETALHE {
            return Err("registro da auditoria com detalhe maior que o teto");
        }
        self.anexar(evento);
        Ok(())
    }

    /// [`Cadeia::repor`] com o registro montado fora: as mesmas
    /// conferências, na mesma ordem, e o mesmo anexar. Nada aqui pede
    /// memória; o registro que sai pela ponta, com o anel cheio, volta a
    /// quem repôs, para ele o soltar depois de soltar a trava. Recusado, o
    /// lido volta também, inteiro, e a cadeia não muda.
    pub fn repor_lido(
        &mut self,
        lido: Lido,
    ) -> Result<Option<Arc<Registro>>, (&'static str, Lido)> {
        if lido.seq != self.proximo_seq {
            return Err(("registro da auditoria fora de sequencia", lido));
        }
        if lido.registro.evento.ts_ms < self.ultimo_ts {
            return Err(("registro da auditoria com o tempo voltando", lido));
        }
        if lido.registro.evento.detalhe.len() > MAIOR_DETALHE {
            return Err(("registro da auditoria com detalhe maior que o teto", lido));
        }
        // No teto: o `Preparado` só não cortaria nada — e o `Arc` é único.
        let (_, saiu) = self.anexar_preparado(Preparado(lido.registro));
        Ok(saiu)
    }

    /// Repõe uma lacuna lida do journal: os registros de `l.primeira` a
    /// `l.ultima` não foram gravados, e a cadeia continua do elo do último
    /// deles. A janela recomeça ali, como depois da âncora do anel.
    pub fn pular(&mut self, l: Lacuna) -> Result<(), &'static str> {
        if l.primeira != self.proximo_seq || l.ultima < l.primeira {
            return Err("lacuna da auditoria fora de sequencia");
        }
        self.registros.clear();
        self.ancora = l.elo;
        self.proximo_seq = l.ultima + 1;
        Ok(())
    }

    /// [`Cadeia::pular`] sem devolver memória: o anel que a lacuna esvazia
    /// troca de lugar com o `vazio`, e volta a quem pulou, com os registros
    /// que ainda tinha, para ele os soltar depois de soltar a trava. Um
    /// `vazio` que não está vazio, ou sem o lugar da cadeia reservado, não
    /// entra — o anel deixaria de ter o lugar reservado, e anexar o faria
    /// crescer —: o anel é esvaziado ali mesmo, como em [`Cadeia::pular`],
    /// e o `vazio` volta como veio. Recusada, a lacuna não muda nada, e o
    /// `vazio` volta também.
    pub fn pular_trocando(&mut self, l: Lacuna, vazio: Anel) -> Result<Anel, (&'static str, Anel)> {
        if l.primeira != self.proximo_seq || l.ultima < l.primeira {
            return Err(("lacuna da auditoria fora de sequencia", vazio));
        }
        let Anel(mut anel) = vazio;
        if anel.is_empty() && anel.capacity() >= self.capacidade {
            core::mem::swap(&mut self.registros, &mut anel);
        } else {
            self.registros.clear();
        }
        self.ancora = l.elo;
        self.proximo_seq = l.ultima + 1;
        Ok(Anel(anel))
    }

    /// O que falta gravar depois da sequência `gravada`: uma lacuna, se o
    /// anel já perdeu registros posteriores a ela, e os que ele ainda tem.
    pub fn a_gravar(&self, gravada: u64) -> AGravar<'_> {
        AGravar {
            lacuna: self.lacuna_depois_de(gravada),
            registros: self.guardados_depois_de(gravada).collect(),
        }
    }

    /// A lacuna depois da sequência `gravada`: os registros posteriores a
    /// ela que o anel já perdeu — do seguinte a ela até o de antes do
    /// primeiro guardado, com o elo deste último, que é a âncora —, ou
    /// `None`, se o anel não perdeu nenhum.
    pub fn lacuna_depois_de(&self, gravada: u64) -> Option<Lacuna> {
        let primeira_no_anel = self.registros.front().map_or(self.proximo_seq, |r| r.seq);
        // A seguinte à gravada, sem dar a volta: quem grava nunca passa da
        // última, mas a função é pública, e `u64::MAX` não tem seguinte —
        // nem lacuna depois dele.
        let seguinte = gravada.saturating_add(1);
        (seguinte < primeira_no_anel).then_some(Lacuna {
            primeira: seguinte,
            ultima: primeira_no_anel - 1,
            elo: self.ancora,
        })
    }

    /// Os registros guardados de sequência maior que `gravada`, do mais
    /// antigo ao mais novo — os mesmos que o filtro pela sequência daria,
    /// sem passar pelos de antes: as sequências da janela são seguidas, e o
    /// primeiro deles fica à distância de `gravada + 1` ao primeiro
    /// guardado. Nada aqui pede memória.
    pub fn guardados_depois_de(&self, gravada: u64) -> impl Iterator<Item = &Registro> {
        self.compartilhados_depois_de(gravada).map(|r| &**r)
    }

    /// Os mesmos de [`Cadeia::guardados_depois_de`], como os `Arc` do anel:
    /// para quem copia os ponteiros com a trava na mão e lê os registros
    /// depois de soltá-la. Nada aqui pede memória.
    pub fn compartilhados_depois_de(&self, gravada: u64) -> impl Iterator<Item = &Arc<Registro>> {
        self.registros.range(self.posicao_depois_de(gravada)..)
    }

    /// Os registros guardados de sequência até `gravada`, inclusive, do
    /// mais antigo ao mais novo: o começo da janela. Nada aqui pede memória.
    pub fn guardados_ate(&self, gravada: u64) -> impl Iterator<Item = &Registro> {
        self.compartilhados_ate(gravada).map(|r| &**r)
    }

    /// Os mesmos de [`Cadeia::guardados_ate`], como os `Arc` do anel: para
    /// quem copia os ponteiros com a trava na mão e lê os registros depois
    /// de soltá-la. Nada aqui pede memória.
    pub fn compartilhados_ate(&self, gravada: u64) -> impl Iterator<Item = &Arc<Registro>> {
        self.registros.range(..self.posicao_depois_de(gravada))
    }

    /// Quantos dos guardados têm sequência até `gravada`: o lugar, na
    /// janela, do seguinte a ela.
    fn posicao_depois_de(&self, gravada: u64) -> usize {
        let primeira = self.registros.front().map_or(self.proximo_seq, |r| r.seq);
        usize::try_from(gravada.saturating_add(1).saturating_sub(primeira))
            .unwrap_or(usize::MAX)
            .min(self.registros.len())
    }

    /// Acrescenta, nesta cadeia, os eventos que a `outra` tem no anel, na
    /// ordem: cada um ganha a sequência, o elo e o tempo daqui. É a conta
    /// com que o boot continua a cadeia do journal com o que ele mesmo
    /// registrou antes de lê-lo — no kernel, pelo
    /// [`Cadeia::continuar_tirando_de`], que move os registros em vez de
    /// copiá-los; esta fica como a referência dos testes.
    pub fn continuar_com(&mut self, outra: &Cadeia) {
        for r in &outra.registros {
            self.anexar(r.evento.clone());
        }
    }

    /// Acrescenta nesta cadeia, na ordem, os registros que a `outra` tem no
    /// anel — cada um com a sequência, o anterior, o elo e o tempo daqui: a
    /// mesma conta de [`Cadeia::continuar_com`] —, tirando-os da outra em
    /// vez de copiá-los. Devolve quantos precisaram de cópia.
    ///
    /// # Sem pedir nem devolver memória
    ///
    /// Um registro da outra que ninguém mais segura entra aqui como está —
    /// o mesmo `Arc`, com a sequência, o tempo, o anterior e o elo daqui —,
    /// e ninguém o vê mudar. O que alguém ainda segura — o ponteiro de um
    /// leitor, uma referência fraca — não muda: o daqui é uma cópia, e a
    /// cópia pede memória, o único caso. O que sai pela ponta deste anel
    /// cheio, e o registro da outra que foi copiado, vão para `soltar`,
    /// para quem continua os soltar depois de soltar a trava; sem lugar
    /// reservado em `soltar`, são soltos ali mesmo — `soltar` nunca cresce
    /// aqui.
    ///
    /// A outra fica com o anel vazio, e o resto como estava: a âncora, a
    /// próxima sequência e o tempo dela não dizem mais nada.
    pub fn continuar_tirando_de(
        &mut self,
        outra: &mut Cadeia,
        soltar: &mut Vec<Arc<Registro>>,
    ) -> usize {
        let mut copiados = 0;
        while let Some(mut r) = outra.registros.pop_front() {
            if Arc::get_mut(&mut r).is_none() {
                let copia = Arc::new(Registro::clone(&r));
                guardar_para_soltar(soltar, r);
                r = copia;
                copiados += 1;
            }
            // O detalhe já está no teto — o registro entrou na outra por um
            // `Preparado` —, e o `Arc` é único.
            let (_, saiu) = self.anexar_preparado(Preparado(r));
            if let Some(s) = saiu {
                guardar_para_soltar(soltar, s);
            }
        }
        copiados
    }

    /// Os últimos `n` registros, do mais antigo ao mais novo.
    pub fn ultimos(&self, n: usize) -> impl Iterator<Item = &Registro> {
        self.ultimos_compartilhados(n).map(|r| &**r)
    }

    /// Os mesmos de [`Cadeia::ultimos`], como os `Arc` do anel: para quem
    /// copia os ponteiros com a trava na mão e lê os registros depois de
    /// soltá-la. Nada aqui pede memória.
    pub fn ultimos_compartilhados(&self, n: usize) -> impl Iterator<Item = &Arc<Registro>> {
        let pular = self.registros.len().saturating_sub(n);
        self.registros.range(pular..)
    }

    /// Quantos registros a janela guarda.
    pub fn guardados(&self) -> usize {
        self.registros.len()
    }

    /// O registro de número `seq`, se ele ainda está na janela: os números
    /// são seguidos, e o lugar dele é a distância até o primeiro guardado.
    pub fn registro(&self, seq: u64) -> Option<&Registro> {
        let primeiro = self.registros.front()?.seq;
        let i = usize::try_from(seq.checked_sub(primeiro)?).ok()?;
        self.registros.get(i).map(|r| &**r).filter(|r| r.seq == seq)
    }

    /// Refaz a cadeia guardada a partir da âncora. Devolve a cabeça, ou o
    /// número do primeiro registro que não confere.
    pub fn verificar(&self) -> Result<[u8; 32], u64> {
        verificar(self.ancora, self.ultimos(usize::MAX))
    }
}

/// Guarda `r` em `soltar` se há lugar reservado; senão, o solta ali.
fn guardar_para_soltar(soltar: &mut Vec<Arc<Registro>>, r: Arc<Registro>) {
    if soltar.len() < soltar.capacity() {
        soltar.push(r);
    } else {
        drop(r);
    }
}

/// Refaz uma sequência de registros a partir de um elo. É a conta que o
/// `xtask` faz do lado de fora, com os registros que o kernel mostrou.
pub fn verificar<'a>(
    ancora: [u8; 32],
    registros: impl Iterator<Item = &'a Registro>,
) -> Result<[u8; 32], u64> {
    let mut anterior = ancora;
    let mut seq_esperada: Option<u64> = None;
    for r in registros {
        if r.anterior != anterior || seq_esperada.is_some_and(|s| s != r.seq) {
            return Err(r.seq);
        }
        if elo(&anterior, r.seq, &r.evento) != r.elo {
            return Err(r.seq);
        }
        anterior = r.elo;
        seq_esperada = Some(r.seq + 1);
    }
    Ok(anterior)
}

/// Os registros, para quem precisa de uma cópia.
pub fn copiar<'a>(registros: impl Iterator<Item = &'a Registro>) -> Vec<Registro> {
    registros.cloned().collect()
}

#[cfg(test)]
mod testes_da_morte_por_falha {
    use super::MORTE_POR_FALHA;

    /// O método da morte por falha não é uma permissão: nenhuma política
    /// o concede, e nenhum papel o pede.
    #[test]
    fn a_morte_por_falha_nao_e_uma_permissao() {
        assert_eq!(crate::Permissao::de_nome(MORTE_POR_FALHA), None);
    }
}

#[cfg(test)]
mod testes {
    use super::*;
    use alloc::string::ToString;

    fn evento(i: u64) -> Evento {
        Evento {
            ts_ms: i * 10,
            titular: Titular::Agente,
            sessao: 2,
            sessao_de_pessoa: None,
            agente: "agente-2".to_string(),
            chave: Some([7; 32]),
            papel: "operador".to_string(),
            metodo: "fs.read".to_string(),
            recurso: "/dados/x".to_string(),
            codigo: Codigo::Allow,
            parametros: resumo_dos_parametros(b"{}"),
            detalhe: String::new(),
        }
    }

    /// Um registro se acha pelo número enquanto está na janela; o que
    /// saiu dela, e o que ainda não existe, não.
    #[test]
    fn o_registro_pelo_numero() {
        let mut c = Cadeia::nova(4);
        assert!(c.registro(1).is_none());
        for i in 1..=6 {
            assert_eq!(c.anexar(evento(i)), i);
        }
        // Na janela: 3, 4, 5 e 6.
        for seq in 3..=6 {
            let r = c.registro(seq).unwrap();
            assert_eq!(r.seq, seq);
            assert_eq!(r.evento.ts_ms, seq * 10);
        }
        for fora in [0, 1, 2, 7, u64::MAX] {
            assert!(c.registro(fora).is_none(), "{fora}");
        }
    }

    #[test]
    fn cadeia_inteira_confere() {
        let mut c = Cadeia::nova(100);
        for i in 0..10 {
            c.anexar(evento(i));
        }
        assert_eq!(c.verificar(), Ok(c.cabeca()));
        assert_eq!(c.ultima_seq(), 10);
    }

    /// Cada campo, mudado sozinho num registro do meio, quebra a cadeia
    /// ali.
    #[test]
    fn qualquer_mudanca_quebra() {
        let mut c = Cadeia::nova(100);
        for i in 0..5 {
            c.anexar(evento(i));
        }
        let original: Vec<Registro> = copiar(c.ultimos(5));
        let mudancas: [fn(&mut Evento); 10] = [
            |e| e.ts_ms += 1,
            |e| e.titular = Titular::Pessoa,
            |e| e.sessao = 3,
            |e| e.sessao_de_pessoa = Some([0; 8]),
            |e| e.agente.push('x'),
            |e| e.chave = None,
            |e| e.papel = "sistema".to_string(),
            |e| e.codigo = Codigo::DenyPermission,
            |e| e.parametros[0] ^= 1,
            |e| e.detalhe.push('x'),
        ];
        for (i, mudar) in mudancas.iter().enumerate() {
            let mut copia = original.clone();
            mudar(&mut copia[2].evento);
            assert_eq!(verificar(GENESE, copia.iter()), Err(3), "mudanca {i}");
        }
        // Tirar um registro do meio também.
        let mut sem = original.clone();
        sem.remove(2);
        assert!(verificar(GENESE, sem.iter()).is_err());
    }

    /// Com o anel cheio, os mais velhos saem e a janela que sobra confere a
    /// partir da âncora.
    #[test]
    fn anel_guarda_a_ancora() {
        let mut c = Cadeia::nova(4);
        for i in 0..10 {
            c.anexar(evento(i));
        }
        assert_eq!(c.guardados(), 4);
        assert_ne!(c.ancora(), GENESE);
        assert_eq!(c.verificar(), Ok(c.cabeca()));
        assert_eq!(c.ultimos(10).next().map(|r| r.seq), Some(7));
    }

    /// O nome do titular vai e volta, e o número de cada um é a posição
    /// dele: é o número que entra no elo.
    #[test]
    fn titular_vai_e_volta() {
        for (i, t) in Titular::TODOS.into_iter().enumerate() {
            assert_eq!(t as usize, i);
            assert_eq!(Titular::de_nome(t.nome()), Some(t));
        }
        assert_eq!(Titular::de_nome("pessoa"), None);
    }

    fn variado(i: u64) -> Evento {
        let mut e = evento(i);
        if i.is_multiple_of(2) {
            e.titular = Titular::Pessoa;
            e.sessao_de_pessoa = Some([i as u8; 8]);
            e.chave = None;
            e.agente = "pessoa:00112233aabbccdd".to_string();
        }
        if i.is_multiple_of(3) {
            e.codigo = Codigo::TODOS[(i as usize) % Codigo::TODOS.len()];
            e.detalhe = "ação recusada é".to_string();
            e.recurso = String::new();
        }
        e
    }

    /// Um registro vai ao journal e volta igual, com cada campo opcional
    /// presente e ausente, e texto que não é ASCII.
    #[test]
    fn o_registro_vai_e_volta() {
        for i in 0..12 {
            let e = variado(i);
            let b = codificar(i + 40, &e);
            assert_eq!(decodificar(&b), Ok((i + 40, e)), "registro {i}");
        }
    }

    /// O identificador do maior quórum — o maior grupo, cada credencial
    /// com o maior nome, `+` entre elas — tem exatamente o teto do
    /// identificador, e vai ao journal e volta igual.
    #[test]
    fn o_maior_quorum_cabe_no_teto_do_agente() {
        let nomes: Vec<String> = (0..crate::arquivo::MAIOR_GRUPO)
            .map(|i| {
                let mut nome = alloc::format!("adm-{i:02}-");
                while nome.len() < crate::arquivo::MAIOR_NOME {
                    nome.push('x');
                }
                nome
            })
            .collect();
        assert!(nomes.iter().all(|n| crate::arquivo::nome_valido(n)));
        let mut e = evento(3);
        e.titular = Titular::Administrador;
        e.chave = None;
        e.agente = nomes.join("+");
        assert_eq!(e.agente.len(), MAIOR_AGENTE);
        let b = codificar(5, &e);
        assert_eq!(decodificar(&b), Ok((5, e)));
    }

    /// Cortado em qualquer ponto, ou com um byte a mais, não se lê. Um
    /// titular, um código ou uma marca de presença que não existem, e
    /// texto que não é UTF-8, também não.
    #[test]
    fn o_registro_estragado_nao_se_le() {
        let e = variado(6);
        let b = codificar(9, &e);
        for n in 0..b.len() {
            assert!(decodificar(&b[..n]).is_err(), "cortado em {n}");
        }
        let mut mais = b.clone();
        mais.push(0);
        assert!(decodificar(&mais).is_err());

        // Os deslocamentos: seq 8, ts 8, titular, sessão, marca da sessão
        // de pessoa.
        let mut b2 = b.clone();
        b2[16] = Titular::TODOS.len() as u8;
        assert!(decodificar(&b2).is_err(), "titular");
        let mut b2 = b.clone();
        b2[18] = 2;
        assert!(decodificar(&b2).is_err(), "marca");
        // Sem sessão de pessoa e sem chave, o código vem logo depois das
        // duas marcas.
        let mut e3 = evento(1);
        e3.chave = None;
        let b3 = codificar(1, &e3);
        let mut b4 = b3.clone();
        b4[20] = Codigo::TODOS.len() as u8;
        assert!(decodificar(&b4).is_err(), "codigo");
        let mut b4 = b3.clone();
        b4[19] = 7;
        assert!(decodificar(&b4).is_err(), "marca da chave");
        // O primeiro byte do nome do agente, trocado por um que não abre
        // caractere UTF-8.
        let mut b4 = b3.clone();
        b4[21 + 32 + 2] = 0xFF;
        assert!(decodificar(&b4).is_err(), "utf-8");
        assert!(decodificar(&b3).is_ok());
    }

    /// O journal refaz a mesma cadeia: a mesma sequência, os mesmos elos,
    /// e o registro seguinte ganha o mesmo elo dos dois lados.
    #[test]
    fn a_cadeia_reposta_e_a_mesma() {
        let mut a = Cadeia::nova(100);
        for i in 0..10 {
            a.anexar(variado(i));
        }
        let gravado: Vec<Vec<u8>> = a.ultimos(10).map(|r| codificar(r.seq, &r.evento)).collect();
        let mut b = Cadeia::nova(100);
        for g in &gravado {
            let (seq, e) = decodificar(g).unwrap();
            b.repor(seq, e).unwrap();
        }
        assert_eq!(b.cabeca(), a.cabeca());
        assert_eq!(b.ultima_seq(), a.ultima_seq());
        assert_eq!(a.anexar(evento(99)), b.anexar(evento(99)));
        assert_eq!(a.cabeca(), b.cabeca());
    }

    /// A reposição recusa o que um journal autêntico não traz: a sequência
    /// pulada ou repetida, o tempo que volta, o detalhe acima do teto.
    #[test]
    fn repor_fora_da_regra_e_recusado() {
        let mut c = Cadeia::nova(10);
        c.repor(1, evento(5)).unwrap();
        assert!(c.repor(1, evento(6)).is_err(), "repetida");
        assert!(c.repor(3, evento(6)).is_err(), "pulada");
        assert!(c.repor(2, evento(4)).is_err(), "tempo voltando");
        let mut longo = evento(6);
        longo.detalhe = "x".repeat(MAIOR_DETALHE + 1);
        assert!(c.repor(2, longo).is_err(), "detalhe");
        let mut no_teto = evento(6);
        no_teto.detalhe = "x".repeat(MAIOR_DETALHE);
        c.repor(2, no_teto).unwrap();
        // O mesmo tempo do anterior vale.
        c.repor(3, evento(6)).unwrap();
        assert_eq!(c.ultima_seq(), 3);
    }

    /// O detalhe composto é o de sempre quando cabe; acima do teto, o texto
    /// encolhe — numa fronteira de caractere — e a citação da decisão fica
    /// inteira no fim, sem nunca virar o número de outro registro.
    #[test]
    fn o_detalhe_composto_guarda_a_citacao() {
        let pelo = "pelo processo 1707 (fluxos 91d8d1d6)";
        // Cabe: o formato de sempre.
        assert_eq!(detalhe_composto(None, "", ""), "");
        assert_eq!(detalhe_composto(None, "x", ""), "x");
        assert_eq!(detalhe_composto(Some(pelo), "", ""), pelo);
        assert_eq!(
            detalhe_composto(Some(pelo), "x", "; decisao 9"),
            alloc::format!("{pelo}: x; decisao 9")
        );
        assert_eq!(
            detalhe_composto(Some(pelo), "", "; decisao 9"),
            alloc::format!("{pelo}: ; decisao 9")
        );
        assert_eq!(detalhe_composto(None, "x", "; decisao 9"), "x; decisao 9");
        // O caso da suíte completa: o texto da gravação, longo, e a decisão
        // 55876 — o corte do fim a deixava `decisao 5587`. O nome do
        // programa sai antes do texto, que fica inteiro: o corte o deixava
        // `versoes 581..5`, outro número também.
        let texto = "lote a gravar: 1 operacoes, versoes 581..582";
        let d = detalhe_composto(Some(pelo), texto, "; decisao 55876");
        assert_eq!(
            d,
            "pelo processo 1707 (? 91d8d1d6): lote a gravar: 1 operacoes, versoes 581..582; decisao 55876"
        );
        let mut c = Cadeia::nova(4);
        let mut e = evento(1);
        e.detalhe = d.clone();
        let n = c.anexar(e);
        assert_eq!(
            c.ultimos(1)
                .next()
                .map(|r| (r.seq, r.evento.detalhe.clone())),
            Some((n, d))
        );
        // O mesmo caso com o resumo de 16 dígitos, o que o kernel escreve
        // desde o A9-RESUMO: o nome sai, e o texto ainda não cabe — os 8
        // bytes a mais do resumo saem do lugar dele —: perde o fim numa
        // palavra inteira, com a marca, e a citação fica inteira.
        let d = detalhe_composto(
            Some("pelo processo 1707 (fluxos 91d8d1d6a2b3c4d5)"),
            texto,
            "; decisao 55876",
        );
        assert_eq!(
            d,
            "pelo processo 1707 (? 91d8d1d6a2b3c4d5): lote a gravar: 1 operacoes, versoes ?; decisao 55876"
        );
        // Sem processo, o mesmo: o texto perde o fim numa palavra inteira,
        // com a marca, e a citação fica.
        let longo = "yy ".repeat(MAIOR_DETALHE / 3);
        let d = detalhe_composto(None, &longo, "; decisao 18446744073709551615");
        assert_eq!(
            d,
            alloc::format!("{}?; decisao 18446744073709551615", "yy ".repeat(21))
        );
        // A palavra seguinte, com a marca, não caberia.
        assert!(d.len() <= MAIOR_DETALHE && d.len() + "yy ".len() > MAIOR_DETALHE);
        // O corte cai num espaço — uma fronteira de caractere: `ç` e `ã` têm
        // dois bytes. O nome já saiu, e o texto ainda não cabia.
        for extra in 0..4 {
            let texto = alloc::format!("{}{}", "a".repeat(extra), "ação ".repeat(30));
            let d = detalhe_composto(Some(pelo), &texto, "; decisao 123");
            assert!(d.len() <= MAIOR_DETALHE, "{d}");
            assert!(d.ends_with(" ?; decisao 123"), "{d}");
            assert!(d.starts_with("pelo processo 1707 (? 91d8d1d6): "), "{d}");
            let guardado = texto_de(&d, "; decisao 123")
                .strip_suffix(MARCA_DO_CORTE)
                .expect("a marca do corte");
            assert!(texto.starts_with(&alloc::format!("{guardado} ")), "{d}");
            // A palavra seguinte, com a marca, não caberia.
            assert!(d.len() + "ação ".len() > MAIOR_DETALHE, "{d}");
        }
        // Sem citação, igual: a descrição encolhe antes, e o texto perde o
        // fim numa palavra inteira, com a marca — o anel não corta nada.
        let d = detalhe_composto(Some(pelo), &longo, "");
        assert_eq!(
            d,
            alloc::format!("pelo processo 1707 (? 91d8d1d6): {}?", "yy ".repeat(20))
        );
        // Uma palavra só, maior que o lugar: nada dela fica.
        let d = detalhe_composto(Some(pelo), &"z".repeat(MAIOR_DETALHE), "; decisao 12");
        assert_eq!(d, "pelo processo 1707 (? 91d8d1d6): ?; decisao 12");
        // Quem pediu sem a forma de um processo não encolhe pela
        // descrição: o texto todo some antes de quem pediu encolher; e quem
        // pediu encolhe antes da citação, que nunca encolhe.
        let d = detalhe_composto(Some(&"p".repeat(74)), "texto", "; decisao 1234567890");
        assert_eq!(
            d,
            alloc::format!("{}: ; decisao 1234567890", "p".repeat(74))
        );
        let d = detalhe_composto(Some(&"p".repeat(90)), "texto", "; decisao 1234567890");
        assert_eq!(d, alloc::format!("{}; decisao 1234567890", "p".repeat(76)));
    }

    /// O texto de um detalhe composto com `citacao`: o que vem depois de
    /// quem pediu e antes da citação — como o NSF o lê.
    fn texto_de<'a>(d: &'a str, citacao: &str) -> &'a str {
        let antes = d.strip_suffix(citacao).expect("a citacao no fim");
        antes.split_once("): ").map_or(antes, |(_, texto)| texto)
    }

    /// O achado F1: acima do teto, a descrição do programa que pediu
    /// encolhe antes do texto — o nome, depois o editor —, e o motivo da
    /// execução chega inteiro, reconhecido, com a decisão de seis dígitos ou
    /// mais; o corte de antes o levava, e o NSF não via o código
    /// adulterado.
    #[test]
    fn a_descricao_encolhe_antes_do_motivo() {
        use crate::procedencia::{Falta, nao_confiado};
        // O cenário do achado: `loja`, de `duke-oficial`, no fio 1234, com
        // a decisão 123456. O nome sai, e o editor fica.
        let d = detalhe_composto(
            Some("pelo processo 1234 (loja abcd1234 de duke-oficial)"),
            Falta::NaoConfere.motivo(),
            "; decisao 123456",
        );
        assert_eq!(
            d,
            "pelo processo 1234 (? abcd1234 de duke-oficial): o selo nao confere com o codigo; decisao 123456"
        );
        assert_eq!(d.len(), MAIOR_DETALHE);
        // Com o resumo de 16 dígitos, o do kernel desde o A9-RESUMO, o
        // mesmo cenário não cabe só sem o nome — são 8 bytes a mais —: o
        // editor sai também, e o motivo vai inteiro.
        let d = detalhe_composto(
            Some("pelo processo 1234 (loja abcd1234ef567890 de duke-oficial)"),
            Falta::NaoConfere.motivo(),
            "; decisao 123456",
        );
        assert_eq!(
            d,
            "pelo processo 1234 (? abcd1234ef567890 de ?): o selo nao confere com o codigo; decisao 123456"
        );
        // O nome e o editor mais longos que se aceitam: os dois saem — com
        // o resumo de 8 dígitos, o das descrições que o journal guarda, e
        // com o de 16.
        let nome = "n".repeat(crate::manifesto::MAIOR_NOME);
        let editor = "e".repeat(crate::arquivo::MAIOR_NOME);
        let motivos = [
            String::from(Falta::SemSelo.motivo()),
            String::from(Falta::NaoConfere.motivo()),
            String::from(Falta::EditorDesconhecido.motivo()),
            nao_confiado("outro"),
        ];
        for resumo in ["abcd1234", "abcd1234ef567890"] {
            for (descricao, abreviada) in [
                (
                    alloc::format!("{nome} {resumo} de {editor}"),
                    alloc::format!("? {resumo} de ?"),
                ),
                (
                    alloc::format!("sem manifesto {resumo} de {editor}"),
                    alloc::format!("? {resumo} de ?"),
                ),
                (
                    alloc::format!("{nome} {resumo}"),
                    alloc::format!("? {resumo}"),
                ),
                (
                    alloc::format!("sem manifesto {resumo}"),
                    alloc::format!("? {resumo}"),
                ),
            ] {
                let pelo = alloc::format!("pelo processo 1234 ({descricao})");
                for decisao in [123_456u64, 12_345_678] {
                    let citacao = alloc::format!("; decisao {decisao}");
                    for (f, motivo) in Falta::TODAS.into_iter().zip(&motivos) {
                        let d = detalhe_composto(Some(&pelo), motivo, &citacao);
                        // Só o que não cabe encolhe; o que encolhe leva o
                        // motivo inteiro, se ele cabe ao lado da descrição
                        // toda encolhida. Só com o resumo de 16 dígitos os
                        // maiores motivos — o do editor fora do registro, e
                        // o do editor em quem o papel não confia, com a
                        // decisão de oito dígitos — não cabem: perdem o fim
                        // numa palavra inteira, com a marca, e guardam o
                        // começo essencial (ver "O pior caso, medido", em
                        // `detalhe_composto`).
                        let inteiro = composto(Some(&pelo), motivo, &citacao);
                        let encolhido =
                            alloc::format!("pelo processo 1234 ({abreviada}): {motivo}{citacao}");
                        if inteiro.len() <= MAIOR_DETALHE {
                            assert_eq!(d, inteiro);
                        } else if encolhido.len() <= MAIOR_DETALHE {
                            assert_eq!(d, encolhido);
                        } else {
                            assert_eq!(resumo.len(), DIGITOS_DO_RESUMO, "{d}");
                            let antes = alloc::format!("pelo processo 1234 ({abreviada}): ");
                            assert!(d.starts_with(&antes), "{d}");
                            assert!(texto_de(&d, &citacao).ends_with(MARCA_DO_CORTE), "{d}");
                        }
                        assert!(d.len() <= MAIOR_DETALHE, "{d}");
                        assert_eq!(Falta::do_motivo(texto_de(&d, &citacao)), Some(f), "{d}");
                    }
                }
            }
        }
        // O nome sozinho basta quando cabe: o editor fica.
        let pelo = alloc::format!("pelo processo 1234 ({nome} abcd1234 de bancada)");
        let d = detalhe_composto(Some(&pelo), Falta::NaoConfere.motivo(), "; decisao 123456");
        assert_eq!(
            d,
            "pelo processo 1234 (? abcd1234 de bancada): o selo nao confere com o codigo; decisao 123456"
        );
        // Quem pediu sem descrição com resumo não encolhe: o texto perde o
        // fim, numa palavra inteira, com a marca.
        for pelo in [
            "pelo processo 1234 (kernel)",
            "pelo processo 1234 (sem imagem)",
            "pela relacao 5a5a5a5a, atestado 01020304",
            "pelo processo 1234 (loja abcd123 de duke)",
            "pelo processo x (loja abcd1234)",
        ] {
            let texto = "tt ".repeat(MAIOR_DETALHE / 3);
            for citacao in ["; decisao 123456", ""] {
                let d = detalhe_composto(Some(pelo), &texto, citacao);
                assert!(d.len() <= MAIOR_DETALHE, "{d}");
                assert!(d.len() + "tt ".len() > MAIOR_DETALHE, "{d}");
                assert!(d.starts_with(&alloc::format!("{pelo}: tt tt")), "{d}");
                assert!(d.ends_with(&alloc::format!("tt ?{citacao}")), "{d}");
            }
        }
        // Sem citação, a descrição encolhe igual: o motivo vai inteiro.
        let d = detalhe_composto(Some(&pelo), Falta::NaoConfere.motivo(), "");
        assert_eq!(
            d,
            alloc::format!(
                "pelo processo 1234 (? abcd1234 de bancada): {}",
                Falta::NaoConfere.motivo()
            )
        );
        // Com o resumo de 16 dígitos, o nome sozinho ainda basta com a
        // decisão de dois dígitos; com a de seis, o editor sai também.
        let pelo = alloc::format!("pelo processo 1234 ({nome} abcd1234ef567890 de bancada)");
        let d = detalhe_composto(Some(&pelo), Falta::NaoConfere.motivo(), "; decisao 12");
        assert_eq!(
            d,
            "pelo processo 1234 (? abcd1234ef567890 de bancada): o selo nao confere com o codigo; decisao 12"
        );
        let d = detalhe_composto(Some(&pelo), Falta::NaoConfere.motivo(), "; decisao 123456");
        assert_eq!(
            d,
            "pelo processo 1234 (? abcd1234ef567890 de ?): o selo nao confere com o codigo; decisao 123456"
        );
    }

    /// A descrição abreviada nunca é a de outro programa: o lugar do que
    /// saiu fica com `?`, que nenhum nome tem, e o resumo fica. E compor de
    /// novo a partir do que foi gravado dá o mesmo registro — quem confere
    /// uma execução a refaz assim.
    #[test]
    fn a_descricao_abreviada_nao_e_a_de_outro_programa() {
        use crate::procedencia::Falta;
        assert!(!crate::arquivo::nome_valido(OMITIDO));
        for inteira in [
            "kernel",
            "sem imagem",
            "loja abcd1234",
            "abcd1234 abcd1234",
            "sem manifesto abcd1234",
            "loja abcd1234 de duke-oficial",
            "loja abcd1234 de desconhecido",
            "sem manifesto abcd1234 de duke-oficial",
            "loja abcd1234ef567890",
            "abcd1234ef567890 abcd1234ef567890",
            "sem manifesto abcd1234ef567890 de duke-oficial",
        ] {
            assert!(!descricao_abreviada(inteira), "{inteira}");
        }
        for abreviada in [
            "? abcd1234",
            "? abcd1234 de duke-oficial",
            "? abcd1234 de ?",
            "? abcd1234ef567890",
            "? abcd1234ef567890 de duke-oficial",
            "? abcd1234ef567890 de ?",
        ] {
            assert!(descricao_abreviada(abreviada), "{abreviada}");
        }
        let nome = "n".repeat(crate::manifesto::MAIOR_NOME);
        let editor = "e".repeat(crate::arquivo::MAIOR_NOME);
        for descricao in [
            alloc::format!("{nome} abcd1234 de {editor}"),
            alloc::format!("{nome} abcd1234 de bancada"),
            alloc::format!("{nome} abcd1234"),
            String::from("fluxos 91d8d1d6"),
            alloc::format!("{nome} abcd1234ef567890 de {editor}"),
            alloc::format!("{nome} abcd1234ef567890 de bancada"),
            alloc::format!("{nome} abcd1234ef567890"),
            String::from("fluxos 91d8d1d6a2b3c4d5"),
        ] {
            let pelo = alloc::format!("pelo processo 1707 ({descricao})");
            for (texto, citacao) in [
                (Falta::NaoConfere.motivo(), "; decisao 55876"),
                (
                    "lote a gravar: 1 operacoes, versoes 581..582",
                    "; decisao 55876",
                ),
                (
                    "o dispositivo recusou ou devolveu algo sem sentido",
                    "; decisao 123456",
                ),
                (Falta::NaoConfere.motivo(), "; decisao 18446744073709551615"),
            ] {
                let d = detalhe_composto(Some(&pelo), texto, citacao);
                let (gravado, _) = d
                    .strip_prefix("pelo processo 1707 (")
                    .and_then(|r| r.split_once("): "))
                    .expect("o processo e o programa na frente");
                if d.len() < composto(Some(&pelo), texto, citacao).len() {
                    assert!(descricao_abreviada(gravado), "{d}");
                    assert!(gravado.contains(" abcd1234") || gravado.contains(" 91d8d1d6"));
                }
                // O código de fora da imagem não passa pelo da imagem, nem o
                // da imagem pelo de fora.
                assert_eq!(gravado.contains(" de "), descricao.contains(" de "), "{d}");
                let de_novo = detalhe_composto(
                    Some(&alloc::format!("pelo processo 1707 ({gravado})")),
                    texto,
                    citacao,
                );
                assert_eq!(de_novo, d);
            }
        }
    }

    /// O motivo que perde o fim mesmo com a descrição toda encolhida ainda
    /// diz a falta: o reconhecimento guarda o começo essencial, e não pede o
    /// motivo inteiro. Cada largura do resumo no limite dela (ver "O pior
    /// caso, medido", em `detalhe_composto`): com 8 dígitos, o das
    /// descrições que o journal guarda, o fio de sete dígitos e a maior
    /// decisão; com 16, o do kernel, o fio de sete dígitos e a decisão de
    /// treze — os dígitos do fio e da decisão somando 20.
    #[test]
    fn o_motivo_cortado_ainda_diz_a_falta() {
        use crate::procedencia::{Falta, nao_confiado};
        let editor = "e".repeat(crate::arquivo::MAIOR_NOME);
        let motivos = [
            String::from(Falta::SemSelo.motivo()),
            String::from(Falta::NaoConfere.motivo()),
            String::from(Falta::EditorDesconhecido.motivo()),
            nao_confiado(&editor),
        ];
        for (resumo, citacao) in [
            ("abcd1234", "; decisao 18446744073709551615"),
            ("abcd1234ef567890", "; decisao 1234567890123"),
        ] {
            let pelo = alloc::format!("pelo processo 1234567 (loja {resumo} de {editor})");
            let mut cortados = 0;
            for (f, motivo) in Falta::TODAS.into_iter().zip(&motivos) {
                let d = detalhe_composto(Some(&pelo), motivo, citacao);
                assert!(d.len() <= MAIOR_DETALHE, "{d}");
                let antes = alloc::format!("pelo processo 1234567 (? {resumo} de ?): ");
                assert!(d.starts_with(&antes), "{d}");
                assert!(d.ends_with(citacao), "{d}");
                let texto = texto_de(&d, citacao);
                if texto != motivo.as_str() {
                    cortados += 1;
                    // Cortado numa palavra inteira do motivo, com a marca.
                    let guardado = texto
                        .strip_suffix(MARCA_DO_CORTE)
                        .expect("a marca do corte");
                    assert!(motivo.starts_with(&alloc::format!("{guardado} ")), "{d}");
                }
                assert_eq!(Falta::do_motivo(texto), Some(f), "{d}");
            }
            // O motivo do código adulterado é um dos cortados: sem o começo
            // essencial, o NSF não o veria.
            let d = detalhe_composto(Some(&pelo), Falta::NaoConfere.motivo(), citacao);
            let texto = texto_de(&d, citacao);
            assert!(!texto.starts_with(Falta::NaoConfere.motivo()), "{d}");
            assert!(cortados >= 3, "{cortados}");
        }
    }

    /// A medida do A9-RESUMO: o pior caso com o resumo de 16 dígitos — o
    /// nome e o editor de 32 bytes, o fio de 20 dígitos, a citação e o
    /// motivo — cabe no teto, e o que encolhe é o que "O pior caso, medido"
    /// (em `detalhe_composto`) diz: a descrição primeiro, o nome e depois o
    /// editor, e o texto por último. A decisão que permite, de texto vazio,
    /// guarda o editor; o motivo de toda falta fica reconhecido enquanto os
    /// dígitos do fio e da decisão somam até 20, e o do editor fora do
    /// registro deixa de ficar com 21.
    #[test]
    fn o_pior_caso_com_o_resumo_de_16_digitos() {
        use crate::procedencia::{Falta, nao_confiado};
        let nome = "n".repeat(crate::manifesto::MAIOR_NOME);
        let editor = "e".repeat(crate::arquivo::MAIOR_NOME);
        let resumo = comeco_do_resumo(&[0xcd; 32]);
        assert_eq!(resumo.len(), DIGITOS_DO_RESUMO);
        let fio = u64::MAX;
        let pelo = alloc::format!("pelo processo {fio} ({nome} {resumo} de {editor})");
        // As três medidas: inteira, sem o nome, sem o nome e o editor — e a
        // do código da imagem, sem o `de`.
        assert_eq!(pelo.len(), 122);
        let sem_o_nome = alloc::format!("pelo processo {fio} (? {resumo} de {editor})");
        assert_eq!(sem_o_nome.len(), 91);
        let sem_os_dois = alloc::format!("pelo processo {fio} (? {resumo} de ?)");
        assert_eq!(sem_os_dois.len(), 60);
        assert_eq!(alloc::format!("pelo processo {fio} (? {resumo})").len(), 55);
        // A decisão que permite, de texto vazio: só o nome sai, e o editor
        // fica — é ela que separa um editor do outro.
        assert_eq!(detalhe_composto(Some(&pelo), "", ""), sem_o_nome);
        // A recusa do gate, sem citação: a descrição toda encolhida, e o
        // motivo de toda falta reconhecido, também com o maior fio.
        let motivos = [
            String::from(Falta::SemSelo.motivo()),
            String::from(Falta::NaoConfere.motivo()),
            String::from(Falta::EditorDesconhecido.motivo()),
            nao_confiado(&editor),
        ];
        for (f, motivo) in Falta::TODAS.into_iter().zip(&motivos) {
            let d = detalhe_composto(Some(&pelo), motivo, "");
            assert!(d.len() <= MAIOR_DETALHE, "{d}");
            assert!(d.starts_with(&alloc::format!("{sem_os_dois}: ")), "{d}");
            assert_eq!(Falta::do_motivo(texto_de(&d, "")), Some(f), "{d}");
        }
        // A execução, com a citação: o lugar do texto é 44 − F − D bytes.
        // Com F + D = 20, toda falta reconhecida; com 21, o motivo do
        // editor fora do registro perde o começo essencial.
        let digitos = |n: u64| n.to_string().len();
        for (fio, decisao, reconhecido) in [
            (1_234_567u64, 1_234_567_890_123u64, true),
            (12_345u64, 123_456_789_012_345u64, true),
            (1_234_567u64, 12_345_678_901_234u64, false),
            (u64::MAX, u64::MAX, false),
        ] {
            let pelo = alloc::format!("pelo processo {fio} ({nome} {resumo} de {editor})");
            let citacao = alloc::format!("; decisao {decisao}");
            let lugar = MAIOR_DETALHE - (40 + digitos(fio) + ": ".len()) - citacao.len();
            assert_eq!(lugar, 44 - digitos(fio) - digitos(decisao));
            let motivo = Falta::EditorDesconhecido.motivo();
            let d = detalhe_composto(Some(&pelo), motivo, &citacao);
            assert!(d.len() <= MAIOR_DETALHE, "{d}");
            assert!(d.ends_with(&citacao), "{d}");
            let texto = texto_de(&d, &citacao);
            assert!(texto.len() <= lugar, "{d}");
            assert_eq!(
                Falta::do_motivo(texto) == Some(Falta::EditorDesconhecido),
                reconhecido,
                "{d}"
            );
        }
        // No pior de todos — o fio e a decisão de 20 dígitos —, o detalhe
        // cabe, e o motivo fica na primeira palavra, com a marca. Com o
        // resumo de 8 dígitos, ficava nas três primeiras: também sem o
        // começo essencial.
        let citacao = alloc::format!("; decisao {}", u64::MAX);
        let d = detalhe_composto(Some(&pelo), Falta::NaoConfere.motivo(), &citacao);
        assert_eq!(d, alloc::format!("{sem_os_dois}: o ?{citacao}"));
        assert_eq!(d.len(), 95);
        let antigo = alloc::format!("pelo processo {fio} ({nome} abcd1234 de {editor})");
        let d = detalhe_composto(Some(&antigo), Falta::NaoConfere.motivo(), &citacao);
        assert_eq!(
            d,
            alloc::format!("pelo processo {fio} (? abcd1234 de ?): o selo nao ?{citacao}")
        );
        assert_eq!(Falta::do_motivo(texto_de(&d, &citacao)), None, "{d}");
    }

    /// O resíduo do F1: acima do teto, a descrição do programa encolhe
    /// também no registro sem citação — a decisão do gate, a bifurcação —,
    /// e o texto chega inteiro: `o manifesto nao declara` (o achado 1 do
    /// adversário), o `filho N` (achado 2), o `)` da decisão cujo `pelo`
    /// sozinho passa do teto (achado 3) e o `teto` (7a). O anel cortava o
    /// fim de cada um.
    #[test]
    fn a_descricao_encolhe_tambem_sem_citacao() {
        let nome = "n".repeat(crate::manifesto::MAIOR_NOME);
        let editor = "e".repeat(crate::arquivo::MAIOR_NOME);
        // A recusa do manifesto de um código de fora de nome longo: o
        // `pelo` tem 78 bytes, e o anel deixava `o manifesto nao `.
        let pelo = alloc::format!("pelo processo 1234 ({nome} abcd1234 de duke-oficial)");
        assert_eq!(pelo.len(), 78);
        for permissao in [
            "fs.read",
            "key.sign",
            "net.observe",
            "credential.change_self",
        ] {
            let texto = alloc::format!("o manifesto nao declara {permissao}");
            assert!(composto(Some(&pelo), &texto, "").len() > MAIOR_DETALHE);
            assert_eq!(
                detalhe_composto(Some(&pelo), &texto, ""),
                alloc::format!("pelo processo 1234 (? abcd1234 de duke-oficial): {texto}")
            );
        }
        // A bifurcação, com os editores de 19 e de 21 bytes do ataque: o
        // anel deixava `filho 123` e `filho 5`. O filho vai inteiro, com
        // qualquer número de dígitos.
        for de in ["fornecedor-externo1", "fornecedor-externo-ab"] {
            let pelo = alloc::format!("pelo processo 1234 ({nome} abcd1234 de {de})");
            for filho in [1235u64, 5000, u64::MAX] {
                let texto = alloc::format!("filho {filho}");
                assert!(composto(Some(&pelo), &texto, "").len() > MAIOR_DETALHE);
                assert_eq!(
                    detalhe_composto(Some(&pelo), &texto, ""),
                    alloc::format!("pelo processo 1234 (? abcd1234 de {de}): {texto}")
                );
            }
        }
        // O `pelo` sozinho acima do teto — o maior nome e o maior editor,
        // com o fio de três dígitos ou mais, com o resumo de 8 dígitos (com o
        // de 16, qualquer fio: abaixo): a decisão que permite, de texto
        // vazio, vai abreviada e termina no `)`; a que recusa, com o motivo
        // inteiro.
        for fio in [123u64, 1234, u64::MAX] {
            let pelo = alloc::format!("pelo processo {fio} ({nome} abcd1234 de {editor})");
            assert!(pelo.len() > MAIOR_DETALHE);
            assert_eq!(
                detalhe_composto(Some(&pelo), "", ""),
                alloc::format!("pelo processo {fio} (? abcd1234 de {editor})")
            );
            let motivo = "recurso fora do alcance do papel";
            let d = detalhe_composto(Some(&pelo), motivo, "");
            assert!(
                d == alloc::format!("pelo processo {fio} (? abcd1234 de {editor}): {motivo}")
                    || d == alloc::format!("pelo processo {fio} (? abcd1234 de ?): {motivo}"),
                "{d}"
            );
            assert!(d.len() <= MAIOR_DETALHE, "{d}");
        }
        // O motivo do teto, com o nome de 32 bytes e o editor de 13: a
        // descrição encolhe toda, e o texto perde só a última palavra — o
        // `teto` fica.
        let pelo = alloc::format!("pelo processo 1234 ({nome} abcd1234 de {})", &editor[..13]);
        let d = detalhe_composto(
            Some(&pelo),
            "o papel e o teto de um administrador: delega, nao se exerce",
            "",
        );
        assert_eq!(
            d,
            "pelo processo 1234 (? abcd1234 de ?): o papel e o teto de um administrador: delega, nao se ?"
        );
        // O que cabe não muda: a descrição inteira, com o texto.
        let pelo = "pelo processo 1234 (loja abcd1234 de duke-oficial)";
        assert_eq!(
            detalhe_composto(Some(pelo), "o manifesto nao declara fs.read", ""),
            alloc::format!("{pelo}: o manifesto nao declara fs.read")
        );
        // O mesmo com o resumo de 16 dígitos, o do kernel desde o
        // A9-RESUMO: os 8 bytes a mais tiram o editor de mais registros,
        // e o texto continua inteiro — o manifesto, o filho, o motivo do
        // `pelo` acima do teto. O do teto perde mais uma palavra, e o `teto`
        // fica.
        let r = "abcd1234ef567890";
        let pelo = alloc::format!("pelo processo 1234 ({nome} {r} de duke-oficial)");
        for permissao in [
            "fs.read",
            "key.sign",
            "net.observe",
            "credential.change_self",
        ] {
            let texto = alloc::format!("o manifesto nao declara {permissao}");
            let d = detalhe_composto(Some(&pelo), &texto, "");
            assert!(d.len() <= MAIOR_DETALHE, "{d}");
            assert!(
                d == alloc::format!("pelo processo 1234 (? {r} de duke-oficial): {texto}")
                    || d == alloc::format!("pelo processo 1234 (? {r} de ?): {texto}"),
                "{d}"
            );
        }
        for de in ["fornecedor-externo1", "fornecedor-externo-ab"] {
            let pelo = alloc::format!("pelo processo 1234 ({nome} {r} de {de})");
            for filho in [1235u64, 5000, u64::MAX] {
                let texto = alloc::format!("filho {filho}");
                assert_eq!(
                    detalhe_composto(Some(&pelo), &texto, ""),
                    alloc::format!("pelo processo 1234 (? {r} de {de}): {texto}")
                );
            }
        }
        // Com 16 dígitos, o maior nome e o maior editor passam do teto com
        // qualquer fio — o de um dígito também —; com 8, o fio de dois
        // dígitos cabia.
        let antigo = alloc::format!("pelo processo 12 ({nome} abcd1234 de {editor})");
        assert_eq!(antigo.len(), MAIOR_DETALHE);
        assert_eq!(detalhe_composto(Some(&antigo), "", ""), antigo);
        for fio in [1u64, 12, 123, 1234, u64::MAX] {
            let pelo = alloc::format!("pelo processo {fio} ({nome} {r} de {editor})");
            assert!(pelo.len() > MAIOR_DETALHE, "{pelo}");
            assert_eq!(
                detalhe_composto(Some(&pelo), "", ""),
                alloc::format!("pelo processo {fio} (? {r} de {editor})")
            );
            let motivo = "recurso fora do alcance do papel";
            assert_eq!(
                detalhe_composto(Some(&pelo), motivo, ""),
                alloc::format!("pelo processo {fio} (? {r} de ?): {motivo}")
            );
        }
        let pelo = alloc::format!("pelo processo 1234 ({nome} {r} de {})", &editor[..13]);
        let d = detalhe_composto(
            Some(&pelo),
            "o papel e o teto de um administrador: delega, nao se exerce",
            "",
        );
        assert_eq!(
            d,
            "pelo processo 1234 (? abcd1234ef567890 de ?): o papel e o teto de um administrador: delega, ?"
        );
    }

    /// O achado 4 do adversário do F1: o texto que perde o fim não deixa
    /// uma palavra pela metade — o pedaço de um nome é o nome válido de
    /// outro editor, e o de um número, outro número. O corte recua até o
    /// espaço, a marca fica no lugar do que saiu, e a falta continua
    /// reconhecida.
    #[test]
    fn o_corte_nao_deixa_palavra_pela_metade() {
        use crate::procedencia::{Falta, nao_confiado};
        assert_eq!(MARCA_DO_CORTE, alloc::format!(" {OMITIDO}"));
        // O editor em quem o papel não confia, de 25 bytes, no motivo: o
        // corte de caractere deixava `fornecedor-ex`.
        let editor = "fornecedor-externo-abcdef";
        let d = detalhe_composto(
            Some(&alloc::format!(
                "pelo processo 1234 (loja abcd1234 de {editor})"
            )),
            &nao_confiado(editor),
            "; decisao 123456",
        );
        assert_eq!(
            d,
            "pelo processo 1234 (? abcd1234 de ?): o papel nao confia no editor ?; decisao 123456"
        );
        assert_eq!(
            Falta::do_motivo(texto_de(&d, "; decisao 123456")),
            Some(Falta::NaoConfiado)
        );
        // O nascimento de um código de fora, pedido por um da imagem: o
        // corte deixava `de duke-of`.
        let d = detalhe_composto(
            Some("pelo processo 94 (instalador 0a1b2c3d)"),
            "processo 1234 lancado: codigo abcd1234 de duke-oficial",
            "; decisao 123456",
        );
        assert_eq!(
            d,
            "pelo processo 94 (? 0a1b2c3d): processo 1234 lancado: codigo abcd1234 de ?; decisao 123456"
        );
        // O mesmo com os resumos de 16 dígitos, os do kernel desde o
        // A9-RESUMO: o resumo do código lançado não cabe mais ao lado de
        // quem pediu e da citação, e sai inteiro, com o editor — nenhum
        // pedaço dele fica. O processo novo o diz inteiro na descrição do
        // primeiro pedido dele.
        let d = detalhe_composto(
            Some("pelo processo 94 (instalador 0a1b2c3d4e5f6071)"),
            "processo 1234 lancado: codigo abcd1234ef567890 de duke-oficial",
            "; decisao 123456",
        );
        assert_eq!(
            d,
            "pelo processo 94 (? 0a1b2c3d4e5f6071): processo 1234 lancado: codigo ?; decisao 123456"
        );
        // Um número no fim: sai inteiro — o corte deixava `581..5`.
        let d = detalhe_composto(
            Some("pelo processo 1707 (fluxos 91d8d1d6)"),
            "lote a gravar: 1 operacoes, versoes 581..582",
            "; decisao 12345678901",
        );
        assert_eq!(
            d,
            "pelo processo 1707 (? 91d8d1d6): lote a gravar: 1 operacoes, versoes ?; decisao 12345678901"
        );
        // Em qualquer combinação: o detalhe cabe, a citação fica inteira no
        // fim, e o texto que perdeu o fim é um começo dele que termina numa
        // palavra inteira, com a marca — ou só a marca —, e a palavra
        // seguinte não caberia.
        let nome = "n".repeat(crate::manifesto::MAIOR_NOME);
        let maior = "e".repeat(crate::arquivo::MAIOR_NOME);
        // O resumo de 8 dígitos, o das descrições que o journal guarda, e o
        // de 16, o do kernel desde o A9-RESUMO.
        let textos = [
            String::from(Falta::NaoConfere.motivo()),
            String::from(Falta::EditorDesconhecido.motivo()),
            nao_confiado(&maior),
            alloc::format!("processo {} lancado: codigo abcd1234 de {maior}", u64::MAX),
            alloc::format!(
                "processo {} lancado: codigo abcd1234ef567890 de {maior}",
                u64::MAX
            ),
            String::from("o manifesto nao declara credential.change_self"),
            String::from("adiada: a ordem das gravacoes com outro fio"),
            "ação ".repeat(30),
            "z".repeat(120),
            alloc::format!("filho {}", u64::MAX),
        ];
        let pelos = [
            None,
            Some(String::from("pelo processo 7 (kernel)")),
            Some(String::from("pela relacao 5a5a5a5a, atestado 01020304")),
            Some(alloc::format!(
                "pelo processo 1234567 ({nome} abcd1234 de {maior})"
            )),
            Some(alloc::format!(
                "pelo processo {} ({nome} abcd1234)",
                u64::MAX
            )),
            Some(alloc::format!(
                "pelo processo 1234567 ({nome} abcd1234ef567890 de {maior})"
            )),
            Some(alloc::format!(
                "pelo processo {} ({nome} abcd1234ef567890 de {maior})",
                u64::MAX
            )),
            Some(alloc::format!(
                "pelo processo {} ({nome} abcd1234ef567890)",
                u64::MAX
            )),
        ];
        for texto in &textos {
            for pelo in &pelos {
                for citacao in ["", "; decisao 123456", "; decisao 18446744073709551615"] {
                    let d = detalhe_composto(pelo.as_deref(), texto, citacao);
                    assert!(d.len() <= MAIOR_DETALHE, "{d}");
                    let antes = d.strip_suffix(citacao).expect("a citacao no fim");
                    let gravado = match pelo.as_deref() {
                        Some(p) if p.starts_with("pelo processo ") => {
                            antes.split_once("): ").expect("quem pediu").1
                        }
                        Some(p) => antes
                            .strip_prefix(&alloc::format!("{p}: "))
                            .expect("quem pediu"),
                        None => antes,
                    };
                    if gravado == texto.as_str() {
                        continue;
                    }
                    if gravado == OMITIDO {
                        let primeira = texto.split(' ').next().unwrap_or_default();
                        assert!(
                            d.len() - OMITIDO.len() + primeira.len() + MARCA_DO_CORTE.len()
                                > MAIOR_DETALHE,
                            "{d}"
                        );
                        continue;
                    }
                    let guardado = gravado.strip_suffix(MARCA_DO_CORTE).expect("a marca");
                    assert!(
                        texto.starts_with(&alloc::format!("{guardado} ")),
                        "{d} / {texto}"
                    );
                    if let Some(proximo) = texto[guardado.len() + 1..].find(' ') {
                        assert!(d.len() + proximo + 1 > MAIOR_DETALHE, "{d} / {texto}");
                    }
                }
            }
        }
    }

    /// O começo do resumo de uma descrição, inteira ou abreviada — o de 16
    /// dígitos, que o kernel escreve, e o de 8, das descrições que o
    /// journal guarda —; nenhum para a descrição sem resumo, fora da forma
    /// ou com um resumo de outro tamanho.
    #[test]
    fn o_resumo_da_descricao() {
        for (descricao, resumo) in [
            ("loja abcd1234ef567890", Some("abcd1234ef567890")),
            (
                "loja abcd1234ef567890 de duke-oficial",
                Some("abcd1234ef567890"),
            ),
            ("sem manifesto abcd1234ef567890", Some("abcd1234ef567890")),
            ("? abcd1234ef567890 de ?", Some("abcd1234ef567890")),
            ("loja abcd1234ef56789", None),
            ("loja abcd1234ef5678901", None),
            ("loja abcd1234e", None),
            ("loja ABCD1234EF567890", None),
            ("loja abcd1234ef56789g", None),
            ("loja abcd1234", Some("abcd1234")),
            ("loja abcd1234 de duke-oficial", Some("abcd1234")),
            ("sem manifesto abcd1234", Some("abcd1234")),
            ("sem manifesto abcd1234 de duke", Some("abcd1234")),
            ("? abcd1234", Some("abcd1234")),
            ("? abcd1234 de duke-oficial", Some("abcd1234")),
            ("? abcd1234 de ?", Some("abcd1234")),
            ("kernel", None),
            ("sem imagem", None),
            ("loja abcd123", None),
            ("loja abcd1234 do x", None),
            ("loja ABCD1234", None),
        ] {
            assert_eq!(resumo_da_descricao(descricao), resumo, "{descricao}");
        }
    }

    /// O começo do resumo que a descrição escreve: os oito primeiros bytes,
    /// em 16 dígitos hexadecimais minúsculos — e quem lê a descrição o
    /// reconhece, com o editor, como reconhece o de 8 dígitos.
    #[test]
    fn o_comeco_do_resumo_tem_16_digitos() {
        let mut fixo = [0u8; 32];
        fixo[..8].copy_from_slice(&[0xab, 0xcd, 0x12, 0x34, 0xef, 0x56, 0x78, 0x90]);
        fixo[8..].fill(0xff);
        assert_eq!(comeco_do_resumo(&fixo), "abcd1234ef567890");
        assert_eq!(comeco_do_resumo(&[0; 32]), "0000000000000000");
        let r = resumo_dos_parametros(b"um executavel");
        let c = comeco_do_resumo(&r);
        let esperado: String = r[..8].iter().map(|b| alloc::format!("{b:02x}")).collect();
        assert_eq!(c, esperado);
        assert_eq!(c.len(), DIGITOS_DO_RESUMO);
        for (descricao, editor) in [
            (alloc::format!("loja {c}"), None),
            (
                alloc::format!("loja {c} de duke-oficial"),
                Some("duke-oficial"),
            ),
            (alloc::format!("sem manifesto {c} de ?"), Some(OMITIDO)),
            (alloc::format!("? {c}"), None),
        ] {
            assert_eq!(
                resumo_da_descricao(&descricao),
                Some(c.as_str()),
                "{descricao}"
            );
            assert_eq!(editor_da_descricao(&descricao), Some(editor), "{descricao}");
        }
        // O de 8 dígitos é o começo do de 16 do mesmo executável: o que a
        // descrição de antes do A9-RESUMO dizia.
        assert!(c.starts_with(&c[..DIGITOS_DO_RESUMO_ANTIGO]));
        assert_eq!(
            resumo_da_descricao(&alloc::format!("loja {}", &c[..DIGITOS_DO_RESUMO_ANTIGO])),
            Some(&c[..DIGITOS_DO_RESUMO_ANTIGO])
        );
    }

    /// O tempo de um registro nunca fica abaixo do anterior, nem depois de
    /// o anterior sair do anel.
    #[test]
    fn o_tempo_nao_volta() {
        let mut c = Cadeia::nova(1);
        c.anexar(evento(10));
        c.anexar(evento(3));
        assert_eq!(c.ultimos(1).next().unwrap().evento.ts_ms, 100);
        c.anexar(evento(20));
        assert_eq!(c.ultimos(1).next().unwrap().evento.ts_ms, 200);
    }

    /// O que sai do anel antes de ser gravado vira uma lacuna, com o elo
    /// do último perdido; o journal com a lacuna refaz a mesma cabeça.
    #[test]
    fn o_anel_que_perde_deixa_uma_lacuna() {
        let mut a = Cadeia::nova(4);
        for i in 0..10 {
            a.anexar(variado(i));
        }
        // Gravados até a 2: a 3 a 6 saíram do anel sem chegar ao journal.
        let falta = a.a_gravar(2);
        let lacuna = falta.lacuna.unwrap();
        assert_eq!((lacuna.primeira, lacuna.ultima), (3, 6));
        assert_eq!(lacuna.elo, a.ancora());
        let seqs: Vec<u64> = falta.registros.iter().map(|r| r.seq).collect();
        assert_eq!(seqs, [7, 8, 9, 10]);

        let mut b = Cadeia::nova(4);
        for i in 0..2 {
            b.repor(i + 1, variado(i)).unwrap();
        }
        assert!(
            b.pular(Lacuna {
                primeira: 4,
                ..lacuna
            })
            .is_err(),
            "fora de sequencia"
        );
        assert!(
            b.pular(Lacuna {
                ultima: 2,
                ..lacuna
            })
            .is_err(),
            "ao contrario"
        );
        b.pular(lacuna).unwrap();
        for r in &falta.registros {
            b.repor(r.seq, r.evento.clone()).unwrap();
        }
        assert_eq!(b.cabeca(), a.cabeca());
        assert_eq!(b.verificar(), Ok(a.cabeca()));

        // Sem nada perdido, não há lacuna; com tudo gravado, nada falta.
        assert!(a.a_gravar(6).lacuna.is_none());
        assert_eq!(a.a_gravar(6).registros.len(), 4);
        assert!(a.a_gravar(10).registros.is_empty());
        assert!(a.a_gravar(10).lacuna.is_none());
    }

    /// O boot continua a cadeia do journal com o que registrou antes de
    /// lê-lo: as sequências seguem, e o tempo sobe ao do journal.
    #[test]
    fn continuar_com_o_que_veio_antes() {
        let mut journal = Cadeia::nova(10);
        for i in 0..3 {
            journal.anexar(evento(i + 50));
        }
        let mut boot = Cadeia::nova(10);
        boot.anexar(evento(1));
        boot.anexar(evento(2));
        journal.continuar_com(&boot);
        assert_eq!(journal.ultima_seq(), 5);
        let ultimos: Vec<&Registro> = journal.ultimos(2).collect();
        assert_eq!(ultimos[0].evento.metodo, "fs.read");
        assert!(ultimos.iter().all(|r| r.evento.ts_ms == 520));
        assert_eq!(journal.verificar(), Ok(journal.cabeca()));
    }

    #[test]
    fn detalhe_tem_teto() {
        let mut c = Cadeia::nova(4);
        let mut e = evento(0);
        e.detalhe = "é".repeat(100);
        c.anexar(e);
        let d = &c.ultimos(1).next().unwrap().evento.detalhe;
        assert!(d.len() <= MAIOR_DETALHE);
    }

    /// Eventos de todos os tamanhos: cada campo opcional presente e
    /// ausente, texto que não é ASCII, os cinco textos vazios — o menor — e
    /// um texto acima do teto de um campo, com um caractere de dois bytes
    /// em cima do corte.
    fn de_todos_os_tamanhos() -> Vec<Evento> {
        let mut v: Vec<Evento> = (0..12).map(variado).collect();
        let mut menor = evento(0);
        menor.sessao_de_pessoa = None;
        menor.chave = None;
        menor.agente = String::new();
        menor.papel = String::new();
        menor.metodo = String::new();
        menor.recurso = String::new();
        menor.detalhe = String::new();
        v.push(menor);
        let mut enorme = evento(1);
        enorme.recurso = "x".repeat(u16::MAX as usize - 1) + "é" + "fim";
        v.push(enorme);
        v
    }

    /// O tamanho dito é o da codificação, para todo evento — com o corte
    /// do texto acima do teto inclusive —, e nunca menos que o menor; o
    /// evento de textos vazios e sem os opcionais é o menor.
    #[test]
    fn o_tamanho_codificado_e_o_da_codificacao() {
        let eventos = de_todos_os_tamanhos();
        for (i, e) in eventos.iter().enumerate() {
            let n = codificar(i as u64 + 1, e).len();
            assert_eq!(tamanho_codificado(e), n, "evento {i}");
            assert!(n >= MENOR_CODIFICADO, "evento {i}");
        }
        assert_eq!(tamanho_codificado(&eventos[12]), MENOR_CODIFICADO);
        // O texto acima do teto vai cortado antes do caractere que o
        // atravessaria: os 65 534 `x`, e nada do `é`.
        let enorme = &eventos[13];
        assert_eq!(
            tamanho_codificado(enorme) - tamanho_codificado(&evento(1)),
            u16::MAX as usize - 1 - evento(1).recurso.len()
        );
    }

    /// `codificar_em` acrescenta exatamente o que `codificar` dá, um
    /// depois do outro, sem mexer no que já estava; e, com o lugar
    /// reservado antes pelo tamanho dito, não troca de memória: nenhum
    /// pedido ao alocador no meio.
    #[test]
    fn codificar_em_acrescenta_o_mesmo_sem_alocar() {
        let eventos = de_todos_os_tamanhos();
        let total: usize = 3 + eventos.iter().map(tamanho_codificado).sum::<usize>();
        let mut v = Vec::with_capacity(total);
        v.extend_from_slice(b"abc");
        let antes = v.as_ptr();
        let mut esperado = b"abc".to_vec();
        for (i, e) in eventos.iter().enumerate() {
            codificar_em(&mut v, i as u64 + 7, e);
            esperado.extend_from_slice(&codificar(i as u64 + 7, e));
        }
        assert_eq!(v, esperado);
        assert_eq!(v.len(), total);
        assert_eq!(v.as_ptr(), antes, "a codificacao trocou de memoria");
        // E volta: cada um, lido do lugar dele, é o evento de antes — o
        // de texto acima do teto, cortado.
        let mut inicio = 3;
        for (i, e) in eventos.iter().enumerate().take(13) {
            let fim = inicio + tamanho_codificado(e);
            assert_eq!(decodificar(&v[inicio..fim]), Ok((i as u64 + 7, e.clone())));
            inicio = fim;
        }
    }

    /// Os guardados depois de uma sequência e até ela, achados pela
    /// posição — sem passar pela janela —, são os mesmos que o filtro pela
    /// sequência dá: sem nenhum guardado, com a janela pela metade, depois
    /// de o anel dar a volta e depois de uma lacuna reposta. E a lacuna
    /// depois de uma sequência é a de [`Cadeia::a_gravar`].
    #[test]
    fn antes_e_depois_pela_posicao_sao_os_do_filtro() {
        fn confere(c: &Cadeia, ate: u64) {
            let todos: Vec<u64> = c.ultimos(usize::MAX).map(|r| r.seq).collect();
            for g in 0..=ate + 2 {
                let depois: Vec<u64> = c.guardados_depois_de(g).map(|r| r.seq).collect();
                let antes: Vec<u64> = c.guardados_ate(g).map(|r| r.seq).collect();
                let filtro = |f: &dyn Fn(u64) -> bool| -> Vec<u64> {
                    todos.iter().copied().filter(|s| f(*s)).collect()
                };
                assert_eq!(depois, filtro(&|s: u64| s > g), "depois de {g}");
                assert_eq!(antes, filtro(&|s: u64| s <= g), "ate {g}");
                let falta = c.a_gravar(g);
                let seqs: Vec<u64> = falta.registros.iter().map(|r| r.seq).collect();
                assert_eq!(seqs, depois, "a gravar depois de {g}");
                assert_eq!(falta.lacuna, c.lacuna_depois_de(g), "lacuna depois de {g}");
            }
            // A sequência mais alta que há não passa do fim, nem dá a volta.
            assert_eq!(c.guardados_depois_de(u64::MAX).count(), 0);
            assert_eq!(c.guardados_ate(u64::MAX).count(), todos.len());
            assert_eq!(c.lacuna_depois_de(u64::MAX), None);
            assert!(c.a_gravar(u64::MAX).lacuna.is_none());
        }
        let mut c = Cadeia::nova(4);
        confere(&c, 0);
        for i in 0..3 {
            c.anexar(variado(i));
        }
        confere(&c, 3);
        for i in 3..10 {
            c.anexar(variado(i));
        }
        confere(&c, 10);
        assert_eq!(
            c.lacuna_depois_de(2).map(|l| (l.primeira, l.ultima)),
            Some((3, 6))
        );
        let mut b = Cadeia::nova(4);
        b.pular(Lacuna {
            primeira: 1,
            ultima: 5,
            elo: [3; 32],
        })
        .unwrap();
        confere(&b, 6);
        b.anexar(variado(1));
        confere(&b, 7);
    }

    /// O registro preparado e anexado é o que `anexar` daria — a mesma
    /// sequência, o mesmo tempo (o que voltava sobe ao do anterior), o
    /// mesmo anterior, o mesmo elo —; o `Arc` dele é o que entra no anel,
    /// sem cópia; e o que sai pela ponta volta a quem anexou: o mais velho,
    /// só com a referência de quem o recebeu, e a âncora no elo dele.
    #[test]
    fn o_preparado_e_o_anexado() {
        let mut a = Cadeia::nova(4);
        let mut b = Cadeia::nova(4);
        for i in 0..10 {
            let mut e = variado(i);
            if i % 3 == 0 {
                e.ts_ms = 0;
            }
            assert_eq!(a.anexar(e.clone()), i + 1);
            let p = Preparado::novo(e);
            let ponteiro = Arc::as_ptr(&p.0);
            let mais_velho = b.ultimos(usize::MAX).next().map(|r| (r.seq, r.elo));
            let (seq, saiu) = b.anexar_preparado(p);
            assert_eq!(seq, i + 1);
            let entrou = b.ultimos_compartilhados(1).next().unwrap();
            assert_eq!(Arc::as_ptr(entrou), ponteiro, "o registro foi copiado");
            match saiu {
                Some(s) => {
                    assert!(i >= 4, "saiu um registro do anel que nao estava cheio");
                    assert_eq!(Some((s.seq, s.elo)), mais_velho);
                    assert_eq!(b.ancora(), s.elo);
                    assert_eq!(Arc::strong_count(&s), 1, "o anel ainda segura o que saiu");
                }
                None => assert!(i < 4, "o anel cheio nao devolveu o que saiu"),
            }
        }
        assert_eq!(copiar(a.ultimos(usize::MAX)), copiar(b.ultimos(usize::MAX)));
        assert_eq!(
            (a.cabeca(), a.ancora(), a.ultima_seq(), a.guardados()),
            (b.cabeca(), b.ancora(), b.ultima_seq(), b.guardados())
        );
        assert_eq!(b.verificar(), Ok(b.cabeca()));
        assert!(
            b.ultimos_compartilhados(usize::MAX)
                .all(|r| Arc::strong_count(r) == 1),
            "um registro do anel com outra referencia"
        );
    }

    /// Os compartilhados são os registros do anel — os mesmos objetos, na
    /// mesma ordem — que os guardados depois de uma sequência e até ela e
    /// os últimos `n` dão, e os que o filtro pela sequência e o fim da
    /// janela dão: em toda posição, antes do primeiro guardado, no meio, no
    /// último, depois dele e no fim dos números; sem nenhum guardado, com a
    /// janela pela metade, depois de o anel dar a volta e depois de uma
    /// lacuna reposta. Os de até uma sequência são, um a um, os objetos que
    /// o anel guarda até ela — conferidos contra os ponteiros dos últimos,
    /// e não contra `guardados_ate`, que é feito deles.
    #[test]
    fn os_compartilhados_sao_os_do_anel() {
        fn confere(c: &Cadeia, ate: u64) {
            let todos: Vec<u64> = c.ultimos(usize::MAX).map(|r| r.seq).collect();
            for g in (0..=ate + 2).chain([u64::MAX - 1, u64::MAX]) {
                let pela_posicao: Vec<*const Registro> = c
                    .guardados_depois_de(g)
                    .map(|r| r as *const Registro)
                    .collect();
                let compartilhados: Vec<*const Registro> =
                    c.compartilhados_depois_de(g).map(Arc::as_ptr).collect();
                assert_eq!(compartilhados, pela_posicao, "depois de {g}");
                let seqs: Vec<u64> = c.compartilhados_depois_de(g).map(|r| r.seq).collect();
                let filtro: Vec<u64> = todos.iter().copied().filter(|s| *s > g).collect();
                assert_eq!(seqs, filtro, "depois de {g}");
                let ate_g: Vec<*const Registro> =
                    c.compartilhados_ate(g).map(Arc::as_ptr).collect();
                let do_anel: Vec<*const Registro> = c
                    .ultimos(usize::MAX)
                    .filter(|r| r.seq <= g)
                    .map(|r| r as *const Registro)
                    .collect();
                assert_eq!(ate_g, do_anel, "ate {g}");
                let seqs: Vec<u64> = c.compartilhados_ate(g).map(|r| r.seq).collect();
                let filtro: Vec<u64> = todos.iter().copied().filter(|s| *s <= g).collect();
                assert_eq!(seqs, filtro, "ate {g}");
            }
            for n in [0, 1, 2, 3, 4, 5, usize::MAX] {
                let ultimos: Vec<*const Registro> =
                    c.ultimos(n).map(|r| r as *const Registro).collect();
                let compartilhados: Vec<*const Registro> =
                    c.ultimos_compartilhados(n).map(Arc::as_ptr).collect();
                assert_eq!(compartilhados, ultimos, "ultimos {n}");
                let seqs: Vec<u64> = c.ultimos_compartilhados(n).map(|r| r.seq).collect();
                assert_eq!(
                    seqs,
                    todos[todos.len() - n.min(todos.len())..],
                    "ultimos {n}"
                );
            }
        }
        let mut c = Cadeia::nova(4);
        confere(&c, 0);
        for i in 0..3 {
            c.anexar(variado(i));
        }
        confere(&c, 3);
        for i in 3..10 {
            c.anexar(variado(i));
        }
        confere(&c, 10);
        let mut b = Cadeia::nova(4);
        b.pular(Lacuna {
            primeira: 1,
            ultima: 5,
            elo: [3; 32],
        })
        .unwrap();
        confere(&b, 6);
        b.anexar(variado(1));
        confere(&b, 7);
    }

    /// A conta refeita da fotografia — a âncora e os `Arc` de todos os
    /// guardados, tirados juntos — é a de [`Cadeia::verificar`]: com a
    /// cadeia inteira, e com cada parte de um registro do meio estragada na
    /// memória do anel — o evento, o anterior, o elo, o número —, que as
    /// duas acusam no mesmo registro. E a fotografia não muda depois de o
    /// anel andar: confere como conferia, com a cabeça de quando foi tirada.
    #[test]
    fn a_fotografia_confere_como_o_anel() {
        type Fotografia = ([u8; 32], Vec<Arc<Registro>>);
        let fotografia = |c: &Cadeia| -> Fotografia {
            (
                c.ancora(),
                c.ultimos_compartilhados(usize::MAX).cloned().collect(),
            )
        };
        let refeita = |f: &Fotografia| verificar(f.0, f.1.iter().map(|r| &**r));
        let mut c = Cadeia::nova(8);
        assert_eq!(refeita(&fotografia(&c)), Ok(GENESE));
        for i in 0..20 {
            c.anexar(variado(i));
        }
        let f = fotografia(&c);
        assert_eq!(refeita(&f), c.verificar());
        assert_eq!(refeita(&f), Ok(c.cabeca()));
        let cabeca = c.cabeca();
        for i in 20..40 {
            c.anexar(variado(i));
        }
        assert_eq!(refeita(&f), Ok(cabeca));
        assert_eq!(c.verificar(), Ok(c.cabeca()));
        let estragos: [fn(&mut Registro); 6] = [
            |r| r.evento.detalhe.push('x'),
            |r| r.evento.ts_ms += 1,
            |r| r.anterior[0] ^= 1,
            |r| r.elo[31] ^= 1,
            |r| r.seq += 1,
            |r| {
                r.evento.titular = if r.evento.titular == Titular::Kernel {
                    Titular::Agente
                } else {
                    Titular::Kernel
                }
            },
        ];
        for (i, estragar) in estragos.iter().enumerate() {
            let mut d = Cadeia::nova(8);
            for j in 0..20 {
                d.anexar(variado(j));
            }
            let antes = fotografia(&d);
            let cabeca_antes = d.cabeca();
            let alvo = d.registros.len() / 2;
            estragar(Arc::make_mut(&mut d.registros[alvo]));
            let esperado = d.verificar();
            assert!(esperado.is_err(), "estrago {i}");
            assert_eq!(refeita(&fotografia(&d)), esperado, "estrago {i}");
            // A fotografia de antes do estrago não o vê: o estrago, com ela
            // segurando o registro, foi feito numa cópia.
            assert_eq!(refeita(&antes), Ok(cabeca_antes), "estrago {i}");
        }
    }

    /// Segurar o `Arc` de um registro não muda o anel: ele sai pela ponta
    /// na hora dele, a âncora é o elo dele, a lacuna e a janela são as de
    /// sempre, a cadeia confere, e quem o segura continua lendo o mesmo
    /// registro.
    #[test]
    fn segurar_um_registro_nao_muda_o_anel() {
        let mut c = Cadeia::nova(4);
        for i in 0..4 {
            c.anexar(variado(i));
        }
        let velho = c
            .ultimos_compartilhados(usize::MAX)
            .next()
            .cloned()
            .unwrap();
        let (seq, elo_dele) = (velho.seq, velho.elo);
        let (_, saiu) = c.anexar_preparado(Preparado::novo(variado(4)));
        let saiu = saiu.expect("o anel cheio devolve o que saiu");
        assert!(Arc::ptr_eq(&saiu, &velho));
        drop(saiu);
        assert_eq!(Arc::strong_count(&velho), 1);
        assert_eq!(c.ancora(), elo_dele);
        assert_eq!(c.ultimos(usize::MAX).next().map(|r| r.seq), Some(seq + 1));
        assert!(c.registro(seq).is_none());
        assert_eq!(
            c.lacuna_depois_de(0),
            Some(Lacuna {
                primeira: 1,
                ultima: seq,
                elo: elo_dele
            })
        );
        assert_eq!(c.verificar(), Ok(c.cabeca()));
        assert_eq!((velho.seq, velho.elo), (seq, elo_dele));
    }

    /// O lugar dos ponteiros do anel cheio é reservado na criação: anexar
    /// — até encher, e depois, com o anel dando a volta — nunca faz o anel
    /// crescer, nem pedir memória, com a trava de quem o guarda na mão.
    #[test]
    fn o_anel_nao_cresce_ao_anexar() {
        for capacidade in [1, 4, 100] {
            let mut c = Cadeia::nova(capacidade);
            let reservado = c.registros.capacity();
            assert!(reservado >= capacidade, "capacidade {capacidade}");
            for i in 0..(capacidade as u64 * 2 + 3) {
                let (_, saiu) = c.anexar_preparado(Preparado::novo(variado(i)));
                drop(saiu);
                assert_eq!(
                    c.registros.capacity(),
                    reservado,
                    "capacidade {capacidade}, registro {i}"
                );
            }
        }
    }

    /// O anel de um registro só: a cabeça do novo é o elo do que sai, a
    /// âncora passa a ser esse elo, e a janela — de um — confere a partir
    /// dela, a cada registro.
    #[test]
    fn o_anel_de_um_registro_confere() {
        let mut c = Cadeia::nova(1);
        for i in 0..4 {
            let cabeca = c.cabeca();
            let (seq, saiu) = c.anexar_preparado(Preparado::novo(variado(i)));
            assert_eq!(seq, i + 1);
            let entrou = c.ultimos(1).next().unwrap();
            assert_eq!(entrou.anterior, cabeca);
            match saiu {
                Some(s) => {
                    assert_eq!(s.elo, cabeca);
                    assert_eq!(c.ancora(), cabeca);
                }
                None => assert_eq!(i, 0),
            }
            assert_eq!(c.guardados(), 1);
            assert_eq!(c.verificar(), Ok(c.cabeca()));
        }
    }

    // -----------------------------------------------------------------
    // A reconstrução do boot sem memória pedida nem devolvida com a trava:
    // `continuar_tirando_de`, `repor_lido` e `pular_trocando`, cada uma
    // contra a conta de antes — `continuar_com`, `repor` e `pular` —, que
    // fica como oráculo.
    // -----------------------------------------------------------------

    /// Os registros da janela, copiados: o que se compara de duas cadeias.
    fn janela(c: &Cadeia) -> Vec<Registro> {
        c.ultimos(usize::MAX).cloned().collect()
    }

    /// As duas cadeias são a mesma: a janela registro a registro — a
    /// sequência, o evento, o anterior e o elo —, a âncora, a cabeça, a
    /// próxima sequência e o tempo do último.
    fn mesma(a: &Cadeia, b: &Cadeia, caso: &str) {
        assert_eq!(janela(a), janela(b), "{caso}: a janela");
        assert_eq!(a.ancora(), b.ancora(), "{caso}: a ancora");
        assert_eq!(a.cabeca(), b.cabeca(), "{caso}: a cabeca");
        assert_eq!(a.ultima_seq(), b.ultima_seq(), "{caso}: a ultima");
        assert_eq!(a.ultimo_ts, b.ultimo_ts, "{caso}: o tempo");
        assert_eq!(a.verificar(), Ok(a.cabeca()), "{caso}: a de antes confere");
        assert_eq!(b.verificar(), Ok(b.cabeca()), "{caso}: a nova confere");
    }

    /// Uma cadeia de `capacidade`, com `n` registros a partir do tempo
    /// `base`, e uma lacuna depois dos `antes_da_lacuna` primeiros, se
    /// houver.
    fn montada(capacidade: usize, n: u64, base: u64, lacuna: Option<u64>) -> Cadeia {
        let mut c = Cadeia::nova(capacidade);
        for i in 0..n {
            if lacuna == Some(i) {
                let primeira = c.ultima_seq() + 1;
                c.pular(Lacuna {
                    primeira,
                    ultima: primeira + 6,
                    elo: [0xA5; 32],
                })
                .unwrap();
            }
            let mut e = variado(i);
            e.ts_ms = base + i;
            c.anexar(e);
        }
        c
    }

    /// `continuar_tirando_de` faz a cadeia de `continuar_com`, em toda
    /// combinação de anel do journal — vazio, com um, pela metade, cheio,
    /// que já deu a volta, depois de uma lacuna — e da cadeia do boot —
    /// vazia, com um, pela metade, cheia, que deu a volta —, com o tempo do
    /// boot abaixo do do journal (o anel o sobe) e acima. O que sai pela
    /// ponta vai para `soltar`, na ordem, e com o resto da janela se
    /// encadeia na âncora de antes; a cadeia do boot fica com o anel vazio;
    /// e cada registro que ninguém segurava entrou como estava — o mesmo
    /// `Arc` —, sem cópia.
    #[test]
    fn continuar_tirando_e_a_conta_de_continuar_com() {
        for capacidade in [1usize, 3, 8] {
            let c = capacidade as u64;
            for n_journal in [0, 1, c / 2 + 1, c, 2 * c + 1] {
                for lacuna in [None, Some(n_journal / 2)] {
                    if lacuna.is_some() && n_journal == 0 {
                        continue;
                    }
                    for n_boot in [0, 1, c / 2 + 1, c, 3 * c] {
                        for base_boot in [0u64, 1_000_000] {
                            let caso = alloc::format!(
                                "capacidade {capacidade}, journal {n_journal}, lacuna {lacuna:?}, boot {n_boot}, tempo {base_boot}"
                            );
                            let mut oraculo = montada(capacidade, n_journal, 500, lacuna);
                            let mut nova = montada(capacidade, n_journal, 500, lacuna);
                            let boot_oraculo = montada(capacidade, n_boot, base_boot, None);
                            let mut boot = montada(capacidade, n_boot, base_boot, None);
                            let ancora_antes = nova.ancora();
                            let antes: Vec<Registro> = janela(&nova);
                            let ponteiros: Vec<*const Registro> =
                                boot.registros.iter().map(Arc::as_ptr).collect();
                            let mut soltar = Vec::with_capacity(2 * capacidade);
                            oraculo.continuar_com(&boot_oraculo);
                            let copiados = nova.continuar_tirando_de(&mut boot, &mut soltar);
                            assert_eq!(copiados, 0, "{caso}: ninguem segurava nada");
                            mesma(&oraculo, &nova, &caso);
                            assert_eq!(boot.guardados(), 0, "{caso}: a do boot ficou com o anel");
                            // Os que saíram pela ponta: os primeiros da janela
                            // de antes e da continuada, na ordem — com o resto
                            // da janela, a cadeia inteira desde a âncora.
                            let saidos =
                                (antes.len() + boot_oraculo.guardados()).saturating_sub(capacidade);
                            assert_eq!(soltar.len(), saidos, "{caso}: os que sairam");
                            assert_eq!(
                                verificar(
                                    ancora_antes,
                                    soltar.iter().map(|r| &**r).chain(nova.ultimos(usize::MAX))
                                ),
                                Ok(nova.cabeca()),
                                "{caso}: os que sairam e a janela se encadeiam"
                            );
                            // Cada registro do boot que ficou na janela, ou que
                            // saiu pela ponta, é o mesmo `Arc` de antes.
                            let depois: Vec<*const Registro> = soltar
                                .iter()
                                .map(Arc::as_ptr)
                                .chain(nova.registros.iter().map(Arc::as_ptr))
                                .collect();
                            for p in &ponteiros {
                                assert!(
                                    depois.contains(p),
                                    "{caso}: um registro do boot foi copiado"
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    /// O registro da cadeia do boot que alguém segura — um ponteiro forte,
    /// ou só uma referência fraca — não muda: o da cadeia nova é uma cópia,
    /// conta como copiado, e o original vai para `soltar`, inteiro. Quem
    /// segurava continua com o que tinha; a referência fraca o alcança
    /// enquanto `soltar` o segura, e não mais depois.
    #[test]
    fn o_registro_que_alguem_segura_e_copiado_e_nao_muda() {
        let mut oraculo = montada(8, 5, 500, None);
        let mut nova = montada(8, 5, 500, None);
        let boot_oraculo = montada(8, 4, 0, None);
        let mut boot = montada(8, 4, 0, None);
        let segurado: Arc<Registro> = boot.registros[1].clone();
        let fraco = Arc::downgrade(&boot.registros[2]);
        let antes_segurado = Registro::clone(&segurado);
        let antes_fraco = Registro::clone(&fraco.upgrade().unwrap());
        let mut soltar = Vec::with_capacity(16);
        oraculo.continuar_com(&boot_oraculo);
        let copiados = nova.continuar_tirando_de(&mut boot, &mut soltar);
        assert_eq!(copiados, 2);
        mesma(&oraculo, &nova, "dois segurados");
        assert_eq!(*segurado, antes_segurado, "o segurado mudou");
        assert!(!nova.registros.iter().any(|r| Arc::ptr_eq(r, &segurado)));
        assert!(soltar.iter().any(|r| Arc::ptr_eq(r, &segurado)));
        assert_eq!(
            *fraco.upgrade().unwrap(),
            antes_fraco,
            "o da referencia fraca mudou"
        );
        drop(soltar);
        drop(boot);
        assert!(
            fraco.upgrade().is_none(),
            "o original ficou preso em algum lugar"
        );
    }

    /// Sem lugar reservado em `soltar`, o que sai pela ponta e o original
    /// copiado são soltos ali mesmo: `soltar` não cresce, e a cadeia é a
    /// mesma.
    #[test]
    fn soltar_sem_lugar_nao_cresce() {
        let mut oraculo = montada(3, 3, 500, None);
        let mut nova = montada(3, 3, 500, None);
        let boot_oraculo = montada(3, 3, 0, None);
        let mut boot = montada(3, 3, 0, None);
        let segurado = boot.registros[0].clone();
        let mut soltar = Vec::new();
        oraculo.continuar_com(&boot_oraculo);
        assert_eq!(nova.continuar_tirando_de(&mut boot, &mut soltar), 1);
        mesma(&oraculo, &nova, "sem lugar");
        assert_eq!(soltar.capacity(), 0);
        drop(segurado);
    }

    /// Os casos de `repor`, para `repor_lido`: os eventos de todos os
    /// tamanhos, um a um, com o anel dando a volta; e cada recusa — fora de
    /// sequência, o tempo voltando, o detalhe acima do teto, e duas e três
    /// delas juntas —, com a mesma palavra, na mesma ordem de conferência,
    /// sem mudar a cadeia, e o lido de volta, inteiro.
    #[test]
    fn repor_lido_e_a_conta_de_repor() {
        for capacidade in [1usize, 4, 12] {
            let mut oraculo = Cadeia::nova(capacidade);
            let mut nova = Cadeia::nova(capacidade);
            let ancora_antes = nova.ancora();
            let mut saidos = Vec::new();
            for (i, mut e) in de_todos_os_tamanhos().into_iter().enumerate() {
                e.ts_ms = 100 + i as u64;
                let seq = i as u64 + 1;
                let caso = alloc::format!("capacidade {capacidade}, registro {seq}");
                assert_eq!(oraculo.repor(seq, e.clone()), Ok(()), "{caso}");
                match nova.repor_lido(Lido::novo(seq, e)) {
                    Ok(saiu) => saidos.extend(saiu),
                    Err((m, _)) => panic!("{caso}: {m}"),
                }
                mesma(&oraculo, &nova, &caso);
            }
            assert_eq!(
                verificar(
                    ancora_antes,
                    saidos.iter().map(|r| &**r).chain(nova.ultimos(usize::MAX))
                ),
                Ok(nova.cabeca()),
                "capacidade {capacidade}: os que sairam e a janela se encadeiam"
            );
            // As recusas, cada uma e juntas.
            let proxima = nova.ultima_seq() + 1;
            let tempo = nova.ultimo_ts;
            let mut acima = evento(0);
            acima.ts_ms = tempo;
            acima.detalhe = "x".repeat(MAIOR_DETALHE + 1);
            let mut volta = evento(0);
            volta.ts_ms = tempo - 1;
            let mut volta_e_acima = acima.clone();
            volta_e_acima.ts_ms = tempo - 1;
            let mut no_teto = evento(0);
            no_teto.ts_ms = tempo;
            no_teto.detalhe = "y".repeat(MAIOR_DETALHE);
            for (seq, e) in [
                (proxima + 1, no_teto.clone()),
                (proxima - 1, no_teto.clone()),
                (proxima, volta.clone()),
                (proxima, acima.clone()),
                (proxima, volta_e_acima.clone()),
                (proxima + 3, volta.clone()),
                (proxima + 3, acima.clone()),
                (proxima + 3, volta_e_acima.clone()),
            ] {
                let esperado = oraculo.repor(seq, e.clone()).unwrap_err();
                let antes = janela(&nova);
                match nova.repor_lido(Lido::novo(seq, e.clone())) {
                    Ok(_) => panic!("repor_lido aceitou o que repor recusa: {esperado}"),
                    Err((m, lido)) => {
                        assert_eq!(m, esperado);
                        assert_eq!(lido.seq, seq);
                        assert_eq!(lido.registro.evento, e, "o lido voltou mudado");
                    }
                }
                assert_eq!(janela(&nova), antes, "a recusa mudou a cadeia");
                mesma(&oraculo, &nova, esperado);
            }
            // E no teto, na sequência e no tempo, entra.
            assert_eq!(oraculo.repor(proxima, no_teto.clone()), Ok(()));
            assert!(nova.repor_lido(Lido::novo(proxima, no_teto)).is_ok());
            mesma(&oraculo, &nova, "no teto");
        }
    }

    /// `pular_trocando` deixa a cadeia de `pular` — a âncora no elo da
    /// lacuna, a próxima sequência depois dela, a janela vazia — e o que se
    /// anexa depois é o mesmo; o anel que volta tem os registros que a
    /// cadeia tinha, e a cadeia fica com o lugar inteiro reservado. A
    /// lacuna fora de sequência é recusada pelas duas, sem mudar nada, e o
    /// vazio volta; um "vazio" com registros, ou com menos lugar, não
    /// entra — o anel é esvaziado ali, e ele volta como veio.
    #[test]
    fn pular_trocando_e_a_conta_de_pular() {
        for capacidade in [1usize, 5, 16] {
            for n in [0u64, 1, capacidade as u64, 3 * capacidade as u64] {
                let caso = alloc::format!("capacidade {capacidade}, {n} registros");
                let mut oraculo = montada(capacidade, n, 0, None);
                let mut nova = montada(capacidade, n, 0, None);
                let tinha = nova.guardados();
                let l = Lacuna {
                    primeira: nova.ultima_seq() + 1,
                    ultima: nova.ultima_seq() + 9,
                    elo: [0x3C; 32],
                };
                oraculo.pular(l).unwrap();
                let velho = nova.pular_trocando(l, Anel::vazio(capacidade)).unwrap();
                assert_eq!(velho.guardados(), tinha, "{caso}: o anel que voltou");
                assert!(nova.registros.capacity() >= capacidade, "{caso}: o lugar");
                mesma(&oraculo, &nova, &caso);
                for i in 0..2 * capacidade as u64 {
                    oraculo.anexar(variado(i + 50));
                    nova.anexar(variado(i + 50));
                }
                mesma(&oraculo, &nova, &caso);
                // A lacuna fora de sequência, e a que acaba antes de começar.
                for ruim in [
                    Lacuna {
                        primeira: l.ultima + 1,
                        ..l
                    },
                    Lacuna {
                        primeira: nova.ultima_seq() + 2,
                        ultima: nova.ultima_seq() + 3,
                        elo: l.elo,
                    },
                    Lacuna {
                        primeira: nova.ultima_seq() + 1,
                        ultima: nova.ultima_seq(),
                        elo: l.elo,
                    },
                ] {
                    let esperado = oraculo.pular(ruim).unwrap_err();
                    match nova.pular_trocando(ruim, Anel::vazio(capacidade)) {
                        Ok(_) => panic!("{caso}: pular_trocando aceitou o que pular recusa"),
                        Err((m, vazio)) => {
                            assert_eq!(m, esperado);
                            assert_eq!(vazio.guardados(), 0);
                        }
                    }
                    mesma(&oraculo, &nova, &caso);
                }
            }
        }
        // Um "vazio" que não serve: com registros, ou com menos lugar.
        for (ruim, caso) in [
            (Anel(montada(4, 2, 0, None).registros), "com registros"),
            (Anel(VecDeque::new()), "sem lugar"),
        ] {
            let mut oraculo = montada(4, 6, 0, None);
            let mut nova = montada(4, 6, 0, None);
            let l = Lacuna {
                primeira: 7,
                ultima: 7,
                elo: [1; 32],
            };
            let veio = ruim.guardados();
            oraculo.pular(l).unwrap();
            let voltou = nova.pular_trocando(l, ruim).unwrap();
            assert_eq!(voltou.guardados(), veio, "{caso}: o vazio voltou mudado");
            assert!(nova.registros.capacity() >= 4, "{caso}: o lugar");
            mesma(&oraculo, &nova, caso);
        }
    }

    /// O desfecho do `user.run` numa recusa sobre quem pede (o #466, no
    /// lote A4) repete o detalhe que o gate gravou, com a decisão citada no
    /// fim — e, acima do teto, sai abreviado como todo detalhe que a
    /// citação alonga: a descrição de quem pediu e depois o fim do texto,
    /// que leva o editor pelo nome ou a contagem da cota. A recusa do gate,
    /// sem a citação, tem mais lugar: aqui, fica com eles inteiros; com o
    /// fio e o editor mais longos, também os perde. Era a demonstração do
    /// I1 do adversário do lote A4, contra a documentação que prometia "o
    /// mesmo detalhe — o editor pelo nome, a contagem da cota"; fica aqui
    /// para a conta não mudar sem ninguém ver. Abaixo do teto, o mesmo
    /// detalhe, com a citação.
    #[test]
    fn o_desfecho_acima_do_teto_abrevia_o_que_o_gate_gravou_inteiro() {
        use crate::procedencia::nao_confiado;
        let citacao = "; decisao 56789";
        // O processo 1234, de um código de `loja-oficial`, pede o
        // `user.run`, e o papel não confia mais no editor do código.
        let pelo = "pelo processo 1234 (loja 0123456789abcdef de loja-oficial)";
        let editor = nao_confiado("loja-oficial");
        assert_eq!(
            detalhe_composto(Some(pelo), &editor, ""),
            "pelo processo 1234 (? 0123456789abcdef de ?): o papel nao confia no editor loja-oficial"
        );
        let desfecho = detalhe_composto(Some(pelo), &editor, citacao);
        assert_eq!(
            desfecho,
            "pelo processo 1234 (? 0123456789abcdef de ?): o papel nao confia no editor ?; decisao 56789"
        );
        assert!(desfecho.len() <= MAIOR_DETALHE);
        // A cota: o gate a guarda com a contagem inteira — cabe no teto com
        // a descrição inteira —, e o desfecho perde o fim dela.
        let cota = "cota de processos do papel: 12 de 12";
        assert_eq!(
            detalhe_composto(Some(pelo), cota, ""),
            alloc::format!("{pelo}: {cota}")
        );
        assert_eq!(
            detalhe_composto(Some(pelo), cota, citacao),
            "pelo processo 1234 (? 0123456789abcdef de ?): cota de processos do papel: 12 de ?; decisao 56789"
        );
        // Com o fio de 20 dígitos e o editor de 32 bytes, o lugar a mais da
        // recusa do gate não basta: ela também perde o editor.
        let longo = "e".repeat(32);
        let pelo_longo =
            alloc::format!("pelo processo 12345678901234567890 (loja 0123456789abcdef de {longo})");
        assert_eq!(
            detalhe_composto(Some(&pelo_longo), &nao_confiado(&longo), ""),
            "pelo processo 12345678901234567890 (? 0123456789abcdef de ?): o papel nao confia no editor ?"
        );
        // Abaixo do teto: o detalhe do gate, e a citação colada nele.
        let curto = "pelo processo 12 (loja 0123456789abcdef)";
        let do_gate = detalhe_composto(Some(curto), &editor, "");
        assert_eq!(
            do_gate,
            "pelo processo 12 (loja 0123456789abcdef): o papel nao confia no editor loja-oficial"
        );
        assert_eq!(
            detalhe_composto(Some(curto), &editor, "; decisao 7"),
            alloc::format!("{do_gate}; decisao 7")
        );
    }
}
