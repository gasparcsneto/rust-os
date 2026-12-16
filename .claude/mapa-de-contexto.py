"""O mapa de contexto do Duke: o que ler para cada tarefa (CLAUDE.md, 6.2 e 6.4).

Uso: python3 -I .claude/mapa-de-contexto.py            gera docs/MAPA.md e o CONTEXTO.md de cada pacote
     python3 -I .claude/mapa-de-contexto.py --conferir  sai com falha se algum gerado está desatualizado, ou se
                                                        algum `.rs` da árvore não está em área nenhuma de AREAS

Lê só a árvore: o código, os `//!` dos pacotes, o README e os docs. Não chama a rede, não chama o git e não
muda nada fora dos arquivos que gera. O mesmo conteúdo da árvore dá sempre os mesmos bytes, para que o
`--conferir` possa rodar na CI.

As rotas por área (a tabela AREAS) são a única parte escrita à mão: vêm das áreas críticas (CLAUDE.md, 7.1) e das
bancadas do V3 (7.3). O resto sai da árvore. Os arquivos gerados não se editam: muda-se este script, ou a fonte, e
gera-se de novo.
"""
import os
import re
import sys

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GERADO = '<!-- Gerado por .claude/mapa-de-contexto.py. Não edite: gere de novo. -->'

# A crítica segue 7.1; a atualização entra pelo TPM e pelos selos, e o tecido de segurança pela auditoria (6.2).
# Uma decisão pode cair em duas áreas, quando toca as duas.
# (área, crítica (7.1), código, docs, bancadas do V3 (7.3), prefixos das decisões em docs/DECISOES.md)
AREAS = [
    ('Gate, Policy, autorização e autoridade', True,
     ['politica/', 'kernel/src/autorizacao.rs', 'kernel/src/agent/', 'kernel/src/sessoes.rs', 'kernel/src/pessoas.rs',
      'kernel/src/nativo.rs', 'kernel/src/contencao.rs', 'kernel/src/contrapressao.rs', 'kernel/src/coordenacao.rs',
      'kernel/src/atividade.rs', 'kernel/src/mensagens.rs', 'kernel/src/dispositivos.rs',
      # Uma permissão nova ou movida chega aos manifestos de todos os binários e à regra do manifesto do
      # NSF (o adversário do ML-3 com o mapa, 16/12/2026: o `icp` sem `time.read`).
      'programas/src/bin/', 'seguranca/src/regras.rs'],
     # E à política gravada na raiz, que a A/B não atualiza: ATUALIZACAO.md, "O que fica de fora" (idem: a
     # raiz antiga sem `time.read`).
     ['SEGURANCA.md', 'USABILIDADE.md', 'ATUALIZACAO.md'], ['as suítes inteiras'],
     ['POL-', 'AUD-', 'COTA-', 'C-PEDIR', 'R13-CONSENT', 'ALC-TEMP', 'C-ORIGEM', 'C-M1']),
    ('Identidade, TPM, selos e boot medido', True,
     ['kernel/src/identidade.rs', 'kernel/src/tpm.rs', 'kernel/src/selo.rs', 'kernel/src/boot_medido.rs',
      'kernel/src/registro_tcg.rs', 'kernel/src/chaves.rs', 'kernel/src/configuracao.rs',
      'kernel/src/configuracao_nova.rs', 'kernel/src/fecho.rs', 'ancora/'],
     ['PLATAFORMAS.md', 'OPERACAO.md'], ['identidade', 'atualizacao'],
     ['R13-BOOT', 'R12-IC-TPM', 'C-ACEITE', 'C-CANCEL7']),
    ('Persistência: journal, âncora, armazém, compactação e cópia', True,
     ['diario/', 'ancora/', 'armazem/', 'kernel/src/persistencia.rs', 'kernel/src/armazem.rs',
      'kernel/src/copia.rs', 'kernel/src/volume.rs', 'kernel/src/particoes.rs', 'kernel/src/bloco.rs',
      'kernel/src/imagem.rs', 'kernel/src/quedas.rs'],
     ['PERSISTENCIA.md', 'ARMAZENAMENTO.md', 'OPERACAO.md'], ['persistencia', 'copia'],
     ['P-HISTORIA', 'C-COMPACTA', 'B5-', 'R13-DESFAZER']),
    ('Atualização A/B, iniciador e medição', True,
     ['atualizacao/', 'iniciador/', 'protocolo/', 'bancada-efi/', 'kernel/src/slots.rs'],
     ['ATUALIZACAO.md'], ['atualizacao', 'iniciador'], ['R13-BOOT']),
    ('Criptografia, canal seguro (Noise), TLS e certificados', True,
     ['sigilo/', 'tls/', 'kernel/src/aleatorio.rs'],
     ['SEGURANCA.md', 'QUIC.md'], ['as suítes inteiras'], ['R12-CERT', 'R12-mTLS', 'R12-QUIC', 'R12-SIMD', 'CERT-B']),
    ('Tecido de segurança (NSF): observação, incidente e evidência', True,
     ['seguranca/', 'kernel/src/seguranca.rs', 'kernel/src/rastro.rs', 'kernel/src/eventos.rs',
      'kernel/src/oleoduto.rs', 'kernel/src/metricas.rs'],
     ['SEGURANCA.md'], ['as suítes inteiras'], ['AUD-']),
    ('Malha, enlace, pareamento, fluxos, SDK e handoff', False,
     ['kernel/src/malha.rs', 'kernel/src/enlace.rs', 'kernel/src/pareamento.rs', 'kernel/src/fluxo.rs',
      'kernel/src/fluxo/', 'kernel/src/fios/', 'kernel/src/aviso.rs',
      'kernel/src/temporizador.rs', 'sdk/modelo/'],
     ['MALHA.md', 'ENLACE.md', 'PAREAMENTO.md', 'FLUXOS.md', 'SDK.md', 'HANDOFF.md'],
     ['enlace', 'pareamento', 'fluxo', 'sdk'], ['R15-', 'DN-', 'SDK-', 'C-PEDIR-REMOTO']),
    ('Hora, relógios e timer', False,
     ['hora/', 'kernel/src/hora/', 'kernel/src/relogio.rs', 'kernel/src/tempo.rs', 'kernel/src/temporizador.rs'],
     [], ['tempo'], []),
    ('Tela, compositor, janelas e interface', False,
     ['kernel/src/tela/', 'kernel/src/grafico/', 'kernel/src/superficies.rs', 'kernel/src/ui.rs', 'toolkit/',
      'aparencia/', 'tipografia/', 'kernel/src/interpretador.rs', 'kernel/src/pseudoterminal.rs',
      'kernel/src/barra.rs'],
     ['INTERFACE.md', 'USABILIDADE.md'], ['a suíte com `--video virtio`'], ['C-JANELA']),
    # O nome não cita o IC: ele entra no CONTEXTO.md do kernel e da política (CLAUDE.md, 3.1).
    ('Rede, HTTP e protocolos externos dos programas', False,
     ['kernel/src/rede/', 'kernel/src/e1000.rs', 'http/', 'web3/'],
     ['ICP.md', 'QUIC.md'], ['as suítes inteiras'], ['R12-IC-', 'R12-PROXY']),
    ('Memória, tarefas, interrupções e drivers', False,
     ['kernel/src/paginacao.rs', 'kernel/src/heap.rs', 'kernel/src/frames.rs', 'kernel/src/tarefas/',
      'kernel/src/irq.rs', 'kernel/src/traps.rs', 'kernel/src/nucleos.rs', 'kernel/src/arch/',
      'kernel/src/nvme.rs', 'kernel/src/pci.rs', 'kernel/src/usb/', 'kernel/src/vfs/', 'kernel/src/virtio/',
      'kernel/src/mmio.rs', 'kernel/src/serial.rs', 'kernel/src/teclado.rs', 'kernel/src/ponteiro.rs',
      'kernel/src/qemu.rs', 'kernel/src/main.rs', 'kernel/src/machine.rs', 'kernel/src/trava.rs',
      'kernel/src/ordem_das_travas.rs', 'kernel/src/log.rs'],
     ['DEPURACAO.md'], ['as suítes inteiras, nas duas arquiteturas'], ['M-EXEC', 'DT-1']),
    ('Programas de usuário', False,
     ['programas/', 'kernel/src/usuario/'], ['SDK.md'], ['as suítes inteiras'], ['A9-RESUMO']),
    ('Senha e botão de energia', False,
     ['kernel/src/botao.rs', 'kernel/src/energia.rs'], ['USABILIDADE.md'], ['senha', 'botao'], []),
    ('Build, xtask, CI, compilador e eficiência', False,
     ['xtask/', 'kernel/src/testes/', 'kernel/src/testes.rs', '.github/', 'rust-toolchain.toml', '.claude/'],
     ['EFICIENCIA.md', 'DEPURACAO.md'], ['nenhuma além das suítes'], []),
]

PACOTES = ['ancora', 'aparencia', 'armazem', 'atualizacao', 'bancada-efi', 'diario', 'hora', 'http', 'iniciador',
           'kernel', 'politica', 'programas', 'protocolo', 'seguranca', 'sigilo', 'tipografia', 'tls', 'toolkit', 'web3',
           'xtask']
# O `sdk/modelo` não ganha CONTEXTO.md: o `cargo xtask sdk-fora` o copia para fora do repositório, como o modelo de
# um projeto de terceiros, e o contexto dele é o `docs/SDK.md`.
SO_O_TAMANHO = ['sdk/modelo']

# Os documentos grandes ganham o nível 3 no índice.
NIVEL_3 = ('DECISOES.md', 'PERSISTENCIA.md', 'ICP.md', 'HANDOFF.md', 'DECISOES-PENDENTES.md')


def ler(rel):
    with open(os.path.join(RAIZ, rel), encoding='utf-8') as f:
        return f.read()


def existe(rel):
    return os.path.exists(os.path.join(RAIZ, rel))


def arquivos_rs(rel):
    a = os.path.join(RAIZ, rel)
    if os.path.isfile(a):
        return [rel] if rel.endswith('.rs') else []
    saida = []
    for r, ds, fs in os.walk(a):
        ds[:] = sorted(d for d in ds if d != 'target')
        for f in sorted(fs):
            if f.endswith('.rs'):
                saida.append(os.path.relpath(os.path.join(r, f), RAIZ))
    return saida


def linhas(rel):
    return sum(ler(f).count('\n') for f in arquivos_rs(rel))


def milhar(n):
    return f'{n:,}'.replace(',', '.')


def secoes(texto, nivel):
    ls = texto.split('\n')
    hs, cerca = [], False
    for i, l in enumerate(ls):
        if l.startswith('```'):
            cerca = not cerca
        m = None if cerca else re.match(r'^(#{1,6}) (.+)', l)
        if m and len(m.group(1)) <= nivel:
            hs.append((i + 1, len(m.group(1)), m.group(2).strip()))
    total = len(ls) - (1 if texto.endswith('\n') else 0)
    return [(n, (hs[k + 1][0] - 1) if k + 1 < len(hs) else total, lv, t) for k, (n, lv, t) in enumerate(hs)], total


def doc_do_pacote(pacote):
    for f in ('src/lib.rs', 'src/main.rs'):
        if existe(f'{pacote}/{f}'):
            return f'{pacote}/{f}', [l[4:] if l.startswith('//! ') else l[3:]
                                     for l in ler(f'{pacote}/{f}').split('\n') if l.startswith('//!')]
    return None, []


def primeiro_paragrafo(doc):
    saida = []
    for l in doc:
        if l.startswith('#'):
            if saida:
                break
            continue
        if not l.strip():
            if saida:
                break
            continue
        saida.append(l.strip())
    return ' '.join(saida)


def descricao(pacote):
    m = re.search(r'^description\s*=\s*"(.*)"', ler(f'{pacote}/Cargo.toml'), re.M)
    return m.group(1) if m else ''


def resumo_do_arquivo(rel):
    for l in ler(rel).split('\n'):
        if l.startswith('//!'):
            t = l[3:].strip().lstrip('#').strip()
            if t:
                return t
        elif l.strip() and not l.startswith('//'):
            break
    return ''


def areas_de(caminho):
    return [a for a in AREAS if any(caminho.startswith(c) or c.startswith(caminho + '/') for c in a[2])]


def decisoes():
    ls = ler('docs/DECISOES.md').split('\n')
    return [(i + 1, m.group(1)) for i, l in enumerate(ls) if (m := re.match(r'^#{3,4} (.+)$', l))]


def decisoes_da_area(prefixos, todas):
    return [(n, t) for n, t in todas if any(t.startswith(p) for p in prefixos)]


def secao_por_titulo(rel, comeca):
    for a, b, _, t in secoes(ler(rel), 2)[0]:
        if t.startswith(comeca):
            return a, b
    return None


def falhas_da_area(nome):
    # A seção da área em docs/FALHAS.md, se ela tem alguma linha além do título.
    if not existe('docs/FALHAS.md'):
        return None
    r = secao_por_titulo('docs/FALHAS.md', nome)
    if r and any(l.startswith('- ') for l in ler('docs/FALHAS.md').split('\n')[r[0]:r[1]]):
        return r
    return None


def comeco():
    # O checkpoint da sessão: onde o projeto está, o que espera o dono, e como pedir a um agente.
    s = ['## Comece por aqui', '']
    est = secao_por_titulo('docs/DIAGNOSTICO-ESTRATEGICO-DUKE.md', '8. O estado de hoje')
    if est:
        s.append(f'1. **Onde o projeto está:** `docs/DIAGNOSTICO-ESTRATEGICO-DUKE.md` l. {est[0]}–{est[1]} — a '
                 'ponta publicada, o lote em curso, o que espera o dono. Quem fecha um lote o atualiza (5.2).')
    s.append('2. **O que espera o dono:** `docs/DECISOES-PENDENTES.md` e o índice de `docs/DECISOES.md` (parte 2).')
    s.append('3. **A rota da tarefa:** a área na parte 1, e o `CONTEXTO.md` dos pacotes dela.')
    toda = secao_por_titulo('docs/FALHAS.md', 'Em toda área') if existe('docs/FALHAS.md') else None
    if toda:
        s[-1] += f' As falhas que valem em toda área: `docs/FALHAS.md` l. {toda[0]}–{toda[1]}.'
    s.append('4. **O pedido a um agente:** `.claude/PEDIDO.md`. **Os procedimentos** (V1 a V5, mutações, '
             'bissecção, promoção): as skills de `.claude/skills/`.')
    s.append('')
    return s


def mapa():
    todas = decisoes()
    docs = sorted(f for f in os.listdir(os.path.join(RAIZ, 'docs')) if f.endswith('.md') and f != 'MAPA.md')
    s = [GERADO, '', '# O mapa de contexto do Duke', '',
         'O que ler para cada tarefa, sem reler os documentos inteiros (CLAUDE.md, 6.2 e 6.4). Ache a área da tarefa, '
         'leia o `CONTEXTO.md` dos pacotes dela e só as seções citadas, pelas linhas: `sed -n \'A,Bp\' arquivo`. As '
         'invariantes (CLAUDE.md, 1.7) valem sempre, em toda área. Uma área **crítica** anda em lotes pequenos (7.1) '
         'e tem o adversário (6.2).', '',
         'Gerado por `python3 -I .claude/mapa-de-contexto.py`; o `--conferir` diz se está desatualizado.', '']
    s += comeco()
    s += ['## 1. As rotas por área', '']
    for nome, critica, codigo, ds, bancadas, prefixos in AREAS:
        s += [f'### {nome}' + (' — **crítica**' if critica else ''), '']
        cod = [f'`{c}`' + (f' ({milhar(linhas(c))} linhas)' if arquivos_rs(c) else '') for c in codigo if existe(c)]
        s.append('- **O código:** ' + ', '.join(cod) + '.')
        ctx = sorted({p for p in PACOTES for c in codigo if c.startswith(p + '/')})
        if ctx:
            s.append('- **O contexto dos pacotes:** ' + ', '.join(f'`{p}/CONTEXTO.md`' for p in ctx) + '.')
        if ds:
            s.append('- **Os documentos:** ' + ', '.join(f'`docs/{d}`' for d in ds) + ' (as seções na parte 2).')
        s.append('- **As bancadas do V3:** ' + ', '.join(bancadas) + '.')
        fal = falhas_da_area(nome)
        if fal:
            s.append(f'- **As falhas já vistas:** `docs/FALHAS.md` l. {fal[0]}–{fal[1]}.')
        dec = decisoes_da_area(prefixos, todas)
        if dec:
            s.append('- **As decisões em `docs/DECISOES.md`:** ' + '; '.join(f'{t} (l. {n})' for n, t in dec) + '.')
        s.append('')
    s += ['## 2. O índice dos documentos', '',
          'A linha inicial e a final de cada seção. Nos maiores, até o nível 3.', '']
    for d in ['README.md'] + [f'docs/{x}' for x in docs]:
        nivel = 3 if d.endswith(NIVEL_3) else 2
        ss, total = secoes(ler(d), nivel)
        s += [f'### `{d}` ({milhar(total)} linhas)', '']
        s += [f'{"  " * (lv - 1)}- l. {a}–{b}: {t}' for a, b, lv, t in ss]
        s.append('')
    s += ['## 3. O tamanho do código', '', '| Pacote | Linhas `.rs` |', '|---|---:|']
    s += [f'| [`{p}/`]({"../" + p}/CONTEXTO.md) | {milhar(linhas(p))} |' for p in PACOTES]
    s += [f'| `{p}/` | {milhar(linhas(p))} |' for p in SO_O_TAMANHO]
    s += ['', '## 4. A leitura por área, com e sem o mapa', '',
          'Bytes de texto que um agente lê antes de começar, por área. **Sem o mapa:** o `CLAUDE.md` e os documentos '
          'da área inteiros, mais o `docs/DECISOES.md` inteiro quando a área tem decisões. **Com o mapa:** o '
          '`CLAUDE.md`, a rota da área (parte 1), o `CONTEXTO.md` dos pacotes dela, e a abertura de cada documento '
          'da área (até a primeira seção de nível 2). É uma conta da árvore, não o consumo de uma sessão (6.5): não mede tokens, '
          'nem a qualidade, nem quanto o agente lê depois. Nas áreas pequenas o mapa pode custar mais que os documentos: '
          'o `CLAUDE.md` e o `CONTEXTO.md` do kernel entram sempre, e pesam mais que dois documentos curtos. Uma '
          'decisão pode cair em duas áreas.', '',
          '| Área | Sem o mapa | Com o mapa | Fração |', '|---|---:|---:|---:|']
    s += ['{linhas_da_medida}', '']
    return '\n'.join(s)


def contexto(pacote):
    fonte, doc = doc_do_pacote(pacote)
    s = [GERADO, '', f'# `{pacote}/` — o contexto', '']
    if descricao(pacote):
        s += [descricao(pacote) + '.', '']
    pp = primeiro_paragrafo(doc)
    if pp:
        s += [pp, '']
    titulos = [l.lstrip('#').strip() for l in doc if l.startswith('#')]
    if fonte and titulos:
        s += [f'A documentação do pacote, no `//!` de `{fonte}` ({len(doc)} linhas): ' + '; '.join(titulos) + '.', '']
    areas = areas_de(pacote)
    if areas:
        s += ['## A área', '']
        for nome, critica, _, ds, bancadas, _ in areas:
            ancora = re.sub(r'[^\w\- ]', '', nome.lower()).replace(' ', '-')
            linha = f'- [{nome}](../{"../" if "/" in pacote else ""}docs/MAPA.md#{ancora}' + \
                    (f'--crítica' if critica else '') + ')'
            linha += ' — **crítica**: lotes pequenos (CLAUDE.md, 7.1) e o adversário (6.2).' if critica else '.'
            s.append(linha)
            s.append(f'  As bancadas do V3: {", ".join(bancadas)}.')
        s.append('')
    s += ['## Os arquivos', '']
    base = f'{pacote}/src'
    if pacote == 'kernel':
        itens = sorted(os.listdir(os.path.join(RAIZ, base)))
        for it in itens:
            rel = f'{base}/{it}'
            if os.path.isdir(os.path.join(RAIZ, rel)):
                s.append(f'- `{rel}/` — {milhar(linhas(rel))} linhas, {len(arquivos_rs(rel))} arquivos')
            elif it.endswith('.rs'):
                r = resumo_do_arquivo(rel)
                s.append(f'- `{rel}` — {milhar(linhas(rel))} linhas' + (f': {r}' if r else ''))
    else:
        for rel in arquivos_rs(pacote):
            r = resumo_do_arquivo(rel)
            s.append(f'- `{rel}` — {milhar(linhas(rel))} linhas' + (f': {r}' if r else ''))
    testes = sum(ler(f).count('#[test]') for f in arquivos_rs(pacote))
    s += ['', '## Os testes', '', f'{testes} funções `#[test]` no pacote.' +
          (' A suíte do kernel roda no QEMU: `cargo xtask test --arch x86_64|aarch64`.' if pacote == 'kernel' else
           ''), '']
    citam = []
    for d in ['README.md'] + sorted(f'docs/{x}' for x in os.listdir(os.path.join(RAIZ, 'docs')) if x.endswith('.md')
                                    and x != 'MAPA.md'):
        if pacote in ('kernel', 'politica') and d == 'docs/ICP.md':
            continue  # o kernel e a política não citam o IC, nem pelo nome do documento (CLAUDE.md, 3.1)
        n = len(re.findall(r'`' + re.escape(pacote) + r'(/|`)', ler(d)))
        if n:
            citam.append((n, d))
    if citam:
        citam.sort(key=lambda x: (-x[0], x[1]))
        s += ['## Os documentos que o citam', '',
              ', '.join(f'`{d}` ({n})' for n, d in citam[:8]) + '.', '']
    s += ['## Sempre', '',
          'As invariantes do CLAUDE.md (1.7) e as decisões fechadas valem aqui como em todo o Duke; este arquivo só '
          'aponta, não decide nada.', '']
    return '\n'.join(s)


def medida(mapa_txt, contextos):
    claude = len(ler('CLAUDE.md').encode())
    decis = len(ler('docs/DECISOES.md').encode())
    rotas = mapa_txt.split('## 2. ')[0].split('### ')[1:]
    linhas_tab = []
    for (nome, critica, codigo, ds, _, prefixos), rota in zip(AREAS, rotas):
        sem = claude + sum(len(ler(f'docs/{d}').encode()) for d in ds) + (decis if prefixos else 0)
        pacs = sorted({p for p in PACOTES for c in codigo if c.startswith(p + '/')})
        com = claude + len(('### ' + rota).encode()) + sum(len(contextos[p].encode()) for p in pacs)
        for d in ds:
            # A abertura do documento, até a primeira seção de nível 2: o que ele é e o que cobre.
            com += len(re.split(r'^## ', ler(f'docs/{d}'), maxsplit=1, flags=re.M)[0].encode())
        linhas_tab.append(f'| {nome} | {milhar(sem)} | {milhar(com)} | {com * 100 // sem}% |')
    return '\n'.join(linhas_tab)


def gerar():
    contextos = {p: contexto(p) for p in PACOTES}
    m = mapa()
    m = m.replace('{linhas_da_medida}', medida(m, contextos))
    saida = {'docs/MAPA.md': m}
    saida.update({f'{p}/CONTEXTO.md': c for p, c in contextos.items()})
    return saida


def sem_rota():
    # Todo `.rs` da árvore cai em alguma área da tabela AREAS: o código novo sem rota é um arquivo que nenhum agente
    # é mandado ler. O `--conferir` reprova com ele, e o conserto é pô-lo na área dele.
    rotas = [c for a in AREAS for c in a[2]]
    saida = []
    for r, ds, fs in os.walk(RAIZ):
        ds[:] = sorted(d for d in ds if d not in ('target', '.git'))
        for f in sorted(fs):
            rel = os.path.relpath(os.path.join(r, f), RAIZ)
            if f.endswith('.rs') and not any(rel.startswith(c) for c in rotas):
                saida.append(rel)
    return saida


def main():
    conferir = '--conferir' in sys.argv[1:]
    fora = []
    for rel, texto in gerar().items():
        caminho = os.path.join(RAIZ, rel)
        atual = open(caminho, encoding='utf-8').read() if os.path.exists(caminho) else None
        if atual == texto:
            continue
        if conferir:
            fora.append(rel)
        else:
            with open(caminho, 'w', encoding='utf-8') as f:
                f.write(texto)
            print(f'gerado: {rel}')
    falha = 0
    if fora:
        print('desatualizados — rode `python3 -I .claude/mapa-de-contexto.py`:\n  ' + '\n  '.join(fora))
        falha = 1
    orfaos = sem_rota()
    if orfaos:
        print('sem rota — ponha cada um na área dele, na tabela AREAS de .claude/mapa-de-contexto.py:\n  ' +
              '\n  '.join(orfaos))
        falha = 1
    return falha


if __name__ == '__main__':
    sys.exit(main())
