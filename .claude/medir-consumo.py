"""O consumo de uma sessão do Claude Code, pelas transcrições (CLAUDE.md, 6.5).

Uso: python3 -I .claude/medir-consumo.py <pasta do projeto em ~/.claude/projects> <id da sessão> [desde AAAA-MM-DD]

Lê a transcrição do coordenador (`<id>.jsonl`) e a de cada subagente (`<id>/subagents/agent-*.jsonl`) e soma o
`usage` de cada chamada do modelo — cada mensagem do assistente uma vez, pelo id —: a entrada sem cache, a escrita e a
leitura do cache, a saída e, dentro dela, o raciocínio. Agrupa por papel (pela primeira linha do pedido do agente),
por modelo e por dia, e lista os subagentes que mais leram. Nada se estima: o peso de cada tipo de token na cota não
aparece nas transcrições.
"""
import json
import os
import sys
from collections import defaultdict

CAMPOS = ('chamadas', 'entrada', 'escrita', 'leitura', 'saida', 'raciocinio')


def papel(pedido):
    p = (pedido or '').lower()
    for chave, nome in (('adversári', 'adversário'), ('adversari', 'adversário'), ('revisor', 'revisor'),
                        ('especialista', 'especialista')):
        if chave in p:
            return nome
    return 'outro'


def ler(caminho, desde, por_dia, por_modelo):
    total = defaultdict(int)
    vistos = set()
    pedido = None
    with open(caminho, encoding='utf-8') as fh:
        for linha in fh:
            try:
                o = json.loads(linha)
            except ValueError:
                continue
            if pedido is None and o.get('type') == 'user' and not o.get('isMeta'):
                c = o.get('message', {}).get('content')
                if isinstance(c, list):
                    c = ' '.join(x.get('text', '') for x in c if isinstance(x, dict))
                if isinstance(c, str) and c.strip():
                    pedido = c.strip().split('\n')[0][:100]
            if o.get('type') != 'assistant':
                continue
            dia = (o.get('timestamp') or '')[:10]
            if desde and dia < desde:
                continue
            m = o.get('message', {})
            mid = m.get('id') or o.get('uuid')
            if mid in vistos:
                continue
            vistos.add(mid)
            u = m.get('usage') or {}
            v = {
                'chamadas': 1,
                'entrada': u.get('input_tokens') or 0,
                'escrita': u.get('cache_creation_input_tokens') or 0,
                'leitura': u.get('cache_read_input_tokens') or 0,
                'saida': u.get('output_tokens') or 0,
                'raciocinio': (u.get('output_tokens_details') or {}).get('thinking_tokens') or 0,
            }
            for k, n in v.items():
                total[k] += n
                por_dia[dia][k] += n
                por_modelo[m.get('model', '?')][k] += n
    return total, pedido


def mi(n):
    return '%9.1f' % (n / 1e6)


def tabela(titulo, grupos):
    print(f'\n{titulo}')
    print('%-24s %8s %9s %9s %9s %9s' % ('', 'chamadas', 'leit(M)', 'escr(M)', 'saida(M)', 'ctx/cham'))
    for nome, v in grupos:
        ctx = (v['leitura'] + v['escrita'] + v['entrada']) / max(1, v['chamadas'])
        print('%-24s %8d %s %s %s %9.0f' % (nome[:24], v['chamadas'], mi(v['leitura']), mi(v['escrita']),
                                             mi(v['saida']), ctx))


def main():
    raiz, sessao = sys.argv[1], sys.argv[2]
    desde = sys.argv[3] if len(sys.argv) > 3 else None
    por_dia = defaultdict(lambda: defaultdict(int))
    por_modelo = defaultdict(lambda: defaultdict(int))
    por_papel = defaultdict(lambda: defaultdict(int))
    agentes = []
    total, _ = ler(os.path.join(raiz, sessao + '.jsonl'), desde, por_dia, por_modelo)
    for k in CAMPOS:
        por_papel['coordenador'][k] += total[k]
    pasta = os.path.join(raiz, sessao, 'subagents')
    for f in sorted(os.listdir(pasta)) if os.path.isdir(pasta) else []:
        if not f.endswith('.jsonl'):
            continue
        t, pedido = ler(os.path.join(pasta, f), desde, por_dia, por_modelo)
        if not t['chamadas']:
            continue
        for k in CAMPOS:
            por_papel[papel(pedido)][k] += t[k]
        agentes.append((t['leitura'], t, pedido or f))
    geral = defaultdict(int)
    for v in por_papel.values():
        for k in CAMPOS:
            geral[k] += v[k]
    print('desde', desde or 'o começo', '| subagentes:', len(agentes), '| total:', dict(geral))
    tabela('por papel', sorted(por_papel.items(), key=lambda kv: -kv[1]['leitura']))
    tabela('por modelo', sorted(por_modelo.items(), key=lambda kv: -kv[1]['chamadas']))
    tabela('por dia', sorted(por_dia.items()))
    tabela('os subagentes que mais leram', [(p, t) for _, t, p in sorted(agentes, key=lambda a: -a[0])[:10]])


if __name__ == '__main__':
    main()
