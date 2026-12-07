"""Builds the Admin and Auditor portals into one self-contained HTML file each (fonts embedded).

Usage (run from this folder):  python3 build_portals.py

Why a new script: build.py points at a font folder on the old machine. This one finds the fonts itself:
1. from @fontsource in ./node_modules (if you ran: npm i @fontsource/figtree @fontsource/red-hat-display @fontsource/red-hat-mono), or
2. by copying the @font-face rules already embedded in ../portals/nexus-manager.html.
"""
import base64, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, '..', 'portals')
FAMILIES = {'Figtree': ('figtree', [400, 500, 600, 700]),
            'Red Hat Display': ('red-hat-display', [700, 800]),
            'Red Hat Mono': ('red-hat-mono', [400])}


def fonts_css():
    root = os.path.join(HERE, 'node_modules', '@fontsource')
    if os.path.isdir(root):
        css = ''
        for name, (pkg, weights) in FAMILIES.items():
            for w in weights:
                data = open(f'{root}/{pkg}/files/{pkg}-latin-{w}-normal.woff2', 'rb').read()
                b64 = base64.b64encode(data).decode()
                css += f"@font-face{{font-family:'{name}';font-weight:{w};src:url(data:font/woff2;base64,{b64}) format('woff2')}}"
        return css
    html = open(os.path.join(OUT, 'nexus-manager.html'), encoding='utf-8').read()
    rules = re.findall(r"@font-face\{[^}]*\}", html)
    if not rules:
        sys.exit('No fonts found. Install the @fontsource packages with npm first.')
    return ''.join(rules)


def build(name, title, js):
    read = lambda f: open(os.path.join(HERE, f), encoding='utf-8').read()
    html = (f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width,initial-scale=1"><title>{title}</title>'
            f'<style>{FONTS}{read("base.css")}{read("docket-split.css")}</style></head>'
            f'<body><div id="app"></div><script>{read(js)}</script></body></html>')
    os.makedirs(OUT, exist_ok=True)
    path = os.path.join(OUT, name + '.html')
    open(path, 'w', encoding='utf-8').write(html)
    print('wrote', os.path.normpath(path), len(html) // 1024, 'KB')


FONTS = fonts_css()
build('nexus-admin', 'NEXUS Admin', 'admin.js')
build('nexus-auditor', 'NEXUS Audit', 'auditor.js')
