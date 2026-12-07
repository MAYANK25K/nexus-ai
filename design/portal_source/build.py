import base64,sys
F='/home/claude/design/fonts/node_modules/@fontsource'
fam={'Figtree':('figtree',[400,500,600,700]),'Red Hat Display':('red-hat-display',[700,800]),'Red Hat Mono':('red-hat-mono',[400])}
css=''
for n,(p,ws) in fam.items():
    for w in ws:
        b=base64.b64encode(open(f'{F}/{p}/files/{p}-latin-{w}-normal.woff2','rb').read()).decode()
        css+=f"@font-face{{font-family:'{n}';font-weight:{w};src:url(data:font/woff2;base64,{b}) format('woff2')}}"
base=open('base.css').read();line=open('line.js').read()
def build(name,title,js,extra=''):
    html=f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{title}</title><style>{css}{base}{extra}</style></head><body><div id="app"></div><script>{line}\n{open(js).read()}</script></body></html>'
    open(f'/home/claude/design/portal/out/{name}.html','w').write(html)
import os;os.makedirs('/home/claude/design/portal/out',exist_ok=True)
for a in sys.argv[1:]:
    n,t,j=a.split(':');build(n,t,j,open(n+'.css').read() if os.path.exists(n+'.css') else '')
