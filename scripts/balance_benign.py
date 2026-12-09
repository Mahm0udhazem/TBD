"""Rebuild the benign corpus with no vendor above a quarter of it.

The measurement set has to be balanced by count or the false-positive rate is
really one vendor's runtime with guests. This walks the downloaded trees, groups
every PE file by source, drops duplicates by SHA-256, and caps Microsoft
(.NET runtime, .NET SDK and Sysinternals counted together) at a quarter of the
total by keeping the runtime and Sysinternals whole and taking the SDK slice in
SHA-256 order, so the choice is deterministic and not cherry-picked. Files are
hard-linked into the output tree, so it costs no extra disk.

Paths at the top are the layout used for the December 2026 measurement; point
them at your own download trees. Nothing here touches the scanner.
"""

from pathlib import Path
from collections import defaultdict

def sha(p):
    h=hashlib.sha256()
    with open(p,'rb') as f:
        for b in iter(lambda:f.read(1<<20), b''): h.update(b)
    return h.hexdigest()

def is_pe(p):
    try:
        with open(p,'rb') as f: return f.read(2)==b'MZ'
    except OSError: return False

roots = [
 ('/tmp/bench/benign','old'),
 ('/tmp/bench/benign_new','new'),
]
group_map = {
 'old/win':'microsoft-sysinternals-old','old/win2':'installers','old/win3':'pypi-pyd',
 'old/win4':'runtimes','old/win4/nuget':'microsoft-nuget','old/win5':'pypi-wheels',
 'old/linux':'linux-elf',
 'new/blender':'blender','new/dotnet-runtime':'microsoft-dotnet-runtime',
 'new/dotnet-sdk':'microsoft-dotnet-sdk','new/notepadpp':'notepadpp','new/vlc':'vlc',
}
items=[]; seen=set()
def add(path, group):
    d=sha(path)
    if d in seen: return
    seen.add(d)
    items.append({'path':str(path),'group':group,'sha':d,'size':path.stat().st_size})

for root, tag in roots:
    for p in sorted(Path(root).rglob('*')):
        if not p.is_file() or not is_pe(p): continue
        rel=p.relative_to(root)
        key=f'{tag}/'+('/'.join(rel.parts[:2]) if rel.parts[0]=='win4' else rel.parts[0])
        add(p, group_map.get(key, f'{tag}/{rel.parts[0]}'))

for v,g in [('mariadb','mariadb'),('pg','postgresql'),('obs','obs-studio'),('qt','qt-pyside'),
            ('sysint','microsoft-sysinternals'),('audacity','audacity')]:
    for p in sorted(Path(f'/tmp/dl2/x/{v}').rglob('*')):
        if p.is_file() and is_pe(p): add(p,g)

by=defaultdict(list)
for it in items: by[it['group']].append(it)
ms=[g for g in by if g.startswith('microsoft')]
others={g:v for g,v in by.items() if not g.startswith('microsoft')}
n_other=sum(len(v) for v in others.values())
b_other=sum(i['size'] for v in others.values() for i in v)
cap=n_other//3
print(f'non-microsoft: {n_other} files, {b_other/1e6:.0f} MB')
print('microsoft available:', {g:len(by[g]) for g in ms}, sum(len(by[g]) for g in ms))
print(f'microsoft cap: {cap}')

keep=[]
for g in ['microsoft-dotnet-runtime','microsoft-sysinternals','microsoft-sysinternals-old']:
    keep+= by.get(g,[])
left=cap-len(keep)
sdk=sorted(by.get('microsoft-dotnet-sdk',[]), key=lambda i:i['sha'])
keep+= sdk[:max(0,left)]
ms_kept=len(keep)
print(f'microsoft kept: {ms_kept} (runtime {len(by.get("microsoft-dotnet-runtime",[]))}, sysint {len(by.get("microsoft-sysinternals",[]))}, sdk {max(0,left)})')

out=Path('/tmp/bench/benign_bal')
if out.exists(): shutil.rmtree(out)
final=[]
for g,files in others.items():
    for f in files: final.append((g,f))
for f in keep: final.append(('microsoft',f))
table=defaultdict(lambda:[0,0])
for g,f in final:
    d=out/g; d.mkdir(parents=True,exist_ok=True)
    tgt=d/f"{f['sha'][:8]}_{Path(f['path']).name}"
    try: os.link(f['path'],tgt)
    except OSError: shutil.copy2(f['path'],tgt)
    table[g][0]+=1; table[g][1]+=f['size']
total=sum(t[0] for t in table.values()); tb=sum(t[1] for t in table.values())
print(f'\nTOTAL {total} files, {tb/1e6:.0f} MB')
for g,(n,b) in sorted(table.items(), key=lambda kv:-kv[1][0]):
    print(f'  {g:28s} {n:6d}  {100*n/total:5.1f}%  {b/1e6:7.0f} MB')
