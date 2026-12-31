import re,glob,collections,statistics as S
g=collections.defaultdict(list)
def add(k,ver,way,v,ok): g[(k,way,ver)].append((v,ok))
for f in glob.glob('b1/chaos-*.out'):
  for l in open(f):
    m=re.match(r'(\w+)\s+(\w+)\s+seed (\d).*n->p (\w+) p->n (\w+) \| longest gap n->p ([\d.]+) p->n ([\d.]+)',l)
    if m: k=f'chaos peer={m[2]}'; add(k,m[1],'n->p',float(m[6]),m[4]=='True'); add(k,m[1],'p->n',float(m[7]),m[5]=='True')
for f in glob.glob('b1/three-*.out'):
  for l in open(f):
    m=re.match(r'3 connections, (\(.*?\)) die: (\w+)\s+(\w+)\s+n->p gap ([\d.]+) end=(\w+) \| p->n gap ([\d.]+) end=(\w+)',l)
    if m: k=f'three {m[1]} peer={m[3]}'; add(k,m[2],'n->p',float(m[4]),m[5]=='True'); add(k,m[2],'p->n',float(m[6]),m[7]=='True')
for f in glob.glob('b1/oneway-*.out'):
  for l in open(f):
    m=re.match(r"packets (to|from) peer.*\('(\w+)', '(\w+)', '(\w+)'\) n->p gap ([\d.]+) (\w+) \| p->n gap ([\d.]+) (\w+)",l)
    if m: k=f'oneway {m[1]} {m[4]} peer={m[3]}'; add(k,m[2],'n->p',float(m[5]),m[6]=='True'); add(k,m[2],'p->n',float(m[7]),m[8]=='True')
for f in glob.glob('b1/cong2-*.out'):
  for l in open(f):
    m=re.match(r"(\w+)\s+(\w+)\s+rate\s+(\d+).*all-gap \(([\d.]+).*?\| p->n (\d+)/(\d+) gap \(([\d.]+).*?end=(\w+)",l)
    if m: k=f'congested {m[3]} peer={m[2]}'; add(k,m[1],'n->p',float(m[4]),True); add(k,m[1],'p->n',float(m[7]),m[8]=='True')
for f in glob.glob('b1/quiet-*.out'):
  for l in open(f):
    m=re.match(r"quiet.*full (\d+) B/s: (\w+)\s+(\w+)\s+p->n .*gap \(([\d.]+).*end=(\w+)",l)
    if m: add(f'quiet {m[1]} peer={m[3]}',m[2],'p->n',float(m[4]),m[5]=='True')
for f in glob.glob('b1/path-*.out'):
  for l in open(f):
    m=re.match(r"(\w+)\s+peer=(\w+)\s+(.*?)(?: load=\d)?: node->peer.*?gap\s+([\d.]+)s \w*end=(\w+) \| peer->node.*?gap\s+([\d.]+)s \w*end=(\w+)",l)
    if m: k=f'path {m[3]} peer={"rust" if m[2]!="go" else "go"}'; add(k,m[1],'n->p',float(m[4]),m[5]=='True'); add(k,m[1],'p->n',float(m[6]),m[7]=='True')
print(f'{"":44}{"way":5} base: median max lost/n   new: median max lost/n')
for k,w in sorted({x[:2] for x in g}):
  r=[]
  for v in('base','fix'):
    d=g.get((k,w,v)); r.append((S.median(x for x,_ in d),max(x for x,_ in d),sum(not o for _,o in d),len(d)) if d else None)
  fl=''
  if r[1]:
    if r[1][1]>60: fl+=' >60'
    if r[1][2]: fl+=' LOST'
    if r[0] and r[1][0]>r[0][0]+1: fl+=' median+'
  print(f'{k:44}{w:5}',*[('%5.0f %4.0f %d/%d'%x if x else '   -').ljust(20) for x in r],fl)
