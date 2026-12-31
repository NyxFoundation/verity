from lib import *
def f(nk,p):
  N=P(nk,env={'WAGGLE':'1'}); time.sleep(1); N.do('tick n 100'); c0=int(N.st().get('cpu',0)); e=subprocess.run([H+'/evil',N.addr[p],N.id,'many','1000','50','90'],capture_output=True,text=True); s=N.st(); r=f"one peer opens ~1000 connections {p}: {nk} cpu {(int(s['cpu'])-c0)/1000:.1f}s rss {int(s['rss'])//1024} MB | {e.stdout.strip()[:120]}"; N.kill(); return r
for p in('tcp','quic'):
  for n in('base','fix','base','fix'): print(f(n,p),flush=True)
