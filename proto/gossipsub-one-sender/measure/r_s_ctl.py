from lib import *
def one(nk,p):
  def f():
    N=P(nk); X=P('go'); N.do('dial '+X.addr[p]); time.sleep(4); N.do('ping 700'); N.do('load N 4000'); N.do('tick n 100'); X.do('tick x 100'); X.do('load X 4000'); time.sleep(60)
    s=N.st(); x=X.st(); r=f"one connection {nk} {p}: n->p {X.heard('N')+X.heard('n')}/{s['pub']} p->n {N.heard('X')+N.heard('x')}/{x['pub']}"; N.kill(); X.kill(); return r
  return f
print(*par([one(n,p) for n in('fix','base') for p in('tcp','quic')]),sep='\n')
