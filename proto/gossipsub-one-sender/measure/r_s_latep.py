from lib import *
def job(nk,p,late,two):
  def f():
    N=P(nk); X=P('go',env={'LATE':str(late)} if late else {}); N.do('dial '+X.addr[p]); N.do('ping 30000'); time.sleep(late+2); 
    if two: N.do('dial '+X.addr[p])
    time.sleep(2); N.do('tick n 100'); X.do('tick x 100'); time.sleep(65)
    r=f"{nk:5} {p} pubsub {late}s late, second connection after it={two}: n->p {X.heard('n')} pub {N.st()['pub']} err {N.st()['puberr']} | p->n {N.heard('x')} pub {X.st()['pub']} {X.st()['gstreams']}"; N.kill(); X.kill(); return r
  return f
print(*par([job(n,p,l,t) for n in('fix',) for p in('tcp','quic') for l,t in((4,1),(4,0),(0,1))]),sep='\n')
