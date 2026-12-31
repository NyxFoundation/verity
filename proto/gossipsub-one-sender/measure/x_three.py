from lib import *
def job(nk,pk,dead):
  def f():
    N=P(nk); X=P(pk); rs=[relay(X,'tcp') for _ in range(3)]
    for r in rs: N.do('dial '+r.addr); time.sleep(1.5)
    N.do('tick n 100'); X.do('tick x 100'); N.do('ping 30000'); time.sleep(6); t0=time.time()
    for i in dead: rs[i].mode='silent'
    time.sleep(100); e1=X.series('n',time.time()-6); e2=N.series('x',time.time()-6)
    r=f"3 connections, {dead} die: {nk:4} {pk:4} n->p gap {X.gap('n',t0)[0]} end={e1[-1][1]>e1[0][1]} | p->n gap {N.gap('x',t0)[0]} end={e2[-1][1]>e2[0][1]}"; N.kill(); X.kill(); return r
  return f
print(*par([job(n,p,d) for d in((0,2),(0,1),(1,2)) for p in('go','base') for n in('base','fix') ]),sep='\n')
