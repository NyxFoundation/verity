from lib import *
def job(nk,pk,rate,two):
  def f():
    N=P(nk); X=P(pk); a=relay(X,'tcp',rate=rate); b=relay(X,'tcp',rate=rate); N.do('dial '+a.addr); time.sleep(2); N.do('load N 4000'); N.do('tick n 200'); X.do('tick x 200'); N.do('ping 30000'); time.sleep(15); t0=time.time()
    if two: N.do('dial '+b.addr)
    time.sleep(100); e=N.series('x',time.time()-6)
    r=f"{nk:4} {pk:4} rate {rate:7} two={two}: n->p {X.heard('N')+X.heard('n'):5} gap {X.gap('n',t0)} all-gap {X.gap('N',t0)} | p->n {N.heard('x')}/{X.st()['pub']} gap {N.gap('x',t0)} end={e[-1][1]>e[0][1]} {X.st().get('gstreams','')}"; N.kill(); X.kill(); return r
  return f
J=[job(nk,pk,r,1) for r in(400_000,200_000,100_000) for pk in('go','base') for nk in('base','prev','fix')]
print(*par(J),sep='\n')
