from lib import *
def job(nk,pk,rate):
  def f():
    N=P(nk); X=P(pk); a=relay(X,'tcp',rate=rate); b=relay(X,'tcp',rate=rate); N.do('dial '+a.addr); time.sleep(2); N.do('dial '+b.addr); N.do('load N 4000'); N.do('ping 30000'); time.sleep(50); t0=time.time(); X.do('tick x 200')
    time.sleep(90); e=N.series('x',time.time()-6)
    r=f"quiet peer speaks up behind a full {rate} B/s: {nk:4} {pk:4} p->n {N.heard('x')}/{X.st()['pub']} gap {N.gap('x',t0)} end={e[-1][1]>e[0][1]}"; N.kill(); X.kill(); return r
  return f
print(*par([job(n,p,r) for r in(400_000,100_000) for p in('go','base') for n in('base','fix')]),sep='\n')
