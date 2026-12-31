from lib import *
def job(nk,pk,p2,hold,ping,close=True):
  def f():
    N=P(nk); X=P(pk)
    a=relay(X,'tcp'); b=relay(X,p2)
    N.do('dial '+a.addr); time.sleep(1.5)
    N.do('tick n 100'); X.do('tick x 100')
    if ping: N.do('ping 30000')
    time.sleep(3); t0=time.time(); a.mode='hold'; time.sleep(1); N.do('dial '+b.addr); time.sleep(hold); a.mode='pass'; time.sleep(15)
    g1=X.gap('n',t0); g2=N.gap('x',t0); gs=X.st().get('gstreams','')
    e1=X.series('n',time.time()-6); e2=N.series('x',time.time()-6)
    r=f"{nk:4} peer={pk:4} tcp+{p2} older held {hold}s ping={ping}: n->p gap {g1[0]:5} end={e1[-1][1]>e1[0][1]} p->n gap {g2[0]:5} end={e2[-1][1]>e2[0][1]} {gs}"
    if close:
      t1=time.time(); b.kill() if isinstance(b,Tcp) else setattr(b,'mode','silent'); time.sleep(60)
      g1=X.gap('n',t1); g2=N.gap('x',t1); e1=X.series('n',time.time()-6); e2=N.series('x',time.time()-6)
      r+=f" || newer closed: n->p gap {g1[0]:5}@{g1[1]} end={e1[-1][1]>e1[0][1]} p->n gap {g2[0]:5}@{g2[1]} end={e2[-1][1]>e2[0][1]} conns {N.st().get('conns')} dupN {N.st().get('dup')} {X.st().get('gstreams','')}"
    N.kill(); X.kill(); return r
  return f
jobs=[job(nk,pk,p2,h,pg) for h in (6,13,25) for pg in (0,1) for p2 in ('tcp','quic') for nk,pk in (('fix','go'),('fix','fix'),('fix','base'))]
for i in range(0,len(jobs),18): print(*par(jobs[i:i+18]),sep='\n',flush=True)
