from lib import *
def job(nk,pk,p1,p2,mode,load,wait=70):
  def f():
    N=P(nk,env={'WAGGLE':'1'}); X=P(pk,env={'WAGGLE':'1'})
    a=relay(X,p1); b=relay(X,p2)
    N.do('dial '+a.addr); time.sleep(1.5)
    N.do('tick n 100'); X.do('tick x 100'); N.do('ping 30000'); 
    if pk!='go': X.do('ping 30000'); X.do('wag 1000'); N.do('wag 1000')
    if load: N.do('load N 4000')
    time.sleep(1.5)
    N.do('dial '+b.addr); time.sleep(8)
    t0=time.time(); a.mode=mode; w0=int(N.st().get('wag',0)); time.sleep(wait)
    g1=X.gap('n',t0); g2=N.gap('x',t0)
    e1=X.series('n',time.time()-9); e2=N.series('x',time.time()-9)
    res=f"{nk:4} peer={pk:4} {p1}+{p2} older {mode} load={load}: node->peer gap {g1[0]:5}s end={e1[-1][1]>e1[0][1]} | peer->node gap {g2[0]:5}s end={e2[-1][1]>e2[0][1]} | conns {N.st().get('conns')} {X.st().get('conns')} {X.st().get('gstreams','')} puberr {N.st().get('puberr')} wag+{int(N.st().get('wag',0))-w0} ping {N.st().get('pingok')}/{N.st().get('pingerr')} {[e for e in N.ev() if 'conn' in e][1:]}"
    N.kill(); X.kill(); return res
  return f
jobs=[job(nk,pk,'tcp',p2,m,l) for m in ('block','silent') for l in (0,1) for p2 in ('tcp','quic') for nk,pk in (('fix','go'),('fix','fix'))]
for i in range(0,len(jobs),16): print(*par(jobs[i:i+16]),sep='\n',flush=True)
