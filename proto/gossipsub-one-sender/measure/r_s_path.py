from lib import *
def job(nk,pk,p1,p2,which,how,wait=75,order=0):
  def f():
    N=P(nk); X=P(pk)
    a=relay(X,p1); b=relay(X,p2)
    N.do('dial '+a.addr); time.sleep(1.5)
    N.do('tick n 100'); X.do('tick x 100'); N.do('ping 30000'); time.sleep(1.5)
    N.do('dial '+b.addr); time.sleep(5)
    r=a if which=='older' else b
    t0=time.time(); 
    if how=='close' and isinstance(r,Tcp): r.kill()
    else: r.mode='silent'
    time.sleep(wait)
    g1=X.gap('n',t0); g2=N.gap('x',t0)
    # flow at the end
    e1=X.series('n',time.time()-6); e2=N.series('x',time.time()-6)
    res=f"{nk:4} peer={pk:4} {p1}+{p2} {which} {how:6}: node->peer longest gap {g1[0]:5}s flowing_at_end={e1[-1][1]>e1[0][1]} | peer->node gap {g2[0]:5}s flowing_at_end={e2[-1][1]>e2[0][1]} | conns {N.st().get('conns')} {X.st().get('conns')} {X.st().get('gstreams','')}"
    N.kill(); X.kill(); return res
  return f
jobs=[]
for nk in ('base','fix'):
  for pk in ('go','base','fix') :
    if (nk,pk)==('fix','base') or (nk,pk)==('base','fix'): continue
    for p1,p2 in (('tcp','tcp'),('tcp','quic'),('quic','tcp'),('quic','quic')):
      for which in ('older','newer'):
        for how in ('close','silent'):
          if how=='close' and (p1 if which=='older' else p2)=='quic': continue
          jobs.append(job(nk,pk,p1,p2,which,how))
for i in range(0,len(jobs),16): print(*par(jobs[i:i+16]),sep='\n',flush=True)
