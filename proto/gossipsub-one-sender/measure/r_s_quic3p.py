from lib import *
def job(nk,xms,i,p2='tcp'):
  def f():
    time.sleep(i*.31)
    N=P(nk); X=P('go'); a=relay(X,'quic'); b=relay(X,p2)
    N.do('dial '+a.addr); time.sleep(1.5); N.do('tick n 100'); X.do(f'tick x {xms}'); N.do('ping 30000'); time.sleep(1.5); N.do('dial '+b.addr); time.sleep(4+i*.7); t0=time.time(); a.mode='silent'; time.sleep(65)
    e2=N.series('x',time.time()-35); d=[round(t-t0,2) for t,l in X.lines if l.startswith('EV disc') and t>t0]
    r=(xms,p2,e2[-1][1]>e2[0][1],d); N.kill(); X.kill(); return r
  return f
o=[]
for x in (4000,12000):
  o+=par([job('fix',x,i,p) for p in('tcp','quic') for i in range(12)])
for x in (4000,12000):
  for p in ('tcp','quic'):
    g=[r for r in o if r[0]==x and r[1]==p]; print('go publishes every',x,'ms, second conn',p,': node hears it again in',sum(r[2] for r in g),'of',len(g),' go noticed at',sorted((r[3] or ['-'])[0] for r in g))
