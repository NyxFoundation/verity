from lib import *
# the older path dies without a word, the same peer process then gets a second connection over another path
def job(nk,p1,p2,i,xms):
  def f():
    time.sleep(i*.31)
    N=P(nk); X=P('go'); a=relay(X,p1); b=relay(X,p2)
    N.do('dial '+a.addr); time.sleep(1.5); N.do('tick n 100'); X.do(f'tick x {xms}'); N.do('ping 30000'); time.sleep(6+i*.7); t0=time.time(); a.mode='silent'; time.sleep(2); N.do('dial '+b.addr); time.sleep(100)
    e1=X.series('n',time.time()-9); e2=N.series('x',time.time()-35); d=[round(t-t0,1) for t,l in X.lines if l.startswith('EV disc') and t>t0]
    r=(nk,p1,p2,xms,e1[-1][1]>e1[0][1],e2[-1][1]>e2[0][1],d[:1],X.gap('n',t0)[0]); N.kill(); X.kill(); return r
  return f
o=par([job('fix',a,b,i,x) for a,b in(('tcp','tcp'),('tcp','quic'),('quic','quic'),('quic','tcp')) for x in(100,4000) for i in range(5)])

import collections
g=collections.defaultdict(list)
for r in o:g[r[:4]].append(r[4:])
for k,v in g.items(): print(k,'node->go at end',sum(x[0] for x in v),'/',len(v),' go->node at end',sum(x[1] for x in v),'/',len(v),' go noticed',[x[2] for x in v],'n->go gap',[x[3] for x in v])
