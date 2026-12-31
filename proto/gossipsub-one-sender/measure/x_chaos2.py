from lib import *
import random
# random deaths, holds and closes; then everything new and healthy: both directions have to flow
def job(nk,pk,seed):
  def f():
    R=random.Random(seed); N=P(nk,env={'WAGGLE':'1'}); X=P(pk,env={'WAGGLE':'1'}); live=[]; n=0
    def add():
      r=relay(X,R.choice(('tcp','tcp','quic'))); live.append(r); N.do('dial '+r.addr)
    add(); time.sleep(1.5); N.do('tick n 100'); X.do('tick x 100'); N.do('ping 30000'); N.do('load N 8000'); t0=time.time()
    while time.time()-t0<200:
      n+=1; k=R.random()
      if len(live)<2 or k<.3: add()
      elif k<.5: live.pop(R.randrange(len(live))).kill()
      elif k<.7: live.pop(R.randrange(len(live))).mode='silent'
      else:
        r=R.choice(live)
        if isinstance(r,Tcp):
          r.mode='hold'; threading.Timer(R.uniform(2,25),lambda r=r: setattr(r,'mode','pass') if r.mode=='hold' else None).start()
      time.sleep(R.uniform(.5,12))
    add(); add(); time.sleep(70); a=X.series('n',time.time()-10); b=N.series('x',time.time()-10)
    r=(nk,pk,seed,n,a[-1][1]>a[0][1],b[-1][1]>b[0][1],X.gap('n',t0)[0],N.gap('x',t0)[0],len([1 for e in N.ev() if 'disconn' in e])); N.kill(); X.kill(); return r
  return f
import sys
o=par([job(n,sys.argv[1],s) for n in("base","fix") for s in map(int,sys.argv[2].split(","))])
for r in o: print(f"{r[0]:4} {r[1]:4} seed {r[2]} {r[3]} events: at the end n->p {r[4]} p->n {r[5]} | longest gap n->p {r[6]} p->n {r[7]} | full disconnects {r[8]}")
