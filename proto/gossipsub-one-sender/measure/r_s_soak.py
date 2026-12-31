from lib import *
import random
def job(seed,pk):
  def f():
    R=random.Random(seed); N=P('fix',env={'WAGGLE':'1'}); X=P(pk,env={'WAGGLE':'1'}); live=[]; log=[]
    def add():
      r=relay(X,R.choice(('tcp','quic'))); live.append(r); N.do('dial '+r.addr); log.append('+'+type(r).__name__)
    add(); time.sleep(1.5); N.do('load N 4000'); N.do('tick n 100'); X.do('tick x 100'); N.do('ping 5000'); N.do('wag 500'); X.do('wag 500'); t0=time.time(); add(); time.sleep(2)
    while time.time()-t0<270:
      if len(live)<2 or (len(live)<4 and R.random()<.5): add()
      else:
        r=live.pop(R.randrange(len(live))); r.kill(); log.append('-'+type(r).__name__)
      time.sleep(R.uniform(.5,14))
    add(); time.sleep(45); a=X.series('n',time.time()-8); b=N.series('x',time.time()-8); w=[int(P_.st()['wag']) for P_ in(N,X)]; time.sleep(4); w2=[int(P_.st()['wag']) for P_ in(N,X)]
    r=f"seed {seed} {pk}: {len(log)} changes, n->p longest gap {X.gap('n',t0)} end={a[-1][1]>a[0][1]} p->n {N.gap('x',t0)} end={b[-1][1]>b[0][1]} waggle end {[y>x for x,y in zip(w,w2)]} heard {X.heard('N')+X.heard('n')}/{N.st()['pub']}+{N.st()['puberr']}err; {len([1 for e in N.ev() if 'disconn' in e])} full disconnects"; N.kill(); X.kill(); return r
  return f
print(*par([job(i,'fix') for i in range(6)]),sep='\n')
