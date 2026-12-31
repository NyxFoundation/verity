from lib import *
# false death, recovery, then the newer closes while nothing comes from the peer
def job(nk,pk,p2,ping,burst):
  def f():
    N=P(nk); X=P(pk); a=relay(X,'tcp'); b=relay(X,p2)
    N.do('dial '+a.addr); time.sleep(2); 
    if burst: N.do('tick n 100')
    time.sleep(1); a.mode='hold'; time.sleep(1); N.do('dial '+b.addr); time.sleep(13); a.mode='pass'; time.sleep(12)
    gs=X.st().get('gstreams',''); b.kill(); time.sleep(12 if p2=='quic' else 4)
    if not burst: N.do('tick n 100')
    if ping: N.do('ping 30000')
    t=time.time(); time.sleep(40); g=X.gap('n',t); e=X.series('n',time.time()-6)
    r=f"{nk} {pk} tcp+{p2} ping={ping} publishing_before={burst}: {gs} after newer closed gap {g} end={e[-1][1]>e[0][1]} heard {X.heard('n')} pub {N.st()['pub']} err {N.st()['puberr']}"
    N.kill(); X.kill(); return r
  return f
print(*par([job('fix',pk,p2,pg,b) for pk in ('go','fix','base') for p2 in ('tcp','quic') for pg in (0,) for b in (0,1)]),sep='\n')
