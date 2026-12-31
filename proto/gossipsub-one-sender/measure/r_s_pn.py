from lib import *
def f(nk,two,p):
  def g():
    N=P(nk); X=P('go'); N.do('dial '+X.addr[p]); time.sleep(.5); 
    if two: N.do('dial '+X.addr[p])
    time.sleep(4); N.do('ping 700'); N.do('load N 4000'); X.do('load X 4000'); time.sleep(48)
    x=X.st(); s=N.series('X',0); v=[b for _,b in s]; steps=[b-a for a,b in zip(v,v[1:]) if b!=a]
    r=f"{nk} {'two' if two else 'one'} {p}: {N.heard('X')}/{x['pub']} {x['gstreams']} increments {steps}"; N.kill(); X.kill(); return r
  return g
for _ in range(2): print(*par([f('fix',t,p) for t in(0,1) for p in('quic','tcp')]),sep='\n',flush=True)
