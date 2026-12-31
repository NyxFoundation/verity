from lib import *
L=T+','+Q
def job(cure,p,wait,i):
  def f():
    N=P('base',L,str(40+i)); X=P('go'); a=relay(X,p); b=relay(X,p)
    N.do('dial '+a.addr); time.sleep(2); N.do('dial '+b.addr); time.sleep(2); N.do('tick n 100'); X.do('tick x 100'); N.do('ping 30000'); time.sleep(4)
    a.kill(); time.sleep(20 if p=='quic' else 12)
    s=N.series('x',time.time()-5); stopped=s[-1][1]==s[0][1]
    if cure=='reconnect': N.do('disc '+X.id); time.sleep(wait); N.do('dial '+X.addr[p]); M=N
    else:
      N.kill(); time.sleep(wait); M=P('base',L,str(40+i)); M.do('dial '+X.addr[p]); M.do('tick m 100'); M.do('ping 30000')
    t0=time.time(); time.sleep(60); tag='n' if M is N else 'm'
    u=M.series('x',time.time()-8); v=X.series(tag,time.time()-8)
    r=(cure,p,wait,'stopped before',stopped,'| node hears go',u[-1][1]>u[0][1],'go hears node',v[-1][1]>v[0][1]); M.kill(); X.kill(); return r
  return f
J=[(c,p,w) for c in('reconnect','kill and restart') for p in('tcp','quic') for w in(1,45) for _ in range(3)]
o=[str(x) for x in par([job(*j,i) for i,j in enumerate(J)])]
for r in sorted(set(o)): print(o.count(r),'of 3',r)
