from lib import *
def job(nk,pk,p1,p2,both,dialer='N',secs=60,delay=0,rate=0,ping=700):
  def f():
    N=P(nk); X=P(pk); a=relay(X,p1,**({'delay':delay,'rate':rate} if p1=='tcp' else {})); 
    N.do('dial '+a.addr)
    if dialer=='N':
      b=relay(X,p2,**({'delay':delay,'rate':rate} if p2=='tcp' else {})); time.sleep(.5); N.do('dial '+b.addr)
    else: X.do('dial '+N.addr[p2]+'/p2p/'+N.id)   # both dial at once
    time.sleep(4); N.do(f'ping {ping}'); N.do('load N 4000'); N.do('tick n 100'); X.do('tick x 100')
    if both: X.do('load X 4000')
    time.sleep(secs); s=N.st(); x=X.st(); c=(s['conns'],x['conns'])
    # stop counting: compare with what was published about 4 s before the end
    pn=int(s['pub'])+int(s['puberr']); hn=X.heard('N')+X.heard('n'); px=int(x['pub']); hx=N.heard('X')+N.heard('x')
    r=f"{nk:4} {pk:4} {p1}+{p2} dialer={dialer} both={both} delay={delay} rate={rate}: n->p {hn}/{pn} (err {s['puberr']}) gap {X.gap('n',time.time()-secs+5)[0]} | p->n {hx}/{px} gap {N.gap('x',time.time()-secs+5)[0]} | conns {c} {x.get('gstreams','')} dup {s['dup']}/{x['dup']} {N.ev()[1:]}"
    N.kill(); X.kill(); return r
  return f
J=[job(nk,pk,a,b,1) for nk,pk in (('fix','go'),('fix','fix'),('fix','base'),('base','go')) for a,b in (('tcp','tcp'),('quic','quic'),('tcp','quic'),('quic','tcp'))]
for i in range(0,len(J),4): print(*par(J[i:i+4]),sep='\n',flush=True)
print('--- both dial at once'); J=[job('fix',pk,a,a,1,'X',40) for pk in ('go','fix') for a in ('tcp','quic') for _ in range(3)]
for i in range(0,len(J),4): print(*par(J[i:i+4]),sep='\n',flush=True)
