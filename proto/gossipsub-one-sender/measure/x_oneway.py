from lib import *
import sys
# in a user+net namespace: drops real packets in one direction only
L=T+','+Q
def dport(a): return a.split('/')[4]
def job(nk,pk,proto,way):
  N=P(nk,'/ip4/0.0.0.0/tcp/0,/ip4/0.0.0.0/udp/0/quic-v1'); X=P(pk,'/ip4/0.0.0.0/tcp/0,/ip4/0.0.0.0/udp/0/quic-v1')
  p=dport(X.addr[proto]); suffix='' if proto=='tcp' else '/quic-v1'; tr='tcp' if proto=='tcp' else 'udp'
  N.do(f'dial /ip4/127.0.0.2/{tr}/{p}{suffix}'); time.sleep(1.5); N.do('tick n 100'); X.do('tick x 100'); N.do('ping 30000'); time.sleep(1); N.do(f'dial /ip4/127.0.0.3/{tr}/{p}{suffix}'); return N,X,p,tr
C=[(n,p,pr,w) for n in('base','fix') for p in('go','base') for pr in('tcp','quic') for w in('to peer','from peer')]
R=par([(lambda c=c: job(*c)) for c in C]); time.sleep(6)
for c,(N,X,p,tr) in zip(C,R):
  d=['-d','127.0.0.2','--dport',p] if c[3]=='to peer' else ['-s','127.0.0.2','--sport',p]
  subprocess.check_call(['iptables','-A','INPUT','-p',tr,*d,'-j','DROP'])
t0=time.time(); time.sleep(120)
for c,(N,X,p,tr) in zip(C,R):
  e1=X.series('n',time.time()-9); e2=N.series('x',time.time()-9)
  print('packets',c[3],'lost on the older:',c[:3],'n->p gap',X.gap('n',t0)[0],e1[-1][1]>e1[0][1],'| p->n gap',N.gap('x',t0)[0],e2[-1][1]>e2[0][1]); N.kill(); X.kill()
