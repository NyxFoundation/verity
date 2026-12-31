from lib import *
def f(nk,mode):
  def g():
    N=P(nk,env={'WAGGLE':'1'}); time.sleep(1); N.do('tick n 100'); N.do('load N 4000')
    ps=[subprocess.Popen([H+'/evil',N.addr['tcp'],N.id,mode,'0','1050','240'],stdout=subprocess.DEVNULL) for _ in range(30)]; [p.wait() for p in ps]
    rs=[int(re.search(r'rss=(\d+)',l).group(1))//1024 for t,l in N.lines if l.startswith('S ')]; c=int(N.st()['cpu']); time.sleep(5); r=f"30 peers, never read, {mode} every 1.05 s: {nk} rss MB every 40 s {rs[::40]} last {rs[-1]} cpu {c/1000:.1f}s"; N.kill(); return r
  return g
print(*par([f(n,m) for m in('churn','churnopen') for n in('base','fix')]),sep='\n')
