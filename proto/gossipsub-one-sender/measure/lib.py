import subprocess,threading,time,re,socket,os,select,collections,sys
H=os.path.dirname(os.path.abspath(__file__))+'/bin'; BIN={'fix':H+'/gnode-fix','base':H+'/gnode-base','proto':H+'/gnode-proto','prev':H+'/gnode-prev','go':H+'/gopeer'}
T='/ip4/127.0.0.1/tcp/0'; Q='/ip4/127.0.0.1/udp/0/quic-v1'
class P:
  def __init__(s,kind,listen=T+','+Q,*a,env=None):
    s.kind=kind; s.lines=[]; s.p=subprocess.Popen([BIN[kind],listen,*a],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,bufsize=1,env={**os.environ,**(env or {})})
    s.addr={}; s.id=None; threading.Thread(target=s.rd,daemon=True).start(); end=time.time()+10
    while time.time()<end and (s.id is None or len(s.addr)<len(listen.split(','))): time.sleep(.02)
  def rd(s):
    for l in s.p.stdout:
      l=l.strip(); s.lines.append((time.time(),l))
      if l.startswith('ID '): s.id=l[3:]
      if l.startswith('ADDR '): s.addr['tcp' if '/tcp/' in l else 'quic']=l[5:]
  def do(s,c): s.p.stdin.write(c+'\n'); s.p.stdin.flush()
  def st(s):
    for t,l in reversed(s.lines):
      if l.startswith('S '): return dict(x.split('=',1) for x in l[2:].split() if '=' in x)
    return {}
  def heard(s,tag):
    for x in s.st().get('heard','').split(','):
      if x.startswith(tag+':'): return int(x[2:])
    return 0
  def series(s,tag,since=0):
    o=[]
    for t,l in list(s.lines):
      if l.startswith('S ') and t>=since:
        m=re.search(r'[=,]'+tag+r':(\d+)',l); o.append((t,int(m.group(1)) if m else 0))
    return o
  def gap(s,tag,since): # longest time (s) without progress, and start offset
    b=(0,0); last=None; ser=s.series(tag,since)
    if not ser: return (999,0)
    lt,lv=ser[0]
    for t,v in ser[1:]:
      if v>lv: lt,lv=t,v
      elif t-lt>b[0]: b=(round(t-lt,1),round(lt-since,1))
    return b
  def ev(s,since=0): return [l for t,l in s.lines if l.startswith('EV') and t>=since]
  def kill(s): s.p.kill(); s.p.wait()
port=lambda a:int(a.split('/')[4])
class Tcp:
  """tcp relay; mode pass|silent; kill() closes; delay seconds each way; rate bytes/s"""
  def __init__(s,to,delay=0,rate=0):
    s.to=to; s.mode='pass'; s.delay=delay; s.rate=rate; s.l=socket.create_server(('127.0.0.1',0)); s.port=s.l.getsockname()[1]; s.socks=[]; s.addr=f'/ip4/127.0.0.1/tcp/{s.port}'; threading.Thread(target=s.acc,daemon=True).start()
  def acc(s):
    while 1:
      try: c,_=s.l.accept()
      except OSError: return
      u=socket.create_connection(('127.0.0.1',s.to)); s.socks+= [c,u]
      for x in (c,u): x.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
      for a,b in ((c,u),(u,c)): threading.Thread(target=s.pump,args=(a,b),daemon=True).start()
  def pump(s,a,b):
    q=collections.deque(); cv=threading.Condition()
    def wr():
      while 1:
        with cv:
          while not q: cv.wait()
          t,d=q.popleft()
        if d is None: 
          if s.mode in('silent','block'): return
          try:b.shutdown(socket.SHUT_WR)
          except OSError:pass
          return
        w=t-time.time()
        if w>0: time.sleep(w)
        while s.mode=='hold': time.sleep(.05)
        if s.mode=='silent': continue
        try: b.sendall(d)
        except OSError: return
        if s.rate: time.sleep(len(d)/s.rate)
    threading.Thread(target=wr,daemon=True).start()
    while 1:
      while (s.rate and len(q)>8) : time.sleep(.01)
      while s.mode=='block': time.sleep(.05)
      try: d=a.recv(65536)
      except OSError: d=b''
      with cv: q.append((time.time()+s.delay,d or None)); cv.notify()
      if not d: return
  def kill(s):
    s.l.close()
    for x in s.socks:
      try:x.shutdown(2)
      except OSError:pass
class Udp:
  def __init__(s,to,delay=0):
    s.to=to; s.mode='pass'; s.s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.s.bind(('127.0.0.1',0)); s.s.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,8<<20); s.port=s.s.getsockname()[1]; s.m={}; s.addr=f'/ip4/127.0.0.1/udp/{s.port}/quic-v1'; s.run=True; threading.Thread(target=s.loop,daemon=True).start()
  def loop(s):
    while s.run:
      r,_,_=select.select([s.s]+[u for u in s.m.values()],[],[],.2)
      for x in r:
        try:
          if x is s.s:
            d,f=x.recvfrom(65536)
            if f not in s.m:
              u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); u.connect(('127.0.0.1',s.to)); u.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,8<<20); s.m[f]=u
            if s.mode=='pass': s.m[f].send(d)
          else:
            d=x.recv(65536); f=[k for k,v in s.m.items() if v is x][0]
            if s.mode=='pass': s.s.sendto(d,f)
        except OSError: pass
  def kill(s): s.mode='silent'
def relay(node,proto,**k): return (Tcp if proto=='tcp' else Udp)(port(node.addr[proto]),**k)
def par(jobs):
  out=[None]*len(jobs)
  def w(i,f): out[i]=f()
  ts=[threading.Thread(target=w,args=(i,f)) for i,f in enumerate(jobs)]
  [t.start() for t in ts]; [t.join() for t in ts]; return out
