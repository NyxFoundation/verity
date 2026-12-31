package main
// gopeer <listen,listen>: go-libp2p + go-libp2p-pubsub peer driven over stdin.
import ("bufio";"context";"crypto/sha256";"encoding/binary";"fmt";"os";"strconv";"strings";"sync";"time"
 "github.com/golang/snappy"
 "github.com/libp2p/go-libp2p";"github.com/libp2p/go-libp2p/core/network";"github.com/libp2p/go-libp2p/core/peer";"github.com/libp2p/go-libp2p/core/crypto"
 ma "github.com/multiformats/go-multiaddr"
 rcmgr "github.com/libp2p/go-libp2p/p2p/host/resource-manager"
 pubsub "github.com/libp2p/go-libp2p-pubsub";pb "github.com/libp2p/go-libp2p-pubsub/pb")
type tr struct{mu sync.Mutex; graft,prune,dupe,rpcs int}
func (t *tr) AddPeer(p peer.ID, proto interface{}) {}
var mu sync.Mutex; var heard=map[byte]map[uint64]bool{}; var dup,puberr,pubs int
func topic(n string) string {return "/eth2/07070707/"+n+"/ssz_snappy"}
func body(tag byte,seq uint64,n int) []byte {o:=make([]byte,9,n+4);o[0]=tag;binary.LittleEndian.PutUint64(o[1:],seq);x:=(uint32(seq)*0x9e3779b9)^(uint32(tag)<<8)|1;for len(o)<n{x^=x<<13;x^=x>>17;x^=x<<5;o=binary.LittleEndian.AppendUint32(o,x)};return snappy.Encode(nil,o)}
func must(e error){if e!=nil{panic(e)}}
func main(){ ctx:=context.Background()
 rm,err:=rcmgr.NewResourceManager(rcmgr.NewFixedLimiter(rcmgr.InfiniteLimits));must(err)
 priv,_,err:=crypto.GenerateSecp256k1Key(nil2());must(err)
 h,err:=libp2p.New(libp2p.Identity(priv),libp2p.ListenAddrStrings(strings.Split(os.Args[1],",")...),libp2p.ResourceManager(rm),libp2p.DisableRelay());must(err)
 if d,_:=strconv.Atoi(os.Getenv("LATE"));d>0{fmt.Println("ID",h.ID()); for _,a:=range h.Addrs(){fmt.Println("ADDR",a)};time.Sleep(time.Duration(d)*time.Second);fmt.Println("EV pubsub up")}
 p:=pubsub.DefaultGossipSubParams(); p.D=8;p.Dlo=6;p.Dhi=12;p.HeartbeatInterval=700*time.Millisecond;p.HistoryLength=6;p.HistoryGossip=3
 ps,err:=pubsub.NewGossipSub(ctx,h,pubsub.WithMessageSignaturePolicy(pubsub.StrictNoSign),pubsub.WithNoAuthor(),pubsub.WithMessageIdFn(func(m *pb.Message)string{s:=sha256.Sum256(m.Data);return string(s[:20])}),pubsub.WithMaxMessageSize(10<<20),pubsub.WithGossipSubParams(p),pubsub.WithPeerOutboundQueueSize(600),pubsub.WithValidateQueueSize(4096));must(err)
 names:=[]string{"beacon_block"}; for i:=0;i<128;i++{names=append(names,fmt.Sprintf("data_column_sidecar_%d",i))}; for i:=0;i<64;i++{names=append(names,fmt.Sprintf("beacon_attestation_%d",i))}
 ts:=map[string]*pubsub.Topic{}
 for _,n:=range names{t,err:=ps.Join(topic(n));must(err);ts[n]=t;s,err:=t.Subscribe(pubsub.WithBufferSize(4096));must(err);go func(){for{m,err:=s.Next(ctx);if err!=nil{return};if m.ReceivedFrom==h.ID(){continue};b,err:=snappy.Decode(nil,m.Data);if err!=nil||len(b)<9{continue};mu.Lock();if heard[b[0]]==nil{heard[b[0]]=map[uint64]bool{}};q:=binary.LittleEndian.Uint64(b[1:9]);if heard[b[0]][q]{dup++};heard[b[0]][q]=true;mu.Unlock()}}()}
 fmt.Println("ID",h.ID()); for _,a:=range h.Addrs(){fmt.Println("ADDR",a)}
 h.Network().Notify(&network.NotifyBundle{ConnectedF:func(_ network.Network,c network.Conn){fmt.Println("EV conn",c.RemoteMultiaddr(),c.Stat().Direction)},DisconnectedF:func(_ network.Network,c network.Conn){fmt.Println("EV disc",c.RemoteMultiaddr())}})
 pub:=func(n string,b []byte){err:=ts[n].Publish(ctx,b);mu.Lock();if err!=nil{puberr++}else{pubs++};mu.Unlock()}
 go func(){t:=0;for range time.Tick(time.Second){mu.Lock();x:=[]string{};for k,v:=range heard{x=append(x,fmt.Sprintf("%c:%d",k,len(v)))};mu.Unlock();
  gs:=[]string{};for _,c:=range h.Network().Conns(){in,out:=0,0;for _,s:=range c.GetStreams(){if strings.HasPrefix(string(s.Protocol()),"/meshsub"){if s.Stat().Direction==network.DirInbound{in++}else{out++}}};gs=append(gs,fmt.Sprintf("%di%do",in,out))}
  fmt.Printf("S t=%d heard=%s dup=%d pub=%d puberr=%d conns=%d gstreams=%s topicpeers=%d\n",t,strings.Join(x,","),dup,pubs,puberr,len(h.Network().Conns()),strings.Join(gs,"/"),len(ps.ListPeers(topic("beacon_block"))));t++}}()
 var conns=func()[]network.Conn{return h.Network().Conns()}
 sc:=bufio.NewScanner(os.Stdin);for sc.Scan(){w:=strings.Fields(sc.Text());if len(w)==0{continue}
  switch w[0]{
  case "dial": i,err:=peer.AddrInfoFromString(w[1]);must(err);go func(){if err:=h.Connect(ctx,*i);err!=nil{fmt.Println("EV dialerr",err)}}()
  case "tick": ms,_:=strconv.Atoi(w[2]);go func(){q:=uint64(0);for range time.Tick(time.Duration(ms)*time.Millisecond){pub("beacon_block",body(w[1][0],q,200));q++}}()
  case "load": ms,_:=strconv.Atoi(w[2]);go func(){q:=uint64(0);for range time.Tick(time.Duration(ms)*time.Millisecond){pub("beacon_block",body(w[1][0],q,100000));q++;for c:=0;c<128;c++{pub(fmt.Sprintf("data_column_sidecar_%d",c),body(w[1][0],q,46000));q++};for v:=0;v<256;v++{pub(fmt.Sprintf("beacon_attestation_%d",v%64),body(w[1][0],q,2400));q++}}}()
  case "close": // older|newer
   cs:=conns();if len(cs)==0{continue};b:=cs[0];for _,c:=range cs{o:=c.Stat().Opened.Before(b.Stat().Opened);if (w[1]=="older")==o&&c!=b{b=c}};go b.Close()
  case "quit":return}}
 _ = ma.Multiaddr(nil); select{} }
