//! gnode <listen,listen> : a beacon p2p node driven over stdin; prints ADDR, EV and a stat line a second.
use std::{collections::{BTreeMap,HashSet},io::BufRead,sync::{Arc,Mutex},time::Duration};
use tokio::time::{interval,sleep}; use verity_p2p::beacon::*; use verity_p2p::{identity,Multiaddr,PeerId};
const D:[u8;4]=[7;4];
#[derive(Default)] struct S{heard:BTreeMap<u8,HashSet<u64>>,dup:u64,conn:HashSet<PeerId>,puberr:u64,pub_:u64,wsubs:HashSet<PeerId>,wag:u64,pingok:u64,pingerr:u64}
fn rss()->u64{let s=std::fs::read_to_string("/proc/self/status").unwrap();s.lines().find(|l|l.starts_with("VmRSS")).unwrap().split_whitespace().nth(1).unwrap().parse().unwrap()}
fn cpu()->u64{let s=std::fs::read_to_string("/proc/self/stat").unwrap();let v:Vec<&str>=s.rsplit(')').next().unwrap().split_whitespace().collect();(v[11].parse::<u64>().unwrap()+v[12].parse::<u64>().unwrap())*10}
fn body(tag:u8,seq:u64,n:usize)->Vec<u8>{let mut o=vec![tag];o.extend(seq.to_le_bytes());let mut x=(seq as u32).wrapping_mul(0x9e3779b9)^(u32::from(tag)<<8)|1;while o.len()<n{x^=x<<13;x^=x>>17;x^=x<<5;o.extend(x.to_le_bytes())}o.truncate(n.max(9));o}
#[tokio::main]
async fn main(){
 let a:Vec<String>=std::env::args().collect(); let l=a[1].split(',').map(|x|x.parse().unwrap()).collect();
 let key=match a.get(2){Some(s) if s!="-"=>{let mut b=[s.parse::<u8>().unwrap();32];b[0]=1;identity::Keypair::from(identity::secp256k1::Keypair::from(identity::secp256k1::SecretKey::try_from_bytes(&mut b).unwrap()))},_=>identity::Keypair::generate_secp256k1()};
 let mut c=BeaconConfig::new(key,l,D); c.event_buffer=7048; c.command_buffer=1024;
 c.topics.extend((0..128).map(GossipKind::DataColumnSidecar)); c.topics.extend((0..64).map(GossipKind::Attestation)); if std::env::var("WAGGLE").is_ok(){c.waggle=vec![GossipKind::AggregateAndProof];}
 let (h,mut ev,_t)=spawn(c).await.unwrap(); let s=Arc::new(Mutex::new(S::default()));
 println!("ID {}",h.local_peer_id());
 {let (h,s)=(h.clone(),s.clone()); tokio::spawn(async move{let mut n=0u64;while let Some(e)=ev.recv().await{match e{
  BeaconEvent::NewListenAddr(x)=>println!("ADDR {x}"),
  BeaconEvent::Gossip{id,source,payload,..}=>{ {let mut s=s.lock().unwrap(); if payload.len()>=9{let q=u64::from_le_bytes(payload[1..9].try_into().unwrap()); if !s.heard.entry(payload[0]).or_default().insert(q){s.dup+=1}}} let _=h.report(id,source,true).await;}
  BeaconEvent::PeerConnected{peer,direction}=>{println!("EV connected {peer} {direction:?}");s.lock().unwrap().conn.insert(peer);}
  BeaconEvent::PeerDisconnected{peer,reason,..}=>{println!("EV disconnected {peer} {reason:?}");s.lock().unwrap().conn.remove(&peer);}
  BeaconEvent::ConnectionFailed{failure,..}=>println!("EV connfail {failure:?}"),
  BeaconEvent::WaggleSubscription{peer,subscribed,..}=>{let mut s=s.lock().unwrap(); if subscribed{s.wsubs.insert(peer);}else{s.wsubs.remove(&peer);}}
  BeaconEvent::Waggle{..}=>s.lock().unwrap().wag+=1,
  BeaconEvent::StatusRequest{..}=>{} _=>n+=1}} let _=n;});}
 let (tx,mut rx)=tokio::sync::mpsc::unbounded_channel::<String>(); std::thread::spawn(move||{for l in std::io::stdin().lock().lines(){if tx.send(l.unwrap()).is_err(){return}}});
 {let s=s.clone(); let h=h.clone(); tokio::spawn(async move{let mut i=interval(Duration::from_secs(1));let mut t=0;loop{i.tick().await;let m=h.counters().mesh_peers();let g=s.lock().unwrap();let hd:Vec<String>=g.heard.iter().map(|(k,v)|format!("{}:{}",*k as char,v.len())).collect();println!("S t={t} heard={} dup={} pub={} puberr={} conns={} mesh={m} wsubs={} wag={} pingok={} pingerr={} rss={} cpu={}",hd.join(","),g.dup,g.pub_,g.puberr,g.conn.len(),g.wsubs.len(),g.wag,g.pingok,g.pingerr,rss(),cpu());t+=1;}});}
 let publish=|h:BeaconHandle,s:Arc<Mutex<S>>,k:GossipKind,b:Vec<u8>|async move{match h.publish(k,b).await{Ok(())=>s.lock().unwrap().pub_+=1,Err(_)=>s.lock().unwrap().puberr+=1}};
 while let Some(l)=rx.recv().await{let w:Vec<&str>=l.split_whitespace().collect(); if w.is_empty(){continue}
  match w[0]{
   "dial"=>{let r=h.dial(w[1].parse::<Multiaddr>().unwrap()).await; if let Err(e)=r{println!("EV dialerr {e}")}}
   "disc"=>{let _=h.disconnect(w[1].parse().unwrap()).await;}
   // tick <tag> <ms>: small messages, one every ms
   "tick"=>{let (tag,ms)=(w[1].as_bytes()[0],w[2].parse::<u64>().unwrap()); let (h,s)=(h.clone(),s.clone()); tokio::spawn(async move{let mut i=interval(Duration::from_millis(ms));let mut q=0;loop{i.tick().await;publish(h.clone(),s.clone(),GossipKind::BeaconBlock,body(tag,q,200)).await;q+=1;}});}
   // load <tag> <period_ms>: a proposal and 256 votes at once
   "load"=>{let (tag,ms)=(w[1].as_bytes()[0],w[2].parse::<u64>().unwrap()); let (h,s)=(h.clone(),s.clone()); tokio::spawn(async move{let mut i=interval(Duration::from_millis(ms));let mut q=0;loop{i.tick().await;
      publish(h.clone(),s.clone(),GossipKind::BeaconBlock,body(tag,q,100_000)).await;q+=1; for c in 0..128{publish(h.clone(),s.clone(),GossipKind::DataColumnSidecar(c),body(tag,q,46_000)).await;q+=1;} for v in 0..256u64{publish(h.clone(),s.clone(),GossipKind::Attestation((v%64) as u8),body(tag,q,2_400)).await;q+=1;} }});}
   "ping"=>{let ms=w[1].parse::<u64>().unwrap(); let (h,s)=(h.clone(),s.clone()); tokio::spawn(async move{let mut i=interval(Duration::from_millis(ms));loop{i.tick().await;let ps:Vec<PeerId>=s.lock().unwrap().conn.iter().copied().collect();for p in ps{let (h,s)=(h.clone(),s.clone());tokio::spawn(async move{let ok=h.request(p,Request::Ping(1)).await.is_ok();let mut g=s.lock().unwrap();if ok{g.pingok+=1}else{g.pingerr+=1}});}}});}
   "wag"=>{let ms=w[1].parse::<u64>().unwrap(); let (h,s)=(h.clone(),s.clone()); tokio::spawn(async move{let mut i=interval(Duration::from_millis(ms));loop{i.tick().await;let ps:Vec<PeerId>=s.lock().unwrap().conn.iter().copied().collect();for p in ps{let _=h.waggle(GossipKind::AggregateAndProof,p,ObjectPieces{object_id:vec![1],metadata:None,pieces:None}).await;}}});}
   "quit"=>{return}
   x=>println!("EV unknown {x}")}}
 sleep(Duration::from_secs(100000)).await;
}
