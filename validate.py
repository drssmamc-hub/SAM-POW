"""Synthetic SAM-PoW reference simulation, standard-library Python. No live TLS/cloud."""
import hashlib,hmac,random,math,csv,json,statistics,time,platform,os,concurrent.futures
from pathlib import Path
P=Path(__file__).resolve().parent; B=65536; F=64; N=1000; S=20; SEED=20261201
H=lambda x:hashlib.sha256(x).digest()
MAC=lambda k,x:hmac.digest(k,x,'sha256')
def enc(*a):
 a=[x.to_bytes(8,'big') if isinstance(x,int) else x.encode() if isinstance(x,str) else x for x in a];return b''.join(len(x).to_bytes(4,'big')+x for x in a)
class Stream:
 def __init__(self,k):self.k=k;self.i=0
 def choose(self,n):
  while True:
   self.i+=1;x=int.from_bytes(MAC(self.k,enc('sample',self.i))[:8],'big')
   if x<(1<<64)//n*n:return x%n
def select(sig,c,r,mode):
 st=Stream(sig);used=set();primary=[];parts=list(range(S));w=N//S
 for i in range(S-1,0,-1):
  j=st.choose(i+1);parts[i],parts[j]=parts[j],parts[i]
 for i in range(c):
  while True:
   b=parts[i%S]*w+st.choose(w) if mode=='balanced' else st.choose(N//4 if mode=='hotspot' else N)
   if b not in used:break
  used.add(b);primary.append(b)
 out=[]
 for b in primary:
  a=[]
  for _ in range(r):
   if len(used)>=N-w:raise ValueError('dense selection')
   while True:
    j=st.choose(N)
    if j not in used and j//w!=b//w:break
   used.add(j);a.append((j,F*st.choose(B//F)))
  out.append((b,a))
 return out
def register(buf):
 salt=H(enc('salt',H(buf)));pc=[H(enc('partition',j,*[H(enc('block',i,salt,buf[i*B:(i+1)*B])) for i in range(j*(N//S),(j+1)*(N//S))])) for j in range(S)];return H(enc('tag',len(buf),B,S,*pc)),pc
def context(tag,uid,epoch,ver,nonce,c,r,mode):return enc('SAM-PoW/v1',tag,uid,epoch,ver,nonce,N,B,F,S,c,r,mode)
def seed(session,ctx):return MAC(MAC(b'SAM-PoW/v1',MAC(session,enc('EXPORTER-SAM-PoW-v1',H(ctx)))),ctx+b'\x01')
def proof(read,pc,sig,ctx,c,r,mode):
 ms=[]
 for i,a in select(sig,c,r,mode):
  d=H(enc('primary',sig,i,read(i,0,B)));g=H(enc('support',*[H(enc('fragment',sig,i,k,j,o,pc[j//(N//S)],read(j,o,F))) for k,(j,o) in enumerate(a)]));ms.append(H(enc('mosaic',i,d,g,H(ctx))))
 return H(enc('proof',sig,ctx,*ms))
def mask(rng,kind,q):
 k=round(N*q)
 if kind=='uniform-fixed':return set(rng.sample(range(N),k))
 if kind=='contiguous':a=rng.randrange(N-k+1);return set(range(a,a+k))
 return {i for j in rng.sample(range(S),k//(N//S)) for i in range(j*(N//S),(j+1)*(N//S))}
def covers(sel,known):return all(i in known and all(j in known for j,o in a) for i,a in sel)
def row(k,t,**kw):
 z=1.95996398454;p=k/t;den=1+z*z/t;mid=(p+z*z/(2*t))/den;half=z*math.sqrt(p*(1-p)/t+z*z/(4*t*t))/den
 return dict(**kw,trials=t,success=k,percent=round(100*p,4),lower95=round(100*max(0,mid-half),4),upper95=round(100*min(1,mid+half),4))
def save(name,rows):
 with open(P/name,'w',newline='') as f:w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
def main():
 rng=random.Random(SEED);buf=rng.randbytes(N*B);tag,pc=register(buf);sess=rng.randbytes(32)
 def read(i,o,l):return buf[i*B+o:i*B+o+l]
 def make(nonce,c,r,mode='balanced',ss=sess,uid='A',epoch=1,ver=1,tg=tag):
  ctx=context(tg,uid,epoch,ver,nonce,c,r,mode);return ctx,seed(ss,ctx)
 def pr(reader,ctx,sig,c,r):return proof(reader,pc,sig,ctx,c,r,'balanced')
 att=[]
 for kind in ['uniform-fixed','contiguous','partition']:
  for r in [0,3]:
   c=16;t=200;win=expected=0
   for z in range(t):
    known=mask(rng,kind,.95);ctx,sig=make(rng.randbytes(16),c,r);expected+=covers(select(sig,c,r,'balanced'),known)
    def partial(i,o,l):return read(i,o,l) if i in known else bytes(l)
    win+=hmac.compare_digest(pr(partial,ctx,sig,c,r),pr(read,ctx,sig,c,r))
   att.append(row(win,t,knowledge=kind,c=c,r=r,coverage_count=expected))
 save('proof_attacks.csv',att)
 near=[];flip=bytes(range(255,-1,-1))
 for d in [.001,.005,.01,.05,.1]:
  for kind in ['scattered','contiguous']:
   for r in [0,3]:
    c=16;t=100;reject=0;k=round(d*N)
    for z in range(t):
     if kind=='scattered':changed=set(rng.sample(range(N),k))
     else:a=rng.randrange(N-k+1);changed=set(range(a,a+k))
     ctx,sig=make(rng.randbytes(16),c,r)
     def altered(i,o,l):x=read(i,o,l);return x.translate(flip) if i in changed else x
     reject+=not hmac.compare_digest(pr(altered,ctx,sig,c,r),pr(read,ctx,sig,c,r))
    near.append(row(reject,t,modified_fraction=d,pattern=kind,c=c,r=r))
 save('near_duplicate.csv',near)
 tests=[]
 for name in ['valid','same_context_reuse','session','identity','epoch','version','tag','nonce','policy','session_version','identity_epoch','all_context','expired','unissued']:
  acc=0;t=30
  for z in range(t):
   nonce=rng.randbytes(16);c,r=16,3;ctx,sig=make(nonce,c,r);p=pr(read,ctx,sig,c,r);consumed=set();issued={nonce}
   def verify(nn=nonce,ss=sess,uid='A',epoch=1,ver=1,tg=tag,cc=c,rr=r,expired=False):
    if expired or nn not in issued or nn in consumed or tg!=tag or (cc,rr)!=(c,r):return False
    x,y=make(nn,cc,rr,ss=ss,uid=uid,epoch=epoch,ver=ver,tg=tg);consumed.add(nn);return hmac.compare_digest(p,pr(read,x,y,cc,rr))
   if name=='valid':ok=verify()
   elif name=='same_context_reuse':assert verify();ok=verify()
   elif name=='session':ok=verify(ss=rng.randbytes(32))
   elif name=='identity':ok=verify(uid='B')
   elif name=='epoch':ok=verify(epoch=2)
   elif name=='version':ok=verify(ver=2)
   elif name=='tag':ok=verify(tg=H(b'other'))
   elif name=='nonce':nn=rng.randbytes(16);issued.add(nn);ok=verify(nn=nn)
   elif name=='policy':ok=verify(cc=32)
   elif name=='session_version':ok=verify(ss=rng.randbytes(32),ver=2)
   elif name=='identity_epoch':ok=verify(uid='B',epoch=2)
   elif name=='all_context':ok=verify(ss=rng.randbytes(32),uid='B',epoch=2,ver=2)
   elif name=='expired':ok=verify(expired=True)
   else:ok=verify(nn=rng.randbytes(16))
   acc+=ok
  tests.append(row(acc,t,scenario=name))
 save('replay.csv',tests)
 key=rng.randbytes(32);record=enc('A',tag,rng.randbytes(16),1,'read',100);auth=MAC(key,record);life=[]
 for name,now,revoked,ver,tamper in [('initial',0,False,1,False),('local_deleted_before_expiry',99,False,1,False),('expiry',100,False,1,False),('revocation',1,True,1,False),('version_change',1,False,2,False),('tampered_record',1,False,1,True)]:
  allowed=not revoked and now<100 and ver==1 and hmac.compare_digest(MAC(key,record+b'x' if tamper else record),auth);life.append(dict(scenario=name,allowed=allowed))
 save('lifecycle.csv',life)
 timing=[]
 for c in [16,32,64,128]:
  for r in [0,1,3]:
   gen=[];ver=[]
   for z in range(20):
    ctx,sig=make(rng.randbytes(16),c,r);a=time.perf_counter_ns();p=pr(read,ctx,sig,c,r);b=time.perf_counter_ns();assert hmac.compare_digest(p,pr(read,ctx,sig,c,r));e=time.perf_counter_ns()
    if z>=2:gen.append((b-a)/1e6);ver.append((e-b)/1e6)
   tot=[x+y for x,y in zip(gen,ver)];timing.append(dict(c=c,r=r,repeats=len(gen),logical_bytes=c*B+c*r*F,gen_ms=round(statistics.mean(gen),3),verify_ms=round(statistics.mean(ver),3),total_ms=round(statistics.mean(tot),3),sd_ms=round(statistics.stdev(tot),3)))
 save('timing.csv',timing)
 risk=[]
 for name,v in {'low':[.1,.2,.1,.1,.1],'medium':[.5]*5,'high':[.8,.8,.9,.8,.9],'sensitive':[.1,.1,1,.1,.1]}.items():
  for mode,w in [('equal',[.2]*5),('sensitivity_heavy',[.1,.1,.6,.1,.1])]:
   score=sum(x*y for x,y in zip(v,w));c,r=(16,1) if score<.33 else (32,3) if score<.67 else (64,3);risk.append(dict(profile=name,weights=mode,score=round(score,4),c=c,r=r,logical_bytes=c*B+c*r*F))
 save('risk.csv',risk)
 jobs=[];conc=[]
 for z in range(48):ctx,sig=make(rng.randbytes(16),32,3);jobs.append((ctx,sig,pr(read,ctx,sig,32,3)))
 for workers in [1,4,8]:
  def work(job):a=time.perf_counter_ns();ctx,sig,p=job;assert hmac.compare_digest(p,pr(read,ctx,sig,32,3));return (time.perf_counter_ns()-a)/1e6
  start=time.perf_counter()
  with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:ts=list(ex.map(work,jobs))
  conc.append(dict(workers=workers,requests=len(jobs),throughput_per_s=round(len(jobs)/(time.perf_counter()-start),2),mean_service_ms=round(statistics.mean(ts),3),p95_service_ms=round(sorted(ts)[math.ceil(.95*len(ts))-1],3)))
 save('concurrency.csv',conc)
 cpu=next((l.split(':',1)[1].strip() for l in Path('/proc/cpuinfo').read_text().splitlines() if l.startswith('model name')),platform.processor());(P/'environment.json').write_text(json.dumps(dict(seed=SEED,python=platform.python_version(),os=platform.platform(),cpu=cpu,logical_cpus=os.cpu_count(),file_bytes=len(buf),block_bytes=B,fragment_bytes=F,partitions=S,scope='synthetic local; no actual TLS/cloud; shared host'),indent=2));print('functional tests complete',flush=True)
if __name__=='__main__':main()
