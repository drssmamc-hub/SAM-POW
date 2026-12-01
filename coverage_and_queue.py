"""Supplementary coverage and explicitly modeled storage contention, not cloud measurements."""
from validate import *
import heapq
rng=random.Random(SEED+1); rows=[]
for q in [.95]:
 for kind in ['uniform-fixed','contiguous','partition']:
  for mode in ['uniform','balanced','hotspot']:
   for c,r in [(16,0),(16,3),(64,0)]:
    t=200;win=0
    for _ in range(t):
     known=mask(rng,kind,q);win+=covers(select(rng.randbytes(32),c,r,mode),known)
    rows.append(row(win,t,q=q,knowledge=kind,mode=mode,c=c,r=r))
# Extra risk policy coverage, fixed profiles at q=0.90 and 0.95, balanced selection.
for q in [.90,.95]:
 for kind in ['uniform-fixed','contiguous','partition']:
  for c,r in [(16,1),(32,3),(64,3)]:
   t=100;win=0
   for _ in range(t):
    known=mask(rng,kind,q);win+=covers(select(rng.randbytes(32),c,r,'balanced'),known)
   rows.append(row(win,t,q=q,knowledge=kind,mode='balanced',c=c,r=r))
save('coverage.csv',rows)
# Scenario assumptions: all 48 arrive t=0; one serialized virtual storage resource;
# each request occupies a worker until reads and modeled CPU service complete.
# CPU service parameter from observed in-memory mean verify time for c=32,r=3.
with open(P/'timing.csv') as f:cpu=float(next(x for x in csv.DictReader(f) if x['c']=='32' and x['r']=='3')['verify_ms'])
queue=[]
for access in [.05,.5]:
 for granularity in ['fragment_bytes','whole_blocks']:
  c,r=32,3;num=c*(1+r);vol=c*B+c*r*(F if granularity=='fragment_bytes' else B);io=num*access+1000*vol/(500*1024*1024)
  for w in [1,4,8]:
   worker=[0.0]*w;heapq.heapify(worker);free=0.;ends=[]
   for _ in range(48):
    a=heapq.heappop(worker);free=max(free,a)+io;end=free+cpu;heapq.heappush(worker,end);ends.append(end)
   queue.append(dict(access_ms=access,granularity=granularity,workers=w,requests=48,modeled_io_service_ms=round(io,3),mean_completion_ms=round(statistics.mean(ends),3),p95_completion_ms=round(sorted(ends)[math.ceil(.95*48)-1],3),throughput_per_s=round(48000/max(ends),2)))
save('queue_model.csv',queue)
print('coverage and queue completed',len(rows))
