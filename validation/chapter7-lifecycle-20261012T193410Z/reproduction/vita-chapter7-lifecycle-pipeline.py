from pathlib import Path
import sys,time,json,subprocess
root=Path('/home/ramon/master/Master-Thesis');p=Path(Path('/tmp/vita-chapter7-lifecycle-directory.txt').read_text().strip());deadline=time.monotonic()+1500
while not (p/'gated-ready-runtime-status.json').exists():
 if time.monotonic()>deadline:raise TimeoutError('SMA Prometheus runtime readiness')
 time.sleep(5)
print('Runtime ready: key and workload hardware campaigns begin sequentially.',flush=True)
for scenario,campaign,group,count in [('key-continuity','key-continuity-transport-campaign','key-continuity-ready-smew',7),('workload-substitution','workload-substitution-final-campaign','workload-substitution-final-smew',5)]:
 code=subprocess.call(['/tmp/vita-fl-ci-quality312/bin/python','/tmp/vita-chapter7-smew-lifecycle-run.py',str(p/campaign/'campaign.yaml'),group])
 f=p/group/'result.json'
 if not f.exists():raise RuntimeError('No result for '+scenario)
 d=json.loads(f.read_text());decisions=[c for c in d['checks']if c['name'].endswith(':expected_decision')]
 if len(decisions)!=count or d['status']not in {'PASS','FAIL'}:raise RuntimeError('Incomplete hardware '+scenario+'; preserve apps and inspect evidence')
 print(scenario,d['status'],count,'genuine cases completed',flush=True)
print('All key and substitution cases completed; probe apps can be retired.',flush=True)
