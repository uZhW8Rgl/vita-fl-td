"""Wait for the suite, retire exactly two approved probes, then run recovery."""
import json,sys,time,subprocess
from pathlib import Path
ROOT=Path('/home/ramon/master/Master-Thesis');HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'vita-fl'))
from phala.deploy import read_environment,PhalaClient,Cvm
result=HERE/'workload-substitution-smew-configured/result.json'
deadline=time.monotonic()+2400
while not result.exists():
    if time.monotonic()>deadline:raise TimeoutError('Workload campaign has not published its terminal report; no cleanup or recovery initiated')
    time.sleep(5)
r=json.loads(result.read_text())
print('Workload suite terminal',r['status'],'checks',len(r['checks']),flush=True)
if r['status']!='PASS':raise RuntimeError('Retained non-successful workload suite requires review before cleanup')
v=read_environment(ROOT/'vita-fl/.env.shared',ROOT/'vita-fl/.env.phala.anvil')
api=PhalaClient(v['PHALA_CLOUD_API_KEY']);apps=json.loads((HERE/'probe-applications.json').read_text())
owned=[]
for p in apps.values():
    m=api.request('GET','/cvms/'+p['cvm_id'])
    assert m['name']==p['name'] and m['app_id']==p['app_id'] and p['name'].startswith('chapter7-ephemeral-')
    assert m.get('in_progress') is not True
    owned.append(Cvm(p['cvm_id'],p['name'],p['app_id']))
api.delete(owned,timeout=300)
(HERE/'probe-cleanup.json').write_text(json.dumps({'approved_owned_cvms':[c.identifier for c in owned],'confirmed_deleted':True},indent=2)+'\n')
print('Two owned probes removed; central apps retained. Starting approved SMEW recovery.',flush=True)
raise SystemExit(subprocess.run([sys.executable,str(HERE/'run_campaign.py'),'recovery'],cwd=ROOT).returncode)
