"""Enable the existing authenticated agent evaluation route before fresh runs."""
import json,sys,time,hashlib
from pathlib import Path
import httpx,yaml
ROOT=Path(__file__).resolve().parents[3];HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT/'vita-fl'),str(ROOT/'vita-fl-td/src')]
from phala.deploy import read_environment
from vita_fl_td.phala_lifecycle import PhalaLifecycle
v=read_environment(ROOT/'vita-fl/.env.shared',ROOT/'vita-fl/.env.phala.anvil')
api=PhalaLifecycle(v['PHALA_CLOUD_API_KEY'])
identity={'cvm_id':'cvm_NKqYrlK4','app_id':'85d2e03f6febe0ac1b62ce93e8a903aabbd8263d','name':'master-thesis-contract-runtime-phala'}
m=api.request('GET','/cvms/'+identity['cvm_id'])
if any(m.get(k)!=identity[k] for k in ('name','app_id')):raise ValueError('Pinned runtime identity changed')
compose=api.request('GET','/cvms/'+identity['cvm_id']+'/compose_file')
lines=compose['docker_compose_file'].splitlines();found=False
for n,line in enumerate(lines):
 if line.strip().startswith('AGENT_PORT:'):
  lines.insert(n+1,line[:len(line)-len(line.lstrip())]+'AGENT_EVALUATION_ENABLED: "true"');found=True;break
if not found:raise ValueError('Agent environment location unavailable')
compose['docker_compose_file']='\n'.join(lines)+'\n'
(HERE/'evaluation-runtime-compose.json').write_text(json.dumps(compose,indent=2)+'\n')
api.update(identity['cvm_id'],compose);api.close()
origin=json.loads((HERE/'preflight.json').read_text())['ui_origin']
with httpx.Client(timeout=30,follow_redirects=False,trust_env=False) as c:
 auth=httpx.BasicAuth(v['UI_BASIC_AUTH_USERNAME'],v['UI_BASIC_AUTH_PASSWORD'])
 deadline=time.monotonic()+900
 while time.monotonic()<deadline:
  try:
   r=c.post(origin+'/api/sessions/000000000000/evaluation/transport/valid_request',auth=auth,json={'challenge':'0'*64})
   if r.status_code==404 and r.json().get('detail')=='Unknown session':
    anchors=c.get(origin+'/api/transparency/trust-anchors',auth=auth);anchors.raise_for_status()
    (HERE/'live-trust-anchors.json').write_text(json.dumps(anchors.json(),indent=2)+'\n');break
  except (httpx.HTTPError,ValueError):pass
  time.sleep(5)
 else:raise TimeoutError('Agent probe route not ready')
record={'status':'PASS','scope':'existing opt-in authenticated agent route enabled; published images unchanged',
        'manifest_sha256':hashlib.sha256(json.dumps(compose,separators=(',',':')).encode()).hexdigest()}
(HERE/'agent-evaluation-enabled.json').write_text(json.dumps(record,indent=2)+'\n')
print(json.dumps(record),flush=True)
