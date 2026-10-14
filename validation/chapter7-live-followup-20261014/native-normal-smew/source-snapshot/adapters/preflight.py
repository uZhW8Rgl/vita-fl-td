"""Pin public deployment state and fresh trust references before live cases."""
import json,sys,time
from pathlib import Path
from datetime import datetime,timezone
import httpx,yaml
ROOT=Path(__file__).resolve().parents[3];HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT/'vita-fl'),str(ROOT/'vita-fl-td/src')]
from phala.deploy import read_environment
from vita_fl_td.phala_lifecycle import PhalaLifecycle
v=read_environment(ROOT/'vita-fl/.env.shared',ROOT/'vita-fl/.env.phala.anvil')
api=PhalaLifecycle(v['PHALA_CLOUD_API_KEY'])
m=api.request('GET','/cvms/cvm_NKqYrlK4')
if m.get('app_id')!='85d2e03f6febe0ac1b62ce93e8a903aabbd8263d':raise ValueError('Runtime identity changed')
origin='https://'+m['app_id']+'-8088.'+m['gateway']['base_domain']
compose=api.request('GET','/cvms/cvm_NKqYrlK4/compose_file');api.close()
(HERE/'original-runtime-compose.json').write_text(json.dumps(compose,indent=2)+'\n')
images={k:x.get('image') for k,x in yaml.safe_load(compose['docker_compose_file'])['services'].items()}
report={'captured_at':datetime.now(timezone.utc).isoformat(),'ui_origin':origin,'images':images}
with httpx.Client(timeout=30,follow_redirects=False,trust_env=False) as client:
 deadline=time.monotonic()+900
 while time.monotonic()<deadline:
  try:
   r=client.get(origin.replace('-8088.','-8091.')+'/api/control/status',headers={'Authorization':'Bearer '+v['CONTROL_ADMIN_TOKEN']})
   if r.status_code==200:
    d=r.json()
    if d['runtime'].get('contract_initialized'):
     (HERE/'runtime-status.json').write_text(json.dumps(d,indent=2)+'\n');break
  except (httpx.HTTPError,ValueError):pass
  time.sleep(5)
 else:raise TimeoutError('Runtime application not ready')
 auth=httpx.BasicAuth(v['UI_BASIC_AUTH_USERNAME'],v['UI_BASIC_AUTH_PASSWORD'])
 anchors=client.get(origin+'/api/transparency/trust-anchors',auth=auth);anchors.raise_for_status()
 (HERE/'pre-run-trust-anchors.json').write_text(json.dumps(anchors.json(),indent=2)+'\n')
 probe=client.post(origin+'/api/sessions/000000000000/evaluation/transport/valid_request',auth=auth,json={'challenge':'0'*64})
 report['agent_transport_route']={'http_status':probe.status_code,'detail':probe.json().get('detail')}
 report['runtime_summary']={k:d['runtime'].get(k) for k in ('training_phase','contract_admission_ready','completed_round_count','current_round')}
 report['worker_count']=d['runtime'].get('phala_workers',{}).get('deployed_worker_count')
 report['configured_worker_image']=d['runtime'].get('phala_workers',{}).get('worker_image')
(HERE/'preflight.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(report),flush=True)
