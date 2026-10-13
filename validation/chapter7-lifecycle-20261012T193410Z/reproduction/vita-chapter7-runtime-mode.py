from pathlib import Path
import os,sys,json,time
root=Path('/home/ramon/master/Master-Thesis');sys.path.insert(0,str(root/'vita-fl'));sys.path.insert(0,str(root/'vita-fl-td/src'))
from phala.deploy import read_environment
from vita_fl_td.phala_lifecycle import PhalaLifecycle
import httpx
p=Path(Path('/tmp/vita-chapter7-lifecycle-directory.txt').read_text().strip());v=read_environment(root/'vita-fl/.env.shared',root/'vita-fl/.env.phala.anvil');identity=json.loads((p/'recovery-runtime-identity.json').read_text());api=PhalaLifecycle(v['PHALA_CLOUD_API_KEY']);mode=sys.argv[1];assert mode in {'gated','original'}
origin='https://'+identity['app_id']+'-8091.dstack-pha-prod9.phala.network'
with httpx.Client(timeout=600,headers={'Authorization':'Bearer '+v['CONTROL_ADMIN_TOKEN']},trust_env=False,follow_redirects=False) as c:
 r=c.get(origin+'/api/control/status');r.raise_for_status();state=r.json()['runtime'];(p/f'{mode}-before-runtime-status.json').write_text(json.dumps(state,indent=2)+'\n')
 print('Reset existing evaluation training before mode update:',mode,flush=True)
 r=c.post(origin+'/api/training/reset',json={});print('Reset HTTP',r.status_code,flush=True);r.raise_for_status()
compose=json.loads((p/('recovery-gated-runtime-compose.json' if mode=='gated' else 'recovery-original-runtime-compose.json')).read_text());env=json.loads((p/('recovery-runtime-env.private.json' if mode=='gated' else 'recovery-original-env.private.json')).read_text());api.update_with_environment(identity,compose,env);print('Encrypted runtime mode update committed:',mode,flush=True);api.wait_idle(identity['cvm_id'],expected='running',timeout=600);api.close()
with httpx.Client(timeout=25,headers={'Authorization':'Bearer '+v['CONTROL_ADMIN_TOKEN']},trust_env=False) as c:
 deadline=time.monotonic()+900
 while time.monotonic()<deadline:
  try:
   r=c.get(origin+'/api/control/status')
   if r.status_code==200:
    state=r.json()['runtime']
    if state.get('training_phase')=='setup' and state.get('contract_initialized'):
     (p/f'{mode}-ready-runtime-status.json').write_text(json.dumps(state,indent=2)+'\n');print('Fresh runtime ready',mode,flush=True);break
  except (httpx.HTTPError,ValueError):pass
  time.sleep(5)
 else:raise TimeoutError('Updated runtime readiness unconfirmed')
