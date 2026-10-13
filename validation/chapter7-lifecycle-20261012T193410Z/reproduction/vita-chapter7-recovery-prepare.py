from pathlib import Path
import sys,json,copy,base64,os,yaml
root=Path('/home/ramon/master/Master-Thesis');sys.path.insert(0,str(root/'vita-fl'))
from phala.deploy import read_environment,PhalaClient
p=Path(Path('/tmp/vita-chapter7-lifecycle-directory.txt').read_text());v=read_environment(root/'vita-fl/.env.shared',root/'vita-fl/.env.phala.anvil');v.setdefault('ETH_WALLET_PRIVATE_KEY',v['W0_PRIVATE_KEY']);v.setdefault('PKI_AGENT_ENROLLMENT_TOKEN','');c=PhalaClient(v['PHALA_CLOUD_API_KEY']);items=c.request('GET','/cvms/paginated?page=1&page_size=100')['items'];appid='d7762a5ca520f88d1c402a4d4bb817bd202f6ffc';runtime=[i for i in items if i.get('app_id')==appid];assert len(runtime)==1
id=str(runtime[0]['id']);original=c.request('GET','/cvms/'+id+'/compose_file');(p/'recovery-original-runtime-compose.json').write_text(json.dumps(original,indent=2)+'\n')
references={}
for slot,name in [(0,'inference'),(1,'training')]:
 worker=[i for i in items if i.get('name')==f'master-thesis-dfl-worker-{slot}'];assert len(worker)==1
 ref=c.request('GET','/cvms/'+str(worker[0]['id'])+'/compose_file');service=yaml.safe_load(ref['docker_compose_file']);env=service['services']['dfl-worker']['environment'];env['DFL_EVALUATION_GATE_URL']='https://'+appid+'-8091.dstack-pha-prod9.phala.network';env['DFL_EVALUATION_GATE_RUN_ID']=''
 # Preserve exact field/quote formatting of regular worker references.
 text=ref['docker_compose_file'];old_env=yaml.safe_load(text)['services']['dfl-worker']['environment'];
 lines=text.splitlines()
 for n,line in enumerate(lines):
  if line.strip().startswith('DFL_EVALUATION_GATE_URL:'):lines[n]='      DFL_EVALUATION_GATE_URL: "'+env['DFL_EVALUATION_GATE_URL']+'"'
  if line.strip().startswith('DFL_EVALUATION_GATE_RUN_ID:'):lines[n]='      DFL_EVALUATION_GATE_RUN_ID: ""'
 ref['docker_compose_file']='\n'.join(lines)+'\n';references[name]=ref;(p/f'recovery-{name}-reference.json').write_text(json.dumps(ref,indent=2)+'\n')
modified=copy.deepcopy(original);compose=yaml.safe_load(original['docker_compose_file']);control=compose['services']['control-api']['environment'];control['EVALUATION_GATES_ENABLED']='true'
# Reuse the existing, already published runtime images; only measured test configuration changes.
text=original['docker_compose_file'];lines=text.splitlines()
for n,line in enumerate(lines):
 if line.strip().startswith('EVALUATION_GATES_ENABLED:'):lines[n]=line[:len(line)-len(line.lstrip())]+'EVALUATION_GATES_ENABLED: "true"'
modified['docker_compose_file']='\n'.join(lines)+'\n'
(p/'recovery-gated-runtime-compose.json').write_text(json.dumps(modified,indent=2)+'\n')
envs={}
from phala.build_worker_inventory import build_inventory,chunk_inventory
inventory=build_inventory(v,6);chunks=chunk_inventory(inventory)
for key in original['allowed_envs']:
 if key=='TRAINING_WORKER_POLICY_APP_COMPOSE_B64':value=base64.b64encode(json.dumps(references['training'],separators=(',',':')).encode()).decode()
 elif key=='INFERENCE_WORKER_POLICY_APP_COMPOSE_B64':value=base64.b64encode(json.dumps(references['inference'],separators=(',',':')).encode()).decode()
 elif key in chunks:value=chunks[key]
 elif key=='DYNAMIC_WORKER_INVENTORY':value='' if any(k.startswith('DYNAMIC_WORKER_INVENTORY_') for k in original['allowed_envs']) else json.dumps(inventory,separators=(',',':'))
 else:
  if key not in v:raise ValueError('Missing explicitly required runtime environment NAME: '+key)
  value=v[key]
 envs[key]=value
private=p/'recovery-runtime-env.private.json';private.touch(mode=0o600);private.write_text(json.dumps(envs)+'\n')
(p/'recovery-runtime-identity.json').write_text(json.dumps({'cvm_id':id,'app_id':appid,'name':runtime[0]['name'],'purpose':'controlled fresh recovery run on the retained evaluation runtime within the eight-VM quota'},indent=2)+'\n')
print('Recovery gate configuration, regular-worker policy references and protected environment payload prepared; no cloud mutation yet.')
