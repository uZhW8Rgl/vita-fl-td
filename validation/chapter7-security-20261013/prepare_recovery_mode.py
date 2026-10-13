"""Prepare an explicit measured evaluation gate; read-only cloud preparation."""
import base64
import copy
import json
import sys
from pathlib import Path

ROOT=Path('/home/ramon/master/Master-Thesis')
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'vita-fl'));sys.path.insert(0,str(ROOT/'vita-fl-td/src'))
from phala.deploy import read_environment,PhalaClient
from phala.build_worker_inventory import build_inventory,chunk_inventory

v=read_environment(ROOT/'vita-fl/.env.shared',ROOT/'vita-fl/.env.phala.anvil')
v.setdefault('ETH_WALLET_PRIVATE_KEY',v['W0_PRIVATE_KEY'])
v.setdefault('PKI_AGENT_ENROLLMENT_TOKEN','')
previous=ROOT/'vita-fl-td/validation/chapter7-ephemeral-20261013-preparation'
identity=json.loads((previous/'normal-preflight.json').read_text())
client=PhalaClient(v['PHALA_CLOUD_API_KEY'])
metadata=client.request('GET','/cvms/'+identity['runtime_cvm_id'])
assert metadata['app_id']==identity['runtime_app_id'] and metadata['name']=='master-thesis-contract-runtime-phala'
original=client.request('GET','/cvms/'+identity['runtime_cvm_id']+'/compose_file')
(HERE/'original-runtime-compose.json').write_text(json.dumps(original,indent=2)+'\n')
proposed=copy.deepcopy(original)
proposed['docker_compose_file']=original['docker_compose_file'].replace('EVALUATION_GATES_ENABLED: "false"','EVALUATION_GATES_ENABLED: "true"')
assert proposed['docker_compose_file']!=original['docker_compose_file']
(HERE/'recovery-gated-runtime-compose.json').write_text(json.dumps(proposed,indent=2)+'\n')
workers=json.loads((HERE/'cloud-execution-proposal.json').read_text())['workers_to_retire']
references={}
for slot,role in [(0,'inference'),(1,'training')]:
    selected=next(w for w in workers if w['worker']=='worker'+str(slot))
    reference=client.request('GET','/cvms/'+selected['primary_cvm_id']+'/compose_file')
    gate=identity['ui_origin'].replace('-8088.','-8091.')
    lines=reference['docker_compose_file'].splitlines()
    for i,line in enumerate(lines):
        if line.strip().startswith('DFL_EVALUATION_GATE_URL:'):
            lines[i]='      DFL_EVALUATION_GATE_URL: "'+gate+'"'
        if line.strip().startswith('DFL_EVALUATION_GATE_RUN_ID:'):
            lines[i]='      DFL_EVALUATION_GATE_RUN_ID: ""'
    reference['docker_compose_file']='\n'.join(lines)+'\n'
    references[role]=reference
    (HERE/('recovery-'+role+'-reference.json')).write_text(json.dumps(reference,indent=2)+'\n')
chunks=chunk_inventory(build_inventory(v,6));env={}
for key in original['allowed_envs']:
    if key=='TRAINING_WORKER_POLICY_APP_COMPOSE_B64':value=base64.b64encode(json.dumps(references['training'],separators=(',',':')).encode()).decode()
    elif key=='INFERENCE_WORKER_POLICY_APP_COMPOSE_B64':value=base64.b64encode(json.dumps(references['inference'],separators=(',',':')).encode()).decode()
    elif key in chunks:value=chunks[key]
    elif key=='DYNAMIC_WORKER_INVENTORY':value='' if any(k.startswith('DYNAMIC_WORKER_INVENTORY_') for k in original['allowed_envs']) else json.dumps(build_inventory(v,6),separators=(',',':'))
    else:
        if key not in v:raise ValueError('Missing protected environment field: '+key)
        value=v[key]
    env[key]=value
f=HERE/'recovery-runtime-env.private.json';f.touch(mode=0o600);f.write_text(json.dumps(env)+'\n')
(HERE/'recovery-runtime-identity.json').write_text(json.dumps({'cvm_id':identity['runtime_cvm_id'],
    'app_id':identity['runtime_app_id'],'name':metadata['name'],'origin':identity['ui_origin']},indent=2)+'\n')
print('Measured recovery configuration and protected environment prepared; no cloud change.')
