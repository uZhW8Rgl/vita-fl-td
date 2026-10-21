"""Prepare/resume only this campaign's dedicated probe; never manage other apps."""
import json
import os
import re
import sys
from pathlib import Path
import yaml
from eth_keys import keys
ROOT=Path(__file__).resolve().parents[3]
OUT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT/'vita-fl'),str(ROOT/'vita-fl-td/src')]
from phala.deploy import read_environment
from vita_fl_td import broker_key_experiment as broker
from vita_fl_td.phala_lifecycle import PhalaLifecycle,wait_ready
v=read_environment(ROOT/'vita-fl/.env',ROOT/'vita-fl/.env.shared',ROOT/'vita-fl/.env.phala.anvil')
settings=json.loads((OUT/'settings.json').read_text())
admin=broker.rpc(settings,'eth_call',[{'to':settings['policy'],'data':'0x'+broker.keccak(text='administrator()')[:4].hex()},'latest'])[-40:]
os.environ['KEY_POLICY_ADMIN_PRIVATE_KEY']=next(value for name,value in v.items() if re.fullmatch(r'W[0-9]+_PRIVATE_KEY',name) and keys.PrivateKey(bytes.fromhex(value.removeprefix('0x'))).public_key.to_canonical_address().hex()==admin)
os.environ['PATH']='/tmp/node-v24.18.0-linux-x64/bin:'+os.environ.get('PATH','')
config=broker.Config(**yaml.safe_load((OUT/'config.yaml').read_text()));config.validate()
token=json.loads((ROOT/'vita-fl/key_service/private/probe-v2.json').read_text())['VITA_BROKER_PROBE_PRIVATE_KEY']
a=PhalaLifecycle(v['PHALA_CLOUD_API_KEY'])
try:
 path=Path(config.state_file)
 if path.exists():
  state=json.loads(path.read_text());broker.identity(a,state)
  original=broker.document(config,settings,config.original_image,state['participant'])
  a.update(state['cvm_id'],original)
  metadata=a.request('GET',f"/cvms/{state['cvm_id']}")
  canonical=a.request('GET',f"/cvms/{state['cvm_id']}/compose_file")
  for k,value in original.items():assert canonical[k]==value
  state.update(original=original,canonical_original=canonical,original_compose_hash=metadata['compose_hash'],url=f"https://{state['app_id']}-8001.dstack-pha-{metadata['node_info']['name']}.phala.network")
  path.write_text(json.dumps(state,indent=2)+'\n')
  if not state.get('authorisation_transaction'):
   state['authorisation_transaction']=broker.authorise_v2(config,state['participant'],state['app_id'],state['original_compose_hash'],canonical)
  path.write_text(json.dumps(state,indent=2)+'\n')
  wait_ready(state['url'],token,seconds=600)
 else:state=broker.prepare(config,settings,a,token)
 print(json.dumps({k:state[k] for k in ('cvm_id','app_id','name','url','authorisation_transaction')}),flush=True)
finally:a.close()
