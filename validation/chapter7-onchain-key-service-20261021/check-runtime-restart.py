"""Verify persisted roots and admission chain after restarting the selected runtime."""
import datetime
import json
import os
import secrets
import sys
import time
from pathlib import Path
import httpx
import yaml
ROOT=Path(__file__).resolve().parents[3]
OUT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT/'vita-fl'),str(ROOT/'vita-fl-td/src')]
from phala.deploy import read_environment
from vita_fl_td import broker_key_experiment as broker
from vita_fl_td.phala_lifecycle import PhalaLifecycle,wait_ready
v=read_environment(ROOT/'vita-fl/.env.shared',ROOT/'vita-fl/.env.phala.anvil')
settings=json.loads((OUT/'settings.json').read_text());state=json.loads((OUT/'deployment.json').read_text())
config=broker.Config(**yaml.safe_load((OUT/'config.yaml').read_text()))
assert json.loads((OUT/'smew-run-01/result.json').read_text())['status']=='PASS'
baseline=json.loads((OUT/'smew-run-01/baseline-evidence.json').read_text())['claims']
previous=json.loads((OUT/'smew-run-01/original_restored-evidence.json').read_text())['claims']
token=json.loads((ROOT/'vita-fl/key_service/private/probe-v2.json').read_text())['VITA_BROKER_PROBE_PRIVATE_KEY']
os.environ['RATLS_ALLOWED_PLATFORM_MEASUREMENTS']=json.dumps(json.loads((OUT/'hardware-policy.json').read_text())['allowed_platform_measurements'])
a=PhalaLifecycle(v['PHALA_CLOUD_API_KEY'])
health=lambda:httpx.get(config.service_url+'/health',timeout=15,trust_env=False).raise_for_status().json()
fields=('policy','registry','serviceId','codeHash','rootMode','protocol','chainId')
def permits():
 return broker.rpc(settings,'eth_getLogs',[{'address':settings['policy'],'fromBlock':'0x0','toBlock':'latest','topics':['0x'+broker.keccak(text='ReleaseAuthorised(bytes32,address,bytes32)').hex(),None,'0x'+state['participant'][2:].rjust(64,'0')]}])
try:
 m=a.request('GET','/cvms/cvm_NKqYrlK4')
 assert m['name']=='master-thesis-contract-runtime-phala' and m['app_id']==settings['runtimeAppId']
 before=health();old_permits=permits()
 (OUT/'runtime-health-before-restart.json').write_text(json.dumps(before,indent=2)+'\n')
 a.power('cvm_NKqYrlK4','stop',timeout=600);a.power('cvm_NKqYrlK4','start',timeout=600)
 deadline=time.monotonic()+600
 while True:
  try:
   after=health();break
  except (httpx.HTTPError,ValueError):
   if time.monotonic()>deadline:raise
   time.sleep(3)
 (OUT/'runtime-health-after-restart.json').write_text(json.dumps(after,indent=2)+'\n')
 assert {k:before[k] for k in fields}=={k:after[k] for k in fields},'Service identity changed'
 assert permits()==old_permits,'Admission chain state changed'
 with httpx.Client(timeout=240,trust_env=False) as c:
  c.post(state['url']+'/restart',headers={'Authorization':'Bearer '+token}).raise_for_status()
  wait_ready(state['url'],token,previous_process=previous['process_instance_id'])
  challenge=secrets.token_hex(32)
  r=c.post(state['url']+'/observe',headers={'Authorization':'Bearer '+token},json={'challenge':challenge});r.raise_for_status();e=r.json()
 (OUT/'runtime_restart-evidence.json').write_text(json.dumps(e,indent=2)+'\n')
 claims=broker.appraise(e,challenge,config=config,state=state,image=config.original_image)
 checks={'same_service_identity':True,'same_admission_chain':True,'same_four_keys':claims['fingerprints']==baseline['fingerprints'],
 'same_sealed_bundle':claims['sealed_state_sha256']==baseline['sealed_state_sha256'],
 'old_ciphertext_decryptable':claims['prior_ciphertext_decryptable'],
 'four_key_possession':claims['key_possession_verified'],
 'fresh_worker_process':claims['process_instance_id']!=previous['process_instance_id'],
 'one_new_admission':len(permits())==len(old_permits)+1,
 'onchain_identity_matches':broker.admitted_fingerprints(settings,state['participant'],state['app_id'])==claims['fingerprints']}
 assert all(checks.values()),checks
 proof={'status':'PASS','verified_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'checks':checks,
 'admissions_before':len(old_permits),'admissions_after':len(permits()),'service_identity':{k:after[k] for k in fields}}
 (OUT/'runtime-restart-proof.json').write_text(json.dumps(proof,indent=2)+'\n')
 print(json.dumps(proof),flush=True)
finally:a.close()
