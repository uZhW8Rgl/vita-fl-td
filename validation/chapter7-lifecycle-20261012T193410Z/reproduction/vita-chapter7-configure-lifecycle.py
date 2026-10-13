from pathlib import Path
import json,sys,os,time,hashlib
import httpx,yaml
from eth_utils import keccak
from eth_abi import encode,decode
root=Path('/home/ramon/master/Master-Thesis');sys.path.insert(0,str(root/'vita-fl'));sys.path.insert(0,str(root/'vita-fl-td/src'))
from phala.deploy import read_environment
from vita_fl_td.phala_lifecycle import PhalaLifecycle,manifest,wait_ready
from vita_fl_td.evaluation_render import render
p=Path(Path('/tmp/vita-chapter7-lifecycle-directory.txt').read_text());v=read_environment(root/'vita-fl/.env.shared',root/'vita-fl/.env.phala.anvil');images=json.loads((p/'probe-image-pins.json').read_text());apps=json.loads((p/'probe-applications.json').read_text());token=json.loads((p/'probe-token.private.json').read_text())['VITA_EVALUATION_PROBE_TOKEN'];api=PhalaLifecycle(v['PHALA_CLOUD_API_KEY'])
try:
 for name,item in apps.items():
  d=api.request('GET','/cvms/'+item['cvm_id']);domain=d['gateway']['base_domain'];assert domain.endswith('.phala.network');item['cvm_id']=str(d['id']);item['origin']='https://'+item['app_id']+'-8001.'+domain
  (p/'probe-applications.json').write_text(json.dumps(apps,indent=2)+'\n')
  print(name,'actual gateway',item['origin'],flush=True)
  previous=wait_ready(item['origin'],token)['process_instance_id'];changed=api.update(item['cvm_id'],manifest(images['approved-a']));wait_ready(item['origin'],token,previous_process=previous if changed else None)
  print(name,'canonical configuration ready',flush=True)
finally:api.close()
r=json.loads((p/'policy-registry.json').read_text())
with httpx.Client(timeout=30) as c:
 def rpc(method,params):
  data=c.post(r['rpc_url'],json={'jsonrpc':'2.0','id':1,'method':method,'params':params}).json()
  if 'error' in data:raise RuntimeError(data['error']['message'])
  return data['result']
 def call(sig,types,vals,out):
  data='0x'+(keccak(text=sig)[:4]+encode(types,vals)).hex();return decode(out,bytes.fromhex(rpc('eth_call',[{'to':r['registry'],'data':data},'latest'])[2:]))
 def send(sig,types,vals):
  tx=rpc('eth_sendTransaction',[{'from':r['owner'],'to':r['registry'],'data':'0x'+(keccak(text=sig)[:4]+encode(types,vals)).hex(),'gas':hex(20000000)}]);deadline=time.monotonic()+30
  while time.monotonic()<deadline:
   receipt=rpc('eth_getTransactionReceipt',[tx])
   if receipt is not None:assert receipt['status']=='0x1';return
   time.sleep(.1)
  raise TimeoutError('policy transaction')
 roles={}
 for label in ['approved-a','approved-b']:
  m=json.dumps(manifest(images[label]),separators=(',',':')).encode();role=call('workerPolicyHash(bytes)',['bytes'],[m],['bytes32'])[0];roles[label]='0x'+role.hex();send('setWorkerPolicyHashAllowed(bytes32,bool)',['bytes32','bool'],[role,True])
 send('setExpectedWorkerImageDigest(bytes32)',['bytes32'],[bytes.fromhex(images['approved-a'].split('sha256:')[1])])
(p/'approved-probe-policy.json').write_text(json.dumps({'images':images,'approved_roles':roles,'registry':r,'boundary':'production DeviceRegistry policy calls on isolated local Anvil against genuine Phala quotes; no full enrollment claimed'},indent=2)+'\n')
(p/'baseline-lifecycle.json').write_text(json.dumps(apps['baseline'],indent=2)+'\n')
policy={'allowed_platform_measurements':json.loads(v['RATLS_ALLOWED_PLATFORM_MEASUREMENTS']),'quote_timeout_seconds':30};(p/'hardware-policy.json').write_text(json.dumps(policy,indent=2)+'\n')
python=str(root/'vita-fl-td/.venv/bin/python');common={'vita_repo':str(root/'vita-fl'),'policy_file':str(p/'hardware-policy.json'),'probe_token_env':'VITA_EVALUATION_PROBE_TOKEN','probe_url':apps['baseline']['origin']+'/v1/evaluation/key','expected_app_id':apps['baseline']['app_id'],'rpc_url':r['rpc_url'],'gm_storage':r['registry'],'registry':r['registry'],'registry_owner':r['owner'],'policy_registry_only':True,'expected_chain_id':r['chain_id'],'lifecycle_file':str(p/'baseline-lifecycle.json'),'work_directory':str(p/'adapter-private'),'lifecycle_timeout_seconds':600}
from vita_fl_td.evaluation_suite import CATALOG
for scenario in ['key-continuity','workload-substitution']:
 cases={}
 for name in CATALOG[scenario]:
  item=json.loads(json.dumps(common));variant='approved-b' if name=='approved_image' else 'unapproved' if name in {'unapproved_image','different_image'} else 'approved-a';item['variant_image_digest']=images[variant]
  if name not in {'baseline','approved_workload'}:
   item['prepare_command']=[python,'-m','vita_fl_td.phala_lifecycle','prepare'];item['restore_command']=[python,'-m','vita_fl_td.phala_lifecycle','restore']
  if name=='new_application':item['probe_url']=apps['new-application']['origin']+'/v1/evaluation/key';item['expected_app_id']=apps['new-application']['app_id']
  cases[name]=item
 cfg={'schema_version':1,'scenario':scenario,'probe_command':[python,'-m','vita_fl_td.hardware_probe'],'timeout_seconds':7200,'case_timeout_seconds':1800,'cleanup_command':[python,'-m','vita_fl_td.phala_lifecycle','restore'],'cases':cases,'require_restart_markers':scenario=='key-continuity','continue_on_failure':True,'context':{'environment':'real-phala-dedicated-key-probe','hardware_appraisal':'genuine-Intel-TDX-quotes','registry_scope':'unmodified production DeviceRegistry on isolated local Anvil; no full enrollment claimed','probe_image_pins':images,'source_diff_sha256':hashlib.sha256(__import__('subprocess').check_output(['git','diff'],cwd=root/'vita-fl-td')).hexdigest()}}
 if scenario=='key-continuity':cfg['expected_outcomes']={'process_restart':'SAME_KEY','cvm_restart':'SAME_KEY','approved_image':'SAME_KEY'}
 f=p/(scenario+'-config.yaml');f.write_text(yaml.safe_dump(cfg,sort_keys=False));render('suite',f,p/(scenario+'-campaign'),'https://d7762a5ca520f88d1c402a4d4bb817bd202f6ffc-8088.dstack-pha-prod9.phala.network/grafana/api/datasources/proxy/uid/Prometheus',repetitions=1)
print('Real key continuity and workload substitution campaigns configured without placeholders.',flush=True)
