"""Prepare a fresh normal condition using current live references, no mutation."""
import json,sys,base64,subprocess,hashlib
from pathlib import Path
import yaml
ROOT=Path(__file__).resolve().parents[3];HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT/'vita-fl'),str(ROOT/'vita-fl-td/src')]
from phala.deploy import read_environment
from vita_fl_td.config import load_config
from vita_fl_td.cli import main
v=read_environment(ROOT/'vita-fl/.env.shared',ROOT/'vita-fl/.env.phala.anvil')
origin=json.loads((HERE/'preflight.json').read_text())['ui_origin']
anchors=json.loads((HERE/'live-trust-anchors.json').read_text())
policy=json.loads((ROOT/'vita-fl-td/validation/chapter7-security-20261013/audit-policy.json').read_text())
policy.update(anchors);policy['scitt_url']=origin.replace('-8088.','-8000s.')
policy['scitt_service_url']=anchors.get('service_url',policy.get('scitt_service_url'))
policy.pop('service_url',None)
policy['expected_runtime_rpc_url']=origin.replace('-8088.','-8545.')
policy['allowed_platform_measurements']=json.loads(v['RATLS_ALLOWED_PLATFORM_MEASUREMENTS'])
pub=base64.urlsafe_b64decode(v['SELLO_TOKEN_ISSUER_PUBLIC_KEY']+'='*(-len(v['SELLO_TOKEN_ISSUER_PUBLIC_KEY'])%4))
assert len(pub)==32;policy['token_issuer_public_key']=pub.hex()
(HERE/'audit-policy.json').write_text(json.dumps(policy,indent=2)+'\n')
old=ROOT/'vita-fl-td/validation/chapter7-ephemeral-20261013-preparation/normal-config.yaml'
cfg=yaml.safe_load(old.read_text());cfg.update(control_url=origin.replace('-8088.','-8091.'),rpc_url=policy['expected_runtime_rpc_url'],reset=True)
cfg['training'].update(worker_count=6,rounds=5,epoch=1,client_limit=5,model_submission_deadline_ms=45000)
cfg['context']={'environment':'fresh-phala-live-followup','key_lifecycle':'ephemeral-workload-v1','purpose':'positive baseline before genuine transport and outage conditions','agent_evaluation_enabled':True,'images':json.loads((HERE/'preflight.json').read_text())['images'],'trusted_log_keyset_sha256':anchors['scitt_keys_sha256']}
command=cfg['inference']['command'];command[0]='/tmp/vita-fl-chapter7-followup-env/bin/python'
for flag,val in (('--agent-url',origin),('--scitt-url',policy['scitt_url']),('--audit-policy',str(HERE/'audit-policy.json'))):command[command.index(flag)+1]=val
cfg['inference']['expected_image_digest']='sha256:af7edbbbdd890fce60ac7a2abbf8e205671665903945d4483ccc94ed78f31c5f'
(HERE/'normal-config.yaml').write_text(yaml.safe_dump(cfg,sort_keys=False))
# The ordinary TD renderer supplies the same result contract to SMA and SMEW.
main(['render','--config',str(HERE/'normal-config.yaml'),'--output',str(HERE/'normal-campaign'),'--prometheus',origin+'/grafana/api/datasources/proxy/uid/Prometheus'])
print('Fresh six-worker normal campaign configured; source policy pinned before execution.')
