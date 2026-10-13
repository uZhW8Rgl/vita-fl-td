"""Reset the archived completed test run and create explicitly owned probe apps.

Run only after explicit approval for worker deletion, chain/IPFS reset and the
dedicated test lifecycle. The Control API refuses deletion from completed phase.
"""
import json
import secrets
import sys
import time
from pathlib import Path

import httpx
from eth_abi import encode, decode
from eth_utils import keccak

ROOT=Path('/home/ramon/master/Master-Thesis')
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'vita-fl'));sys.path.insert(0,str(ROOT/'vita-fl-td/src'))
from phala.deploy import read_environment
from vita_fl_td.phala_lifecycle import PhalaLifecycle, manifest

v=read_environment(ROOT/'vita-fl/.env.shared',ROOT/'vita-fl/.env.phala.anvil')
positive=ROOT/'vita-fl-td/validation/chapter7-ephemeral-20261013-preparation'
assert json.loads((positive/'normal-smew/result.json').read_text())['status']=='PASS'
assert (HERE/'positive-training-archive/training-policy.json').is_file()
assert json.loads((HERE/'admission-replay-chain-log-result/result.json').read_text())['status']=='PASS'
origin=json.loads((positive/'normal-preflight.json').read_text())['ui_origin'].replace('-8088.','-8091.')
with httpx.Client(timeout=600,headers={'Authorization':'Bearer '+v['CONTROL_ADMIN_TOKEN']},trust_env=False) as c:
    r=c.get(origin+'/api/control/status');r.raise_for_status();state=r.json()['runtime']
    assert state['training_phase']=='completed' and state['phala_workers']['deployed_worker_count']==6
    (HERE/'retired-positive-workers.json').write_text(json.dumps(state['phala_workers'],indent=2)+'\n')
    r=c.post(origin+'/api/training/reset',json={});r.raise_for_status()
    print('Archived completed evaluation reset; workers retired, demo chain/IPFS reinitialized.',flush=True)

images=json.loads((HERE/'probe-image-pins.json').read_text())
api=PhalaLifecycle(v['PHALA_CLOUD_API_KEY'])
token=secrets.token_hex(32)
secret=HERE/'probe-token.private.json';secret.touch(mode=0o600)
secret.write_text(json.dumps({'VITA_EVALUATION_PROBE_TOKEN':token})+'\n')
apps={}
try:
    for label in ['baseline','new-application']:
        name='chapter7-ephemeral-'+label+'-'+secrets.token_hex(3)
        identifier,app=api.create(name,manifest(images['approved-a'],ephemeral=True),{'PRIVATE_KEY':token})
        metadata=api.request('GET','/cvms/'+identifier)
        gateway=metadata.get('gateway',{}).get('base_domain')
        if not gateway:
            for _ in range(30):
                time.sleep(2);metadata=api.request('GET','/cvms/'+identifier)
                gateway=metadata.get('gateway',{}).get('base_domain')
                if gateway:break
        if not gateway or not gateway.endswith('.phala.network'):raise RuntimeError('Managed probe gateway not available')
        apps[label]={'name':name,'cvm_id':str(metadata['id']),'app_id':app,'origin':'https://'+app+'-8001.'+gateway,'images':images}
        (HERE/'probe-applications.json').write_text(json.dumps(apps,indent=2)+'\n')
        print(label,apps[label]['cvm_id'],app,flush=True)
finally:api.close()

import subprocess
subprocess.run([sys.executable,str(HERE/'create_policy.py')],check=True)
