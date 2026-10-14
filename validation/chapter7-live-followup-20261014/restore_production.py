"""SMA setup: restore original measured production references, start a fresh run."""
import json,sys,time
from pathlib import Path
import httpx
from eth_utils import keccak
ROOT=Path(__file__).resolve().parents[3];HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT/'vita-fl'),str(ROOT/'vita-fl-td/src')]
from phala.deploy import read_environment
from vita_fl_td.phala_lifecycle import PhalaLifecycle
v=read_environment(ROOT/'vita-fl/.env.shared',ROOT/'vita-fl/.env.phala.anvil')
identity={'cvm_id':'cvm_NKqYrlK4','app_id':'85d2e03f6febe0ac1b62ce93e8a903aabbd8263d','name':'master-thesis-contract-runtime-phala'}
origin=json.loads((HERE/'preflight.json').read_text())['ui_origin']
compose=json.loads((HERE/'evaluation-runtime-compose.json').read_text())
values=json.loads((ROOT/'vita-fl-td/validation/chapter7-security-20261013/recovery-runtime-env.private.json').read_text())
environment={key:values[key] for key in compose['allowed_envs']}
api=PhalaLifecycle(v['PHALA_CLOUD_API_KEY'])
try:
    # Confirm completed native suite outcomes before removing their workers.
    for name in ['native-transport','native-fault']:
        report=json.loads((HERE/(name+'-smew')/'summary.json').read_text())
        if report['status'] not in {'PASS','FAIL','ERROR'}:raise ValueError('Native experiment still active')
    with httpx.Client(timeout=60,trust_env=False) as client:
        r=client.get(origin.replace('-8088.','-8091.')+'/api/phala/workers',headers={'Authorization':'Bearer '+v['CONTROL_ADMIN_TOKEN']});r.raise_for_status()
        workers=r.json()['workers'];(HERE/'retired-native-workers.json').write_text(json.dumps(workers,indent=2)+'\n')
    for worker in workers:
        identifier=worker['primary_cvm_id'];m=api.request('GET','/cvms/'+identifier)
        if m['app_id']!=worker['app_id'].removeprefix('app_'):raise ValueError('Native worker identity changed')
        api.request('DELETE','/cvms/'+identifier);time.sleep(1)
    api.update_with_environment(identity,compose,environment)
    api.wait_idle(identity['cvm_id'],expected='running',timeout=900)
finally:api.close()
with httpx.Client(timeout=30,trust_env=False) as client:
    auth=(v['UI_BASIC_AUTH_USERNAME'],v['UI_BASIC_AUTH_PASSWORD']);headers={'Authorization':'Bearer '+v['CONTROL_ADMIN_TOKEN']}
    deadline=time.monotonic()+1800;initialized=False
    while time.monotonic()<deadline:
        try:
            control=client.get(origin.replace('-8088.','-8091.')+'/api/control/status',headers=headers);control.raise_for_status()
            state=control.json()['runtime']
            if not initialized and not state.get('contract_running'):
                response=client.post(origin.replace('-8088.','-8091.')+'/api/control/contracts/initialize',headers=headers,json={},timeout=600)
                response.raise_for_status();initialized=True;continue
            if state.get('contract_initialized'):
                r=client.post(origin.replace('-8088.','-8545.'),json={'jsonrpc':'2.0','id':1,'method':'eth_call',
                    'params':[{'to':'0x5fbdb2315678afecb367f032d93f642f64180aa3','data':'0x'+keccak(text='expectedWorkerImageDigest()')[:4].hex()},'latest']})
                if r.json().get('result')=='0xaf7edbbbdd890fce60ac7a2abbf8e205671665903945d4483ccc94ed78f31c5f':break
        except (httpx.HTTPError,ValueError):pass
        time.sleep(5)
    else:raise TimeoutError('Restored production initialization not ready')
    r=client.get(origin+'/api/transparency/trust-anchors',auth=auth);r.raise_for_status();anchors=r.json()
policy=json.loads((HERE/'audit-policy.json').read_text());policy.update(anchors);policy.pop('service_url',None)
(HERE/'repeat-audit-policy.json').write_text(json.dumps(policy,indent=2)+'\n')
(HERE/'production-restored.json').write_text(json.dumps({'ready':True,'worker_image_digest':'af7edbbbdd890fce60ac7a2abbf8e205671665903945d4483ccc94ed78f31c5f','native_test_workers_removed':len(workers)},indent=2)+'\n')
print('Production references restored; new ledger and audit references ready.',flush=True)
