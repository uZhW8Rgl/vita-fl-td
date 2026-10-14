"""SMA setup: apply pinned native fixture only after all contract roles are gone."""
import base64,json,sys,time
from pathlib import Path
import httpx
ROOT=Path(__file__).resolve().parents[3];HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT/'vita-fl'),str(ROOT/'vita-fl-td/src')]
from phala.deploy import read_environment
from vita_fl_td.phala_lifecycle import PhalaLifecycle
v=read_environment(ROOT/'vita-fl/.env.shared',ROOT/'vita-fl/.env.phala.anvil')
compose=json.loads((HERE/'native-runtime-compose.json').read_text());pins=json.loads((HERE/'native-image-pins.json').read_text())
old='ghcr.io/uzhw8rgl/master-thesis-dfl-worker@sha256:af7edbbbdd890fce60ac7a2abbf8e205671665903945d4483ccc94ed78f31c5f'
prior=ROOT/'vita-fl-td/validation/chapter7-security-20261013/recovery-runtime-env.private.json'
values=json.loads(prior.read_text())
environment={}
for key in compose['allowed_envs']:
    if key in {'TRAINING_WORKER_POLICY_APP_COMPOSE_B64','INFERENCE_WORKER_POLICY_APP_COMPOSE_B64'}:
        raw=base64.b64decode(values[key]).decode();assert old in raw
        raw=raw.replace(old,pins['worker']); environment[key]=base64.b64encode(raw.encode()).decode()
        (HERE/('native-'+key.lower()+'-reference.json')).write_text(raw+'\n')
    elif key in values:environment[key]=values[key]
    elif key in v:environment[key]=v[key]
    else:raise ValueError('Missing protected environment field: '+key)
identity={'cvm_id':'cvm_NKqYrlK4','app_id':'85d2e03f6febe0ac1b62ce93e8a903aabbd8263d','name':'master-thesis-contract-runtime-phala'}
api=PhalaLifecycle(v['PHALA_CLOUD_API_KEY'])
try:
    for directory in HERE.glob('live-contract-smew*'):
        for p in directory.glob('results/*/created-applications.json'):
            if any(not r.get('deleted') for r in json.loads(p.read_text())):raise ValueError('Contract fixture cleanup not confirmed')
    current=api.request('GET','/cvms/'+identity['cvm_id']+'/compose_file')
    if current['docker_compose_file']!=compose['docker_compose_file']:
        api.update_with_environment(identity,compose,environment)
    api.wait_idle(identity['cvm_id'],expected='running',timeout=900)
finally:api.close()
origin=json.loads((HERE/'preflight.json').read_text())['ui_origin']
with httpx.Client(timeout=30,trust_env=False,follow_redirects=False) as client:
    deadline=time.monotonic()+900
    while time.monotonic()<deadline:
        try:
            r=client.get(origin+'/api/transparency/trust-anchors',auth=(v['UI_BASIC_AUTH_USERNAME'],v['UI_BASIC_AUTH_PASSWORD']))
            r.raise_for_status();anchors=r.json()
            control=client.get(origin.replace('-8088.','-8091.')+'/api/control/status',headers={'Authorization':'Bearer '+v['CONTROL_ADMIN_TOKEN']})
            control.raise_for_status()
            state=control.json()['runtime']
            probe=client.post(origin+'/api/sessions/evaluation-network/none',auth=(v['UI_BASIC_AUTH_USERNAME'],v['UI_BASIC_AUTH_PASSWORD']),json={'challenge':'0'*64})
            if probe.status_code==200:
                if not state.get('contract_initialized'):
                    initialized=client.post(origin.replace('-8088.','-8091.')+'/api/control/contracts/initialize',headers={'Authorization':'Bearer '+v['CONTROL_ADMIN_TOKEN']},json={},timeout=600)
                    initialized.raise_for_status();continue
                from eth_utils import keccak
                rpc=client.post(origin.replace('-8088.','-8545.'),json={'jsonrpc':'2.0','id':1,'method':'eth_call',
                    'params':[{'to':'0x5fbdb2315678afecb367f032d93f642f64180aa3','data':'0x'+keccak(text='expectedWorkerImageDigest()')[:4].hex()},'latest']})
                if rpc.json().get('result')=='0x'+pins['worker'].split('@sha256:')[1]:break
        except (httpx.HTTPError,ValueError):pass
        time.sleep(5)
    else:raise TimeoutError('Native fixture runtime not ready')
policy=json.loads((HERE/'audit-policy.json').read_text());policy.update(anchors);policy.pop('service_url',None)
(HERE/'native-trust-anchors.json').write_text(json.dumps(anchors,indent=2)+'\n')
(HERE/'native-audit-policy.json').write_text(json.dumps(policy,indent=2)+'\n')
print('Pinned native fixture and fresh audit references ready.',flush=True)
