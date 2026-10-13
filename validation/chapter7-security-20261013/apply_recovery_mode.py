"""Apply the approved recovery gate to the retained, empty evaluation runtime."""
import json
import sys
import time
from pathlib import Path
import httpx

ROOT=Path('/home/ramon/master/Master-Thesis');HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'vita-fl'));sys.path.insert(0,str(ROOT/'vita-fl-td/src'))
from phala.deploy import read_environment
from vita_fl_td.phala_lifecycle import PhalaLifecycle
v=read_environment(ROOT/'vita-fl/.env.shared',ROOT/'vita-fl/.env.phala.anvil')
identity=json.loads((HERE/'recovery-runtime-identity.json').read_text())
origin=identity['origin'].replace('-8088.','-8091.')
with httpx.Client(timeout=60,headers={'Authorization':'Bearer '+v['CONTROL_ADMIN_TOKEN']}) as c:
    r=c.get(origin+'/api/control/status');r.raise_for_status();state=r.json()['runtime']
    assert state['training_phase']=='setup' and state['phala_workers']['deployed_worker_count']==0
api=PhalaLifecycle(v['PHALA_CLOUD_API_KEY'])
try:
    api.update_with_environment(identity,json.loads((HERE/'recovery-gated-runtime-compose.json').read_text()),
                                json.loads((HERE/'recovery-runtime-env.private.json').read_text()))
    print('Approved measured recovery gate applied; central app identity retained.',flush=True)
    api.wait_idle(identity['cvm_id'],expected='running',timeout=900)
finally:api.close()
with httpx.Client(timeout=30,headers={'Authorization':'Bearer '+v['CONTROL_ADMIN_TOKEN']}) as c:
    deadline=time.monotonic()+900
    while time.monotonic()<deadline:
        try:
            r=c.get(origin+'/api/control/status')
            if r.status_code==200:
                state=r.json()['runtime']
                if state['training_phase']=='setup' and state['phala_workers']['deployed_worker_count']==0:
                    (HERE/'recovery-runtime-ready.json').write_text(json.dumps(state,indent=2)+'\n')
                    print('Fresh recovery runtime ready, no workers.',flush=True);break
        except (httpx.HTTPError,ValueError):pass
        time.sleep(5)
    else:raise TimeoutError('Recovery runtime readiness not confirmed')
