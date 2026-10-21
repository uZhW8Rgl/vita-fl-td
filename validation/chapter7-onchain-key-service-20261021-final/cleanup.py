"""Delete only this campaign's worker, then stop the explicitly used runtime."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
OUT = Path(__file__).resolve().parent
sys.path[:0] = [str(ROOT / 'vita-fl'), str(ROOT / 'vita-fl-td/src')]
from phala.deploy import read_environment
from vita_fl_td.broker_key_experiment import cleanup
from vita_fl_td.phala_lifecycle import PhalaLifecycle

values = read_environment(ROOT / 'vita-fl/.env.shared', ROOT / 'vita-fl/.env.phala.anvil')
api = PhalaLifecycle(values['PHALA_CLOUD_API_KEY'])
state = json.loads((OUT / 'deployment.json').read_text())
report = {}
try:
    remaining = api.request('GET', '/cvms')
    if any(item.get('app_id') == state['app_id'] for item in remaining):
        cleanup(api, state)
    report['worker_deleted'] = True
    report['worker_name'] = state['name']
    report['worker_app_id'] = state['app_id']
    runtime = api.request('GET', '/cvms/cvm_NKqYrlK4')
    assert runtime['name'] == 'master-thesis-contract-runtime-phala'
    assert runtime['app_id'] == '85d2e03f6febe0ac1b62ce93e8a903aabbd8263d'
    if runtime['status'] != 'stopped':
        api.power('cvm_NKqYrlK4', 'stop', timeout=300)
    final = api.request('GET', '/cvms')
    assert all(item.get('app_id') != state['app_id'] for item in final)
    assert next(item for item in final if item['app_id'] == runtime['app_id'])['status'] == 'stopped'
    report['runtime_stopped'] = True
    report['remaining_instances'] = [
        {key: item.get(key) for key in ('name', 'app_id', 'status')} for item in final
    ]
    assert not any(item.get('name', '').startswith('chapter7-broker-') for item in final)
    (OUT / 'cleanup.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report), flush=True)
finally:
    api.close()
