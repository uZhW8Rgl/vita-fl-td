"""Delete the recorded final workers and stop, preserving, both central apps."""
import hashlib
import json
import sys
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(ROOT / 'vita-fl'), str(ROOT / 'vita-fl-td/src')]
from phala.deploy import PhalaClient, read_environment
from vita_fl_td.phala_lifecycle import PhalaLifecycle

# Verify retained original results and the public package before deleting anything.
pins = json.loads((HERE / 'suite-live-manifest.json').read_text())['files']
with zipfile.ZipFile(HERE / 'suite-live-reproduction.zip') as archive:
    for path, expected in pins.items():
        if hashlib.sha256(archive.read(path)).hexdigest() != expected:
            raise ValueError('Archive does not match its public manifest')
result_paths = list((HERE / 'repeat-smew/results').glob('*/result.json'))
if len(result_paths) != 1:
    raise ValueError('Expected one final matched repetition')
result = json.loads(result_paths[0].read_text())
if result['status'] != 'PASS' or len(result['checks']) != 122:
    raise ValueError('Matched repetition not complete')
for name in ['chain-events.json', 'roster.json', 'transparency-evidence.zip',
             'transparency-audit.json', 'cloud-agent.json', 'observability.zip']:
    path = result_paths[0].parent / name
    if not path.is_file() or str(path.relative_to(HERE)) not in pins:
        raise ValueError('Final original evidence missing from public package')

values = read_environment(ROOT / 'vita-fl/.env.shared', ROOT / 'vita-fl/.env.phala.anvil')
origin = json.loads((HERE / 'preflight.json').read_text())['ui_origin']
with httpx.Client(timeout=60, trust_env=False) as client:
    response = client.get(origin.replace('-8088.', '-8091.') + '/api/phala/workers',
                          headers={'Authorization': 'Bearer ' + values['CONTROL_ADMIN_TOKEN']})
    response.raise_for_status()
    workers = response.json()['workers']
(HERE / 'final-worker-inventory.json').write_text(json.dumps(workers, indent=2) + '\n')

central = {
    'cvm_NKqYrlK4': ('master-thesis-contract-runtime-phala', '85d2e03f6febe0ac1b62ce93e8a903aabbd8263d'),
    'cvm_EeQN0vKk': ('master-thesis-ollama', 'bbabfb0da4f0a640e9d3bf71897cdefbeb13b0a1'),
}
api = PhalaLifecycle(values['PHALA_CLOUD_API_KEY'])
report = {'started_at': datetime.now(timezone.utc).isoformat(),
          'original_evidence_archive_verified': True, 'deleted_workers': [], 'central_apps': []}
try:
    for worker in workers:
        identifier = worker['primary_cvm_id']
        metadata = api.request('GET', '/cvms/' + identifier)
        if (identifier in central or metadata['app_id'] != worker['app_id'].removeprefix('app_')
                or not metadata['name'].startswith('master-thesis-dfl-worker-')):
            raise ValueError('Worker identity outside approved cleanup scope')
        api.request('DELETE', '/cvms/' + identifier)
        report['deleted_workers'].append({'cvm_id': identifier, 'app_id': metadata['app_id'], 'name': metadata['name']})
        (HERE / 'cleanup.json').write_text(json.dumps(report, indent=2) + '\n')
        time.sleep(1)
    for identifier, (name, app) in central.items():
        metadata = api.request('GET', '/cvms/' + identifier)
        if metadata['name'] != name or metadata['app_id'] != app:
            raise ValueError('Central application identity changed')
        if metadata['status'] != 'stopped':
            api.power(identifier, 'stop', timeout=300)
        status = api.request('GET', '/cvms/' + identifier + '/state')['status']
        if status != 'stopped':
            raise ValueError('Central application not stopped')
        report['central_apps'].append({'cvm_id': identifier, 'app_id': app, 'name': name, 'status': status})
        (HERE / 'cleanup.json').write_text(json.dumps(report, indent=2) + '\n')
finally:
    api.close()
inventory = PhalaClient(values['PHALA_CLOUD_API_KEY']).list_cvms()
report['remaining_inventory'] = [{'cvm_id': x.identifier, 'app_id': x.app_id, 'name': x.name} for x in inventory]
report['no_training_or_test_workers'] = not any(
    x.name.startswith(('master-thesis-dfl-worker-', 'chapter7-')) for x in inventory)
report['completed_at'] = datetime.now(timezone.utc).isoformat()
(HERE / 'cleanup.json').write_text(json.dumps(report, indent=2) + '\n')
if not report['no_training_or_test_workers']:
    raise ValueError('Evaluation workers remain; inspect exact identities')
print(json.dumps({'deleted_workers': len(report['deleted_workers']),
                  'central_apps': [x['status'] for x in report['central_apps']],
                  'no_training_or_test_workers': True}), flush=True)
