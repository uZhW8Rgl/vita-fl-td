"""Read-only preparation; refuse stale images or an already committed run."""

import base64
import hashlib
import json
import subprocess
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

import yaml

ROOT = Path('/home/ramon/master/Master-Thesis')
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'vita-fl'))
sys.path.insert(0, str(ROOT / 'vita-fl-td/src'))
from phala.deploy import PhalaClient, read_environment
from vita_fl_td.cli import render
from vita_fl_td.config import load_config
from vita_fl_td.transparency_audit import public_keyset

values = read_environment(ROOT / 'vita-fl/.env.shared', ROOT / 'vita-fl/.env.phala.anvil')
expected = json.loads((ROOT / 'vita-fl-td/validation/chapter7-ephemeral-20261013-preparation/next-experiments.json').read_text())['deployment_reconciliation']
client = PhalaClient(values['PHALA_CLOUD_API_KEY'])
runtime = next(c for c in client.list_cvms() if c.name == 'master-thesis-contract-runtime-phala')
metadata = client.request('GET', '/cvms/' + runtime.identifier)
if metadata.get('status') != 'running':
    raise SystemExit('Runtime not ready; no experiment started.')
compose = client.request('GET', '/cvms/' + runtime.identifier + '/compose_file')
services = yaml.safe_load(compose['docker_compose_file'])['services']
worker = services['control-api']['environment']['DYNAMIC_WORKER_IMAGE']
if worker != expected['worker']['target'] or services['control-api']['image'] != expected['control_api']['target']:
    raise SystemExit('Expected ephemeral-key worker/control images are not both deployed; no experiment started.')

base_domain = metadata['gateway']['base_domain']
if not base_domain.endswith('.phala.network'):
    raise SystemExit('Unexpected runtime gateway.')
origin = f'https://{runtime.app_id}-8088.{base_domain}'
control = f'https://{runtime.app_id}-8091.{base_domain}'
rpc = f'https://{runtime.app_id}-8545.{base_domain}'
scitt = f'https://{runtime.app_id}-8000s.{base_domain}'
auth = 'Basic ' + base64.b64encode((values['UI_BASIC_AUTH_USERNAME'] + ':' + values['UI_BASIC_AUTH_PASSWORD']).encode()).decode()

def ui_get(path):
    request = urllib.request.Request(origin + path, headers={'Authorization': auth})
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)

status = ui_get('/api/control/status')
state = status['runtime']
if state['training_phase'] != 'setup' or state['run_roster']['committed'] or state['phala_workers']['deployed_worker_count']:
    raise SystemExit('Fresh setup without workers/frozen roster required; no reset or experiment performed.')
anchors = ui_get('/api/transparency/trust-anchors')
raw = public_keyset(anchors['scitt_keys_cbor_base64'])
assert hashlib.sha256(raw).hexdigest() == anchors['scitt_keys_sha256']
issuer = values['SELLO_TOKEN_ISSUER_PUBLIC_KEY']
if len(issuer) != 64 or any(c not in '0123456789abcdefABCDEF' for c in issuer):
    issuer = base64.urlsafe_b64decode(issuer + '=' * (-len(issuer) % 4)).hex()
assert len(issuer) == 64
policy = {
    'schema_version': 1, 'scitt_url': scitt, 'scitt_service_url': anchors['service_url'],
    'scitt_keys_cbor_base64': anchors['scitt_keys_cbor_base64'],
    'scitt_keys_sha256': anchors['scitt_keys_sha256'], 'trust_bootstrap': anchors['trust_bootstrap'],
    'expected_runtime_rpc_url': rpc, 'allowed_platform_measurements': json.loads(values['RATLS_ALLOWED_PLATFORM_MEASUREMENTS']),
    'token_issuer_public_key': issuer.lower(), 'owner_subject': values.get('PKI_AGENT_SUBJECT', 'master-thesis-agent'),
    'owner_key_env': 'SELLO_OWNER_HPKE_PRIVATE_KEY', 'quote_timeout_seconds': 30,
}
(HERE / 'audit-policy.json').write_text(json.dumps(policy, indent=2) + '\n')
(HERE / 'pre-run-trust-anchors.json').write_text(json.dumps(anchors, indent=2) + '\n')
baseline = {
    'captured_at': datetime.now(timezone.utc).isoformat(), 'runtime_cvm_id': runtime.identifier,
    'runtime_app_id': runtime.app_id, 'instance_id': metadata['instance_id'], 'status': status,
    'ui_origin': origin, 'ui_routing': 'direct-phala; DuckDNS is not an evaluation dependency',
    'images': {name: service['image'] for name, service in services.items()}, 'worker_image': worker,
    'runtime_app_compose_sha256': hashlib.sha256(json.dumps(compose, separators=(',', ':')).encode()).hexdigest(),
    'configuration_hash_scope': 'API JSON serialization of returned app-compose; not claimed as the quote RTMR3 hash',
}
(HERE / 'recovery-preflight.json').write_text(json.dumps(baseline, indent=2) + '\n')
old = ROOT / 'vita-fl-td/validation/chapter7-20261012T185959Z/live-security-config.yaml'
config = yaml.safe_load(old.read_text())
config.pop('security', None)
config.update(scenario='recovery', control_url=control, rpc_url=rpc, reset=False, scenario_timeout_seconds=3600, verify_inference=False)
config['training'].update(worker_count=6, client_limit=4, rounds=5, epoch=1, model_submission_deadline_ms=180000)
config['faults']={'kind':'phala','api_key_env':'PHALA_CLOUD_API_KEY','timeout':40,'transition_timeout':300,'poll_interval':2,'minimum_accepted_before_failure':2,'ephemeral_identity':True,'verify_former_authority':True}
config['upload_gate']={'kind':'control','timeout':60}
command = config['inference']['command']
for flag, value in [('--agent-url', origin), ('--scitt-url', scitt), ('--audit-policy', str(HERE / 'audit-policy.json'))]:
    command[command.index(flag) + 1] = value
config['inference']['expected_image_digest'] = worker.split('@')[1]
context = {
    'environment': 'phala', 'key_lifecycle': 'ephemeral-workload-v1',
    'evaluation_boundary': 'six fresh ephemeral workers; fail selected aggregator after two accepted updates; keep failed participant stopped through five learned rounds; inference not measured in this recovery-only condition',
    'deployment_images': baseline['images'], 'worker_image': worker,
    'known_image_revisions': {'worker_image': expected['worker']['source_revision'], 'control_api_image': expected['control_api']['source_revision']},
    'deployment_configuration_revision': expected['deployment_configuration_revision'],
    'pre_run_policy_pinned_at': baseline['captured_at'], 'audit_log_keyset_sha256': anchors['scitt_keys_sha256'],
    'trust_bootstrap': anchors['trust_bootstrap'],
    'driver_source_sha256': {str(p.relative_to(ROOT / 'vita-fl-td')): hashlib.sha256(p.read_bytes()).hexdigest()
                             for p in sorted((ROOT / 'vita-fl-td/src/vita_fl_td').glob('*.py'))},
}
for name in ['vita-fl', 'vita-fl-td', 'SMEW', 'sustainability-measurement-agent']:
    context[name + '_commit'] = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT/name, text=True).strip()
    context[name + '_tracked_diff_sha256'] = hashlib.sha256(subprocess.check_output(['git', 'diff'], cwd=ROOT/name)).hexdigest()
config['context'] = context
path = HERE / 'recovery-config.yaml'
path.write_text(yaml.safe_dump(config, sort_keys=False))
load_config(path)
render(path, HERE / 'recovery-campaign', origin + '/grafana/api/datasources/proxy/uid/Prometheus')
campaign_path = HERE / 'recovery-campaign/campaign.yaml'
campaign = yaml.safe_load(campaign_path.read_text())
campaign.update(repetitions=1, axes={}, seed=20261013)
campaign_path.write_text(yaml.safe_dump(campaign, sort_keys=False))
print('Recovery campaign prepared with fresh trust anchors; six workers, client target four, two accepted inputs before outage. No training started.')
