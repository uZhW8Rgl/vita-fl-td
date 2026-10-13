"""Pin genuine probe campaigns to the created apps and published images."""
import hashlib
import json
import subprocess
import sys
from pathlib import Path
import yaml

ROOT=Path('/home/ramon/master/Master-Thesis');HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'vita-fl'));sys.path.insert(0,str(ROOT/'vita-fl-td/src'))
from phala.deploy import read_environment
from vita_fl_td.evaluation_render import render
from vita_fl_td.evaluation_suite import CATALOG
from vita_fl_td.phala_lifecycle import PhalaLifecycle,wait_ready,manifest

v=read_environment(ROOT/'vita-fl/.env.shared',ROOT/'vita-fl/.env.phala.anvil')
apps=json.loads((HERE/'probe-applications.json').read_text());images=json.loads((HERE/'probe-image-pins.json').read_text())
token=json.loads((HERE/'probe-token.private.json').read_text())['VITA_EVALUATION_PROBE_TOKEN']
api=PhalaLifecycle(v['PHALA_CLOUD_API_KEY'])
try:
    for label,item in apps.items():
        api.wait_idle(item['cvm_id'],expected='running',timeout=600)
        api.update(item['cvm_id'],manifest(images['approved-a'],ephemeral=True))
        wait_ready(item['origin'],token,seconds=600)
        print(label,'running and probe HTTP ready',flush=True)
finally:api.close()
registry=json.loads((HERE/'policy-registry.json').read_text())
(HERE/'baseline-lifecycle.json').write_text(json.dumps(apps['baseline'],indent=2)+'\n')
(HERE/'hardware-policy.json').write_text(json.dumps({'allowed_platform_measurements':json.loads(v['RATLS_ALLOWED_PLATFORM_MEASUREMENTS']),
    'quote_timeout_seconds':30},indent=2)+'\n')
python=str(ROOT/'vita-fl-td/.venv/bin/python')
common={'vita_repo':str(ROOT/'vita-fl'),'policy_file':str(HERE/'hardware-policy.json'),
    'probe_token_env':'VITA_EVALUATION_PROBE_TOKEN','probe_url':apps['baseline']['origin']+'/v1/evaluation/key',
    'expected_app_id':apps['baseline']['app_id'],'rpc_url':registry['rpc_url'],'gm_storage':registry['registry'],
    'registry':registry['registry'],'registry_owner':registry['owner'],'policy_registry_only':True,'expected_chain_id':31337,
    'lifecycle_file':str(HERE/'baseline-lifecycle.json'),'work_directory':str(HERE/'adapter-private'),
    'lifecycle_timeout_seconds':900}
ui=json.loads((ROOT/'vita-fl-td/validation/chapter7-ephemeral-20261013-preparation/normal-preflight.json').read_text())['ui_origin']
for scenario in ['ephemeral-key-lifecycle','workload-substitution']:
    cases={}
    for name in CATALOG[scenario]:
        item=dict(common)
        variant='approved-b' if name=='approved_image' else 'unapproved' if name in {'unapproved_image','different_image'} else 'approved-a'
        item['variant_image_digest']=images[variant]
        if name not in {'baseline','approved_workload'}:
            item['prepare_command']=[python,'-m','vita_fl_td.phala_lifecycle','prepare']
            item['restore_command']=[python,'-m','vita_fl_td.phala_lifecycle','restore']
        if name=='new_application':
            item['probe_url']=apps['new-application']['origin']+'/v1/evaluation/key';item['expected_app_id']=apps['new-application']['app_id']
        cases[name]=item
    context={'environment':'dedicated-real-Phala-probes','probe_provenance':json.loads((HERE/'probe-build-provenance.json').read_text()),
        'worker_basis':'ephemeral-workload-v1','probe_images':images,'registry_scope':registry['boundary'],
        'driver_commit':subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT/'vita-fl-td',text=True).strip(),
        'driver_diff_sha256':hashlib.sha256(subprocess.check_output(['git','diff'],cwd=ROOT/'vita-fl-td')).hexdigest()}
    config={'schema_version':1,'scenario':scenario,'probe_command':[python,'-m','vita_fl_td.hardware_probe'],
        'timeout_seconds':7200,'case_timeout_seconds':1800,'cleanup_command':[python,'-m','vita_fl_td.phala_lifecycle','restore'],
        'cases':cases,'continue_on_failure':True,'require_restart_markers':scenario=='ephemeral-key-lifecycle',
        'require_all_keys':scenario=='ephemeral-key-lifecycle','context':context}
    path=HERE/(scenario+'-config.yaml');path.write_text(yaml.safe_dump(config,sort_keys=False))
    render('suite',path,HERE/(scenario+'-campaign'),ui+'/grafana/api/datasources/proxy/uid/Prometheus',repetitions=1)
print('Lifecycle and workload-substitution campaigns pinned; no placeholder endpoints.',flush=True)
