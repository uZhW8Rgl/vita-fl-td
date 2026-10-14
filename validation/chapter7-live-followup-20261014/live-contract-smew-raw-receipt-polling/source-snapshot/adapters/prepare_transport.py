"""Declare all twelve actual HTTP/TLS cases before the SMEW campaign."""
import json,sys
from pathlib import Path
import yaml
ROOT=Path(__file__).resolve().parents[3]; HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'vita-fl-td/src'))
from vita_fl_td.evaluation_suite import CATALOG
from vita_fl_td.evaluation_render import render
python='/tmp/vita-fl-chapter7-followup-env/bin/python'
origin=json.loads((HERE/'preflight.json').read_text())['ui_origin']
reports=list((HERE/'live-manipulation-smew/results').glob('*/cloud-agent.json'))
report=json.loads(max(reports,key=lambda p:p.stat().st_mtime).read_text())
worker=json.loads((HERE/'live-worker-inventory.json').read_text())['workers'][0]
identity={'cvm_id':worker['primary_cvm_id'],'app_id':worker['app_id'].removeprefix('app_')}
common={'agent_url':origin,'agent_session_id':report['agent_session_id'],'timeout_seconds':600,
        'work_directory':str(HERE/'transport-private'),'receiver_identity':identity}
cases={name:dict(common) for name in CATALOG['transport-replay']}
cases['restart_old_session'].update(prepare_command=[python,str(HERE/'transport_restart.py'),'prepare'],
                                   restore_command=[python,str(HERE/'transport_restart.py'),'restore'])
cfg={'schema_version':1,'scenario':'transport-replay','probe_command':[python,'-m','vita_fl_td.remote_probe'],
     'timeout_seconds':3600,'case_timeout_seconds':700,'cases':cases,
     'cleanup_command':[python,str(HERE/'transport_restart.py'),'cleanup'],
     'context':{'environment':'real Phala HTTP/TLS','whole_workload_restart':True,'baseline_session':report['agent_session_id'],
                'receiver_identity':identity,'note':'An unavailable receiver is ERROR, never AUTH_REJECTED'}}
path=HERE/'transport-config.yaml'; path.write_text(yaml.safe_dump(cfg,sort_keys=False))
render('suite',path,HERE/'transport-campaign',origin+'/grafana/api/datasources/proxy/uid/Prometheus',repetitions=1)
print('All twelve transport cases declared with real whole-CVM restart.')
