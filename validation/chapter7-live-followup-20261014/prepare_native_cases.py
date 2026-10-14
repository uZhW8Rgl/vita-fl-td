"""Freeze actual model/receiver references before all native fault/replay cases."""
import json,sys
from pathlib import Path
import yaml
ROOT=Path(__file__).resolve().parents[3];HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'vita-fl-td/src'))
from vita_fl_td.evaluation_render import render
from vita_fl_td.evaluation_suite import CATALOG
from vita_fl_td.live_fault_experiments import CASES

reports=[p for attempt in HERE.glob('native-normal-smew*') for p in attempt.glob('results/*/cloud-agent.json')]
report=json.loads(max(reports,key=lambda p:p.stat().st_mtime).read_text())
assert report['ok'] is True
pins=json.loads((HERE/'native-image-pins.json').read_text()); origin=report['agent_url']; python='/tmp/vita-fl-chapter7-followup-env/bin/python'
common={'agent_url':origin,'agent_session_id':report['agent_session_id'],'timeout_seconds':650,
        'work_directory':str(HERE/'native-transport-private'),'rpc_url':origin.replace('-8088.','-8545.'),
        'gm_storage':'0x9fe46736679d2d9a65f0992f2272de9f3c7fa6e0','registry':'0x5fbdb2315678afecb367f032d93f642f64180aa3',
        'chain_id':31337,'participant':'0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266','image_digest':pins['worker'].split('@')[1]}
cases={name:dict(common) for name in CATALOG['transport-replay']}
cases['restart_old_session'].update(prepare_command=[python,str(HERE/'native_transport_restart.py'),'prepare'],restore_command=[python,str(HERE/'native_transport_restart.py'),'restore'])
config={'schema_version':1,'scenario':'transport-replay','probe_command':[python,'-m','vita_fl_td.remote_probe'],
        'timeout_seconds':3600,'case_timeout_seconds':700,'cases':cases,
        'cleanup_command':[python,str(HERE/'native_transport_restart.py'),'cleanup'],
        'context':{'environment':'real Phala TLS/HTTP','restart_boundary':'only native receiver process, within same workload',
                   'images':pins,'normal_reference':report['model_provenance']}}
path=HERE/'native-transport-config.yaml';path.write_text(yaml.safe_dump(config,sort_keys=False))
prometheus=origin+'/grafana/api/datasources/proxy/uid/Prometheus'
render('suite',path,HERE/'native-transport-campaign',prometheus,repetitions=1)
target={**common,'scitt_url':report['scitt_url'],'audit_policy':str(HERE/'native-audit-policy.json'),'vita_repo':str(ROOT/'vita-fl'),
        'cases':list(CASES),'expected_system':{'chain_id':31337,'device_registry':common['registry'],'gm_storage':common['gm_storage']},
        'expected_model':{'model_round':report['model_provenance']['round'],'model':report['model_provenance']['model_cid']}}
config={'schema_version':1,'scenario':'live-fault-integrity','timeout_seconds':7200,'target':target,
        'context':{'images':pins,'instrumentation':'actual storage response/DNS/header faults; quote-bound workload observations',
                   'case_oracles':{k:list(v) for k,v in CASES.items()},'source_model':report['model_provenance']}}
path=HERE/'native-fault-config.yaml';path.write_text(yaml.safe_dump(config,sort_keys=False))
render('live-fault',path,HERE/'native-fault-campaign',prometheus,repetitions=1)
print('All native replay and service-fault cases pinned to the fresh completed model.')
