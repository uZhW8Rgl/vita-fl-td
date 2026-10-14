"""Prepare a reproducible SMEW/SMA campaign for fresh signed contract cases."""
import json,sys
from pathlib import Path
import yaml
ROOT=Path(__file__).resolve().parents[3]; HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'vita-fl-td/src'))
from vita_fl_td.evaluation_render import render
origin=json.loads((HERE/'preflight.json').read_text())['ui_origin']
workers=json.loads((HERE/'live-worker-inventory.json').read_text())['workers']
cfg={'schema_version':1,'scenario':'live-contract-matrix','timeout_seconds':7200,
     'target':{'rpc_url':origin.replace('-8088.','-8545.'),'source_gm':'0x9fE46736679d2D9a65F0992F2272dE9f3c7fa6e0',
               'chain_id':31337,'vita_repo':str(ROOT/'vita-fl'),'gateway_domain':'dstack-pha-prod9.phala.network',
               'agent_url':origin,'restarted_receiver_record':str(HERE/'whole-cvm-restart.json'),
               'images':json.loads((HERE/'live-role-image-pins.json').read_text())['images'],
               'retired_workers':[{'cvm_id':w['primary_cvm_id'],'app_id':w['app_id'].removeprefix('app_')} for w in workers]},
     'context':{'environment':'Phala TDX + live demo chain','commitments':'synthetic public contract fixtures',
                'action_keys':'random, retained inside bounded attested roles',
                'production_dcap':True,'late_authority':'signed mined call after real timeout consensus'}}
p=HERE/'live-contract-config.yaml'; p.write_text(yaml.safe_dump(cfg,sort_keys=False))
render('live-contract',p,HERE/'live-contract-campaign',origin+'/grafana/api/datasources/proxy/uid/Prometheus',repetitions=1)
print('Signed live contract matrix declared before execution.')
