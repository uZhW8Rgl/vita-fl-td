"""Prepare one matched 45-second production-image repetition with SMA restoration."""
import json,sys
from pathlib import Path
import yaml
ROOT=Path(__file__).resolve().parents[3];HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'vita-fl-td/src'))
from vita_fl_td.cli import main
cfg=yaml.safe_load((HERE/'normal-config.yaml').read_text())
cmd=cfg['inference']['command'];cmd[cmd.index('--audit-policy')+1]=str(HERE/'repeat-audit-policy.json')
cfg['reset']=False
cfg['context']['purpose']='independent matched repetition of the October14 45-second condition after restoring identical production image pins'
(HERE/'repeat-config.yaml').write_text(yaml.safe_dump(cfg,sort_keys=False))
origin=json.loads((HERE/'preflight.json').read_text())['ui_origin']
main(['render','--config',str(HERE/'repeat-config.yaml'),'--output',str(HERE/'repeat-campaign'),
      '--prometheus',origin+'/grafana/api/datasources/proxy/uid/Prometheus'])
p=HERE/'repeat-campaign/campaign.yaml';d=yaml.safe_load(p.read_text());d['repetitions']=1;d['axes']={};p.write_text(yaml.safe_dump(d,sort_keys=False))
p=HERE/'repeat-campaign/sma.yaml';d=yaml.safe_load(p.read_text());d['sma']['modules']['subprocess']['config']['setup_command']='/tmp/vita-fl-chapter7-followup-env/bin/python '+str(HERE/'restore_production.py');p.write_text(yaml.safe_dump(d,sort_keys=False))
print('Matched production-image repeat prepared; restore and initialization in SMA setup.')
