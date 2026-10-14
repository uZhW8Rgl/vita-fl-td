"""Prepare measured native test-image references and SMEW baseline, no cloud mutation."""
import base64,copy,json,sys
from pathlib import Path
import yaml
ROOT=Path(__file__).resolve().parents[3];HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT/'vita-fl'),str(ROOT/'vita-fl-td/src')]
from vita_fl_td.cli import main

pins={'workflow_run':38533281551,'commit':'5bf9b8c65e03022ad05244546232b83a25908b9b',
      'worker':'ghcr.io/uzhw8rgl/master-thesis-dfl-worker@sha256:f20c5e895fc8d8d21f1439d9307eb528fb86cf5ab377c9bb38647922cd30ab67',
      'agent':'ghcr.io/uzhw8rgl/master-thesis-agent@sha256:b3fad14c2ad27339d9c00bddd4006c7ebccfc3f597794a1b4f71247ce32ebb2c'}
if (HERE/'native-image-pins.json').exists():pins=json.loads((HERE/'native-image-pins.json').read_text())
else:(HERE/'native-image-pins.json').write_text(json.dumps(pins,indent=2)+'\n')
old='ghcr.io/uzhw8rgl/master-thesis-dfl-worker@sha256:af7edbbbdd890fce60ac7a2abbf8e205671665903945d4483ccc94ed78f31c5f'
compose=json.loads((HERE/'evaluation-runtime-compose.json').read_text())
compose['docker_compose_file']=compose['docker_compose_file'].replace(old,pins['worker'])
compose['docker_compose_file']=compose['docker_compose_file'].replace('ghcr.io/uzhw8rgl/master-thesis-agent@sha256:7c432d61d304156f4289974b5e50cde2e1035f4d0340b271bd15b15cf3618c08',pins['agent'])
compose['docker_compose_file']=compose['docker_compose_file'].replace('sha256:af7edbbbdd890fce60ac7a2abbf8e205671665903945d4483ccc94ed78f31c5f',pins['worker'].split('@')[1])
(HERE/'native-runtime-compose.json').write_text(json.dumps(compose,indent=2)+'\n')
cfg=yaml.safe_load((HERE/'normal-config.yaml').read_text());cfg['inference']['expected_image_digest']=pins['worker'].split('@')[1]
cmd=cfg['inference']['command'];cmd[cmd.index('--audit-policy')+1]=str(HERE/'native-audit-policy.json')
cfg['context']={'environment':'Phala native receiver fault fixture','worker_image':pins['worker'],'agent_image':pins['agent'],
                'instrumentation':'fixed receiver-process restart, storage response substitution, DNS evidence dependency faults, live receipt-header removal'}
cfg['training']['model_submission_deadline_ms']=45000
(HERE/'native-normal-config.yaml').write_text(yaml.safe_dump(cfg,sort_keys=False))
origin=json.loads((HERE/'preflight.json').read_text())['ui_origin']
main(['render','--config',str(HERE/'native-normal-config.yaml'),'--output',str(HERE/'native-normal-campaign'),
      '--prometheus',origin+'/grafana/api/datasources/proxy/uid/Prometheus'])
campaign=HERE/'native-normal-campaign/campaign.yaml';c=yaml.safe_load(campaign.read_text());c['repetitions']=1;c['axes']={};campaign.write_text(yaml.safe_dump(c,sort_keys=False))
sma=HERE/'native-normal-campaign/sma.yaml';s=yaml.safe_load(sma.read_text());s['sma']['modules']['subprocess']['config']['setup_command']='/tmp/vita-fl-chapter7-followup-env/bin/python '+str(HERE/'apply_native.py');sma.write_text(yaml.safe_dump(s,sort_keys=False))
print('Native fixture prepared; deployment occurs in the SMA setup phase.')
