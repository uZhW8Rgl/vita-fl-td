"""Select pre-existing authentic inputs and render reproducible SMEW/SMA campaigns."""
import hashlib
import json
import subprocess
import sys
from pathlib import Path
import yaml
ROOT=Path('/home/ramon/master/Master-Thesis');HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'vita-fl-td/src'))
from vita_fl_td.evaluation_render import render
from vita_fl_td.archive_replay import read_archive
old=ROOT/'vita-fl-td/validation/chapter7-security-20261013'
training=old/'positive-training-archive'
archive=next((old/'recovery-inference-smew/results').glob('*/transparency-evidence.zip'))
files,_=read_archive(archive)
# Log/key/platform policy was captured before the original recovery run. The
# receiver context is pinned separately from the authentic successful source
# report now selected for offline replay; it is not chosen by altered evidence.
policy=HERE/'archive-policy.json';policy.write_bytes((old/'audit-policy.json').read_bytes())
Path(str(policy)+'.receiver.json').write_bytes(files['verification-policy.json'])
ui=json.loads((ROOT/'vita-fl-td/validation/chapter7-ephemeral-20261013-preparation/normal-preflight.json').read_text())['ui_origin']
context={'environment':'authentic-archived-Phala-evidence','source_positive_training':'positive-training-archive',
 'source_recovery_inference':'c606bdb66fd44271b021fbccdcccd506',
 'trust_boundary':'original pre-run pinned log and platform policy; separately pinned original receiver and complete history',
 'historical_authorization_trust':'configured RPC/history export; no independent every-enrollment DCAP reappraisal',
 'source_sha256':{str(p.relative_to(ROOT/'vita-fl-td')):hashlib.sha256(p.read_bytes()).hexdigest() for p in (ROOT/'vita-fl-td/src/vita_fl_td').glob('*.py')},
 'commits':{r:subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT/r,text=True).strip() for r in ['SMEW','sustainability-measurement-agent','vita-fl-td','vita-fl']}}
configs={
 'training-mutations':{'target':{'policy_file':str(training/'training-policy.json'),'history_file':str(training/'training-history.json'),'artifact_directory':str(training/'artifacts'),'expected_rounds':list(range(6))}},
 'inference-mutations':{'target':{'policy_file':str(policy),'archive_file':str(archive),'vita_repo':str(ROOT/'vita-fl'),'owner':True}},
}
for name,extra in configs.items():
 config={'schema_version':1,'scenario':name,**extra,'timeout_seconds':1800,'context':context}
 path=HERE/(name+'-config.yaml');path.write_text(yaml.safe_dump(config,sort_keys=False))
 render('evidence',path,HERE/(name+'-campaign'),ui+'/grafana/api/datasources/proxy/uid/Prometheus',repetitions=1)
print('Two campaigns rendered with original hashes and source fingerprints.')
