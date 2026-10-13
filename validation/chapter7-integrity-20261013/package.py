"""Build a public, hash-pinned evidence bundle from explicit allowlisted files."""
import base64
import hashlib
import json
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT=Path('/home/ramon/master/Master-Thesis');HERE=Path(__file__).resolve().parent
OLD=ROOT/'vita-fl-td/validation/chapter7-security-20261013'
SELECTED={'training-mutations':'training-mutations-smew-final',
          'inference-mutations':'inference-mutations-smew-crypto-complete',
          'live-score-history':'live-score-history-smew-final'}
summary={'execution_stack':'SMEW -> SMA -> vita-fl-td','runs':{},'attempts':[],
 'regression':{'passed':687,'skipped':2,'subtests_passed':7},
 'boundaries':{'training':'complete pinned positive-run history; trusted historical RPC/export; no model decryption or tensor arithmetic',
 'inference':'ten genuine statements; fresh online quote appraisal; pinned-log historical clock; owner context used in memory',
 'scores':'original mined transactions plus eight historical eth_call guards; no new signed attacks; timeout penalty at zero'},
 'independent_training_repetitions_added':0}
files={}
def add(path,name):
 path=Path(path)
 if not path.is_file() or '.private' in path.name:raise ValueError('Explicit public file required')
 files[name]=path
for scenario,directory in SELECTED.items():
 work=HERE/directory;report=json.loads((work/'result.json').read_text())
 if report['status']!='PASS' or report.get('errors') or not all(c['passed'] for c in report['checks']):
  raise ValueError('Successful terminal selected report required: '+scenario)
 # A completed driver result alone is insufficient: SMEW must accept SMA.
 log=(work/'smew-output.private.log').read_text()
 if 'SMEW' in log and 'Traceback' in log:raise ValueError('Supervisor error in selected attempt')
 for relative,digest in report['condition']['context']['source_sha256'].items():
  source=ROOT/'vita-fl-td'/relative
  if hashlib.sha256(source.read_bytes()).hexdigest()!=digest:
   raise ValueError('Current reproduction source differs from executed source: '+relative)
 summary['runs'][scenario]={k:report[k] for k in ['status','run_id','condition_id','started_at','elapsed_seconds','boundary']}
 summary['runs'][scenario].update(checks=len(report['checks']),checks_passed=sum(c['passed'] for c in report['checks']),
  result_sha256=hashlib.sha256((work/'result.json').read_bytes()).hexdigest(),path=str(work.relative_to(ROOT/'vita-fl-td')))
 for key in ['published_rounds','accepted_contributions','mined_score_credits','mined_score_penalties','historical_guard_cases']:
  if key in report:summary['runs'][scenario][key]=report[key]
 for name in ['result.json','junit.xml','run-artifacts.zip']:
  add(work/name,'runs/'+scenario+'/'+name)
 # Report metadata and monitoring reports are public; private stdout is excluded.
 for path in work.rglob('*'):
  if path.is_file() and path.suffix in {'.json','.csv','.yaml','.yml'} and '.private' not in path.name:
   if path.name in {'result.json','junit.xml'}:continue
   add(path,'runs/'+scenario+'/supervisor/'+str(path.relative_to(work)))
 add(HERE/(scenario+'-config.yaml'),'config/'+scenario+'.yaml')
 for path in (HERE/(scenario+'-campaign')).glob('*.yaml'):
  add(path,'config/'+scenario+'-campaign/'+path.name)
for path in sorted((ROOT/'vita-fl-td/src/vita_fl_td').glob('*.py')):
 add(path,'source/vita_fl_td/'+path.name)
for path in sorted((ROOT/'vita-fl-td/tests').glob('*.py')):
 add(path,'source/tests/'+path.name)
for path in [ROOT/'vita-fl-td/pyproject.toml',ROOT/'vita-fl-td/tests/test_evidence_experiments.py',
             ROOT/'vita-fl-td/docs/evaluation-tests.md',HERE/'prepare.py',HERE/'run_campaign.py',HERE/'package.py']:
 add(path,'reproduction/'+path.name)
# Include recorded production verifier primitives and their imported helpers.
for directory in ['agent','transport_security','tee_inference','agent_receipts']:
 for path in (ROOT/'vita-fl'/directory).rglob('*.py'):
  if 'tests' not in path.parts:add(path,'source/vita-fl/'+str(path.relative_to(ROOT/'vita-fl')))
for path in (OLD/'positive-training-archive').rglob('*'):
 if path.is_file():add(path,'inputs/positive-training/'+str(path.relative_to(OLD/'positive-training-archive')))
archive=next((OLD/'recovery-inference-smew/results').glob('*/transparency-evidence.zip'))
add(archive,'inputs/recovery-inference/transparency-evidence.zip')
for filename in ['archive-policy.json','archive-policy.json.receiver.json','score-policy.json','score-original-events.json']:
 add(HERE/filename,'inputs/'+filename)
add(HERE/'local-regression.json','reproduction/local-regression.json')
for name,path in {'positive-training':ROOT/'vita-fl-td/validation/chapter7-ephemeral-20261013-preparation/normal-smew/result.json',
                  'recovery':OLD/'recovery-smew/result.json','recovery-inference':OLD/'recovery-inference-smew/result.json'}.items():
 add(path,'inputs/original-run-reports/'+name+'.json')
for work in HERE.glob('*-smew*'):
 result=work/'result.json'
 if result.exists():
  value=json.loads(result.read_text());summary['attempts'].append({'path':work.name,'status':value['status'],
   'run_id':value['run_id'],'checks':len(value['checks']),'selected':work.name in SELECTED.values()})
 else:
  summary['attempts'].append({'path':work.name,'status':'SUPERVISOR_ERROR','selected':False,
   'reason':'sandboxed preparatory launch could not reach Prometheus; not a security rejection'})
(HERE/'suite-findings.json').write_text(json.dumps(summary,indent=2)+'\n')
add(HERE/'suite-findings.json','suite-findings.json')
readme='''Reproduction of Chapter 7 genuine-evidence experiments (2026-10-13)

Selected reports: training-mutations PASS/34, inference-mutations PASS/31,
live-score-history PASS/290. These are three verification conditions on previous
original runs, not three new independent learning or deployment experiments.
Earlier successful verification variants and the sandbox supervisor error remain
identified separately. No original FAIL was changed to PASS.

Install the driver dependencies from the recorded pyproject plus the VITA
checkout dependencies. Recorded Python requirements are included. Adjust the
absolute checkout/input paths in the public YAMLs; retain original object and
trust-policy hashes for archive replay. Set PYTHONPATH to driver/src and the
recorded VITA checkout. The recorded owner HPKE private key must be supplied
separately in SELLO_OWNER_HPKE_PRIVATE_KEY as 32-byte hex, never in YAML/report.
No private key is included. Public-only auditing is also available in audit_cli;
the exact-I/O mutation condition requires the authorized owner capability.

Render: python -m vita_fl_td.evaluation_render --kind evidence --config PATH
--output generated --prometheus REACHABLE_PROMETHEUS --repetitions 1
SMEW runs generated/campaign.yaml and invokes SMA; SMA executes the driver.
The included run_campaign.py shows the exact original three-process invocation.
UI Basic Auth, if necessary for the configured Prometheus proxy, uses a private
NETRC; administrator credentials remain environment-only. These audit conditions
request no worker energy/resource series. Native driver entry point:
python -m vita_fl_td.evidence_experiments --config PATH --publish-artifacts OUTPUT

Training audit needs only recorded encrypted objects and local pins. Inference
replay additionally requires fresh official Phala quote appraisal and trusts the
historical timestamp of an authenticated receipt under the pinned log key. It
reuses the recorded production verifier implementation in a separate process.
Original TLS/PoP admission and model tensor arithmetic are not reconstructed.

Score guard re-execution requires the original Anvil historical blocks to remain
available at the pinned RPC. The included events/receipts/matrix preserve the
observations, but are not a self-contained EVM state archive. After a chain reset,
run a new training/recovery condition and supply its independently selected pins;
do not claim the original historical eth_call probes were rerun. The eight calls
simulate public senders, not possession of their private action keys. Actual
credits/penalty come from the original signed and mined workload transactions.
The timeout penalty was at zero: positive-score decrement, repeated application
and newly signed negative actions remain separate extensions.

SHA256 manifest covers every included public file. Private diagnostic logs,
credentials, plaintext owner contexts and model decryption keys are excluded.
'''
(HERE/'REPRODUCTION.txt').write_text(readme);add(HERE/'REPRODUCTION.txt','REPRODUCTION.txt')
for name in ['vita-fl-td','SMEW','sustainability-measurement-agent']:
 python=ROOT/name/'.venv/bin/python'
 data=subprocess.check_output([str(python),'-m','pip','freeze'],stderr=subprocess.DEVNULL,text=True)
 # Existing editable paths are installation provenance, not credentials.
 if '://' in data and any(x in data for x in ['@http','@git+http']):raise ValueError('Review dependency URL before publishing')
 p=HERE/(name+'-requirements.txt');p.write_text(data);add(p,'reproduction/'+p.name)
# Recursively inspect all nested ZIP content against actual environment secrets.
sys.path.insert(0,str(ROOT/'vita-fl'))
from phala.deploy import read_environment
values=read_environment(ROOT/'vita-fl/.env.shared',ROOT/'vita-fl/.env.phala.anvil')
secrets=[]
for key,value in values.items():
 if 'PUBLIC' in key or not re.search(r'PRIVATE_KEY|TOKEN|PASSWORD|SECRET|API_KEY',key) or len(value)<8:continue
 secrets.append(value.encode())
 if key=='SELLO_OWNER_HPKE_PRIVATE_KEY':
  try:
   binary=bytes.fromhex(value) if re.fullmatch('[a-fA-F0-9]{64}',value) else base64.urlsafe_b64decode(value+'='*(-len(value)%4))
   secrets.extend([binary,binary.hex().encode(),base64.urlsafe_b64encode(binary).rstrip(b'=')])
  except ValueError:raise ValueError('Owner key encoding could not be scanned') from None
import io
def scan(raw,label,depth=0):
 if any(secret in raw for secret in secrets):raise ValueError('Private value in public artifact: '+label)
 if depth>5:raise ValueError('Nested zip scan depth')
 if raw.startswith(b'PK\x03\x04'):
  with zipfile.ZipFile(io.BytesIO(raw)) as nested:
   if sum(i.file_size for i in nested.infolist())>256*1024*1024:raise ValueError('Nested zip budget')
   for i in nested.infolist():
    if not i.is_dir():scan(nested.read(i),label+'!'+i.filename,depth+1)
for name,path in files.items():scan(path.read_bytes(),name)
manifest={name:hashlib.sha256(path.read_bytes()).hexdigest() for name,path in sorted(files.items())}
(HERE/'public-file-manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
bundle=HERE/'suite-public-reproduction.zip'
with zipfile.ZipFile(bundle,'w',zipfile.ZIP_DEFLATED) as z:
 for name,path in sorted(files.items()):z.write(path,name)
 z.write(HERE/'public-file-manifest.json','public-file-manifest.json')
with zipfile.ZipFile(bundle) as z:
 if z.testzip() is not None:raise ValueError('Zip validation failed')
shutil.copyfile(HERE/'suite-findings.json',ROOT/'overleaf/images/data/chapter7_integrity_findings.json')
print(json.dumps({'reports':{k:v['checks'] for k,v in summary['runs'].items()},'files':len(files),
 'bundle_bytes':bundle.stat().st_size,'bundle_sha256':hashlib.sha256(bundle.read_bytes()).hexdigest(),
 'credential_scan':'no matches in allowlisted public files or nested zip contents'}))
