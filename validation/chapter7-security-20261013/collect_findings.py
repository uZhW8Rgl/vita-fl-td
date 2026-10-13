"""Collect terminal suite reports without copying private logs or credentials."""
import hashlib,json,zipfile
from pathlib import Path
HERE=Path(__file__).resolve().parent
runs={
'positive_ephemeral_training':HERE.parent/'chapter7-ephemeral-20261013-preparation/normal-smew',
'four_key_lifecycle':HERE/'ephemeral-key-lifecycle-smew',
'workload_substitution':HERE/'workload-substitution-smew-configured',
'native_components':HERE/'cloud-components-confirmed-smew',
'retained_plaintext':HERE/'storage-audit-smew-configured',
'recovery':HERE/'recovery-smew',
'admission_replay':HERE/'admission-replay-smew',
'recovery_inference':HERE/'recovery-inference-smew',
}
findings={'execution_stack':'SMEW -> SMA -> vita-fl-td -> Phala/RPC','runs':{},'limitations':[
'Each reported condition has one replication; assertion counts are not independent trial counts.',
'Workload policy parser uses isolated Anvil plus genuine quote appraisal, not new full on-chain DCAP enrollment.',
'Native PoP/session components do not capture production HTTP/TLS replay traffic.',
'Retained plaintext fixture is on a dedicated persistent volume, not original production-disk forensics.',
'Admission replays use eth_call and early guards, not signed/mined attack transactions.',
'Recovery does not include inference-service availability or restoration of the old ephemeral identity.'
], 'setup_attempts':[{'campaign':name,'state':'not-started','reason':'local Prometheus unavailable','path':name+'-smew'} for name in ('workload-substitution','storage-audit')]}
files=[]
for name,folder in runs.items():
    file=folder/'result.json'
    if not file.exists():
        findings['runs'][name]={'status':'PENDING','path':str(folder)};continue
    r=json.loads(file.read_text())
    findings['runs'][name]={key:r.get(key) for key in ['status','run_id','condition_id','started_at','elapsed_seconds','timings_seconds','measurement_errors']}
    findings['runs'][name].update(path=str(folder),checks=len(r['checks']),checks_passed=sum(c['passed'] for c in r['checks']),failed=[c['name'] for c in r['checks'] if not c['passed']],result_sha256=hashlib.sha256(file.read_bytes()).hexdigest())
    for filename in ['result.json','junit.xml','run-artifacts.zip']:
        p=folder/filename
        if p.exists():files.append((p,name+'/'+filename))
(HERE/'suite-findings.json').write_text(json.dumps(findings,indent=2)+'\n')
files.append((HERE/'suite-findings.json','suite-findings.json'))
for p in HERE.glob('*-config.yaml'):files.append((p,p.name))
for p in HERE.glob('*-campaign/*.yaml'):files.append((p,str(p.relative_to(HERE))))
for filename in ['probe-build-provenance.json','probe-image-pins.json','hardware-policy.json','baseline-lifecycle.json','probe-applications.json']:
    files.append((HERE/filename,filename))
for pattern in ('*.zip','*.json'):
    for p in (HERE/'reproduction').glob(pattern):files.append((p,'reproduction/'+p.name))
with zipfile.ZipFile(HERE/'suite-public-reproduction.zip','w',zipfile.ZIP_DEFLATED) as z:
    for file,name in files:
        assert '.private' not in name
        z.write(file,name)
print(json.dumps({name:{k:v.get(k) for k in ['status','checks','checks_passed','failed']} for name,v in findings['runs'].items()}))
