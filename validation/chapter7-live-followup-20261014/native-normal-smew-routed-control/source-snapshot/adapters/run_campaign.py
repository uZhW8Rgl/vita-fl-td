"""Run one named live campaign through SMEW -> SMA -> TD, private credentials in memory."""
import json,sys,os,tempfile,base64,re,subprocess,shutil,hashlib
from pathlib import Path
from urllib.parse import urlsplit
ROOT=Path(__file__).resolve().parents[3];HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT/'vita-fl'),str(ROOT/'vita-fl-td/src')]
from phala.deploy import read_environment
name=sys.argv[1];attempt=sys.argv[2] if len(sys.argv)>2 else ''
if not re.fullmatch('[a-z0-9-]+',name) or (attempt and not re.fullmatch('[a-z0-9-]+',attempt)):raise ValueError('Safe campaign identifier required')
v=read_environment(ROOT/'vita-fl/.env.shared',ROOT/'vita-fl/.env.phala.anvil')
env=dict(os.environ)
for key in ('CONTROL_ADMIN_TOKEN','PHALA_CLOUD_API_KEY','SELLO_OWNER_HPKE_PRIVATE_KEY'):env[key]=v[key]
env['RATLS_ALLOWED_PLATFORM_MEASUREMENTS']=v['RATLS_ALLOWED_PLATFORM_MEASUREMENTS']
for key in ('UI_BASIC_AUTH_USERNAME','UI_BASIC_AUTH_PASSWORD'):env[key]=v[key]
for slot in range(6):
 for suffix in ('PRIVATE_KEY','ACCOUNT_ADDRESS'):env[f'W{slot}_{suffix}']=v[f'W{slot}_{suffix}']
owner=env['SELLO_OWNER_HPKE_PRIVATE_KEY']
if not re.fullmatch('[a-fA-F0-9]{64}',owner):env['SELLO_OWNER_HPKE_PRIVATE_KEY']=base64.urlsafe_b64decode(owner+'='*(-len(owner)%4)).hex()
env['PYTHONPATH']=os.pathsep.join(str(ROOT/x) for x in ('SMEW','sustainability-measurement-agent','vita-fl','vita-fl-td/src'))
env['PATH']='/tmp/node-v24.18.0-linux-x64/bin:'+env.get('PATH','')
origin=json.loads((HERE/'preflight.json').read_text())['ui_origin']
work=HERE/(name+'-smew'+('-'+attempt if attempt else ''));work.mkdir(mode=0o700,exist_ok=False)
snapshot=work/'source-snapshot';snapshot.mkdir()
fingerprints={}
for source in (ROOT/'vita-fl-td/src/vita_fl_td').glob('*.py'):
 target=snapshot/'driver'/source.name;target.parent.mkdir(exist_ok=True);shutil.copyfile(source,target)
 fingerprints[str(source.relative_to(ROOT))]=hashlib.sha256(source.read_bytes()).hexdigest()
for source in HERE.glob('*.py'):
 target=snapshot/'adapters'/source.name;target.parent.mkdir(exist_ok=True);shutil.copyfile(source,target)
 fingerprints[str(source.relative_to(ROOT))]=hashlib.sha256(source.read_bytes()).hexdigest()
(snapshot/'source-sha256.json').write_text(json.dumps(fingerprints,indent=2)+'\n')
with tempfile.TemporaryDirectory(prefix='chapter7-live-private-') as private:
 netrc=Path(private)/'ui.netrc';netrc.touch(mode=0o600)
 netrc.write_text('machine '+urlsplit(origin).hostname+' login '+v['UI_BASIC_AUTH_USERNAME']+' password '+v['UI_BASIC_AUTH_PASSWORD']+'\n')
 env['NETRC']=str(netrc)
 args=[str(ROOT/'SMEW/.venv/bin/python'),'-m','smew','run','--campaign',str(HERE/(name+'-campaign/campaign.yaml')),'--workdir',str(work),'--command',str(ROOT/'sustainability-measurement-agent/.venv/bin/python')+' '+str(ROOT/'sustainability-measurement-agent/cli/main.py')+' run {config}','--log-dir',str(work/'supervisor-logs')]
 log=work/'smew-output.private.log';log.touch(mode=0o600)
 with log.open('w') as stream:result=subprocess.run(args,cwd=ROOT/'SMEW',env=env,stdout=stream,stderr=subprocess.STDOUT,timeout=10800)
 summary={'campaign':name,'smew_exit_code':result.returncode}
 if (work/'result.json').exists():
  d=json.loads((work/'result.json').read_text());summary.update(status=d['status'],run_id=d['run_id'],checks=len(d['checks']),failed_checks=[c['name'] for c in d['checks'] if not c['passed']])
 else:summary['status']='ERROR'
 (work/'summary.json').write_text(json.dumps(summary,indent=2)+'\n');print(json.dumps(summary),flush=True)
 raise SystemExit(result.returncode)
