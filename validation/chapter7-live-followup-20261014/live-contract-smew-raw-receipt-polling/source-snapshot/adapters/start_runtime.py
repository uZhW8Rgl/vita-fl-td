"""Start only the two identity-pinned retained evaluation CVMs."""
import json,sys
from pathlib import Path
from datetime import datetime,timezone
ROOT=Path(__file__).resolve().parents[3];HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT/'vita-fl'),str(ROOT/'vita-fl-td/src')]
from phala.deploy import read_environment
from vita_fl_td.phala_lifecycle import PhalaLifecycle
EXPECTED={
 'cvm_NKqYrlK4':('master-thesis-contract-runtime-phala','85d2e03f6febe0ac1b62ce93e8a903aabbd8263d'),
 'cvm_EeQN0vKk':('master-thesis-ollama','bbabfb0da4f0a640e9d3bf71897cdefbeb13b0a1'),
}
v=read_environment(ROOT/'vita-fl/.env.shared',ROOT/'vita-fl/.env.phala.anvil')
api=PhalaLifecycle(v['PHALA_CLOUD_API_KEY']);report={'started_at':datetime.now(timezone.utc).isoformat(),'operations':[]}
try:
 for cvm,(name,app) in EXPECTED.items():
  m=api.request('GET','/cvms/'+cvm)
  if m.get('name')!=name or m.get('app_id','').removeprefix('app_')!=app:
   raise ValueError('Retained runtime identity changed')
  api.wait_idle(cvm,timeout=600)
  if m.get('status')=='stopped':api.request('POST','/cvms/'+cvm+'/start')
  api.wait_idle(cvm,expected='running',timeout=900)
  report['operations'].append({'cvm_id':cvm,'name':name,'app_id':app,'status':'running'})
  (HERE/'runtime-start.json').write_text(json.dumps(report,indent=2)+'\n')
  print('Running confirmed:',name,flush=True)
 report['status']='PASS'
except Exception as exc:
 report.update(status='ERROR',error_type=type(exc).__name__)
 print('Runtime start error:',type(exc).__name__,flush=True)
 raise
finally:
 (HERE/'runtime-start.json').write_text(json.dumps(report,indent=2)+'\n');api.close()
