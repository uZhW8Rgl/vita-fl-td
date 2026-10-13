"""Run one named SMEW/SMA campaign, keeping credentials/logs private."""
import base64
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

ROOT=Path('/home/ramon/master/Master-Thesis');HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'vita-fl'))
from phala.deploy import read_environment

name=sys.argv[1]
if name not in {'ephemeral-key-lifecycle','workload-substitution','recovery','recovery-inference','cloud-components','cloud-components-confirmed','admission-replay','storage-audit'}:raise ValueError('Explicit evaluation campaign required')
v=read_environment(ROOT/'vita-fl/.env.shared',ROOT/'vita-fl/.env.phala.anvil')
env=dict(os.environ)
env.update(json.loads((HERE/'probe-token.private.json').read_text()))
for key in ['CONTROL_ADMIN_TOKEN','PHALA_CLOUD_API_KEY','SELLO_OWNER_HPKE_PRIVATE_KEY']:env[key]=v[key]
if not re.fullmatch('[a-fA-F0-9]{64}',env['SELLO_OWNER_HPKE_PRIVATE_KEY']):
    value=base64.urlsafe_b64decode(env['SELLO_OWNER_HPKE_PRIVATE_KEY']+'='*(-len(env['SELLO_OWNER_HPKE_PRIVATE_KEY'])%4))
    assert len(value)==32;env['SELLO_OWNER_HPKE_PRIVATE_KEY']=value.hex()
env['PYTHONPATH']=os.pathsep.join(str(ROOT/x) for x in ['vita-fl-td/src','vita-fl','SMEW','sustainability-measurement-agent'])
env['PATH']='/tmp/node-v24.18.0-linux-x64/bin:'+env.get('PATH','')
ui=json.loads((ROOT/'vita-fl-td/validation/chapter7-ephemeral-20261013-preparation/normal-preflight.json').read_text())['ui_origin']
attempt=sys.argv[2] if len(sys.argv)>2 else ''
if attempt and not re.fullmatch('[a-z0-9-]+',attempt):raise ValueError('Safe attempt suffix required')
work=HERE/(name+'-smew'+('-'+attempt if attempt else ''));work.mkdir(mode=0o700,exist_ok=False)
with tempfile.TemporaryDirectory(prefix='vita-security-private-') as temporary:
    netrc=Path(temporary)/'ui.netrc';netrc.touch(mode=0o600)
    netrc.write_text('machine '+urlsplit(ui).hostname+' login '+v['UI_BASIC_AUTH_USERNAME']+' password '+v['UI_BASIC_AUTH_PASSWORD']+'\n')
    env['NETRC']=str(netrc)
    args=[str(ROOT/'SMEW/.venv/bin/python'),'-m','smew','run','--campaign',str(HERE/(name+'-campaign/campaign.yaml')),
        '--workdir',str(work),'--command',str(ROOT/'sustainability-measurement-agent/.venv/bin/python')+' '+
        str(ROOT/'sustainability-measurement-agent/cli/main.py')+' run {config}','--log-dir',str(work/'supervisor-logs')]
    log=work/'smew-output.private.log';log.touch(mode=0o600)
    with log.open('w') as stream:r=subprocess.run(args,cwd=ROOT/'SMEW',env=env,stdout=stream,stderr=subprocess.STDOUT)
    print('SMEW',name,'exit',r.returncode,flush=True)
    if (work/'result.json').exists():
        result=json.loads((work/'result.json').read_text())
        print(json.dumps({'status':result['status'],'checks':len(result['checks']),
            'failed':[x['name'] for x in result['checks'] if not x['passed']]}),flush=True)
    raise SystemExit(r.returncode)
