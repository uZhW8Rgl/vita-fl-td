"""Run the prepared single SMEW/SMA trial; keep credentials/logs private."""

import base64
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path('/home/ramon/master/Master-Thesis')
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'vita-fl'))
from phala.deploy import read_environment

campaign = HERE / 'normal-campaign/campaign.yaml'
if not campaign.is_file():
    raise SystemExit('Prepare and verify the current deployment before running.')
config = json.loads((HERE / 'normal-preflight.json').read_text())
values = read_environment(ROOT / 'vita-fl/.env.shared', ROOT / 'vita-fl/.env.phala.anvil')
environment = dict(os.environ)
for name in ['CONTROL_ADMIN_TOKEN', 'PHALA_CLOUD_API_KEY', 'SELLO_OWNER_HPKE_PRIVATE_KEY']:
    environment[name] = values[name]
owner = environment['SELLO_OWNER_HPKE_PRIVATE_KEY']
if not re.fullmatch(r'[0-9a-fA-F]{64}', owner):
    decoded = base64.urlsafe_b64decode(owner + '=' * (-len(owner) % 4))
    assert len(decoded) == 32
    environment['SELLO_OWNER_HPKE_PRIVATE_KEY'] = decoded.hex()
environment['PYTHONPATH'] = os.pathsep.join(str(p) for p in
    [ROOT / 'vita-fl-td/src', ROOT / 'vita-fl', ROOT / 'sustainability-measurement-agent', ROOT / 'SMEW'])
environment['PATH'] = '/tmp/node-v24.18.0-linux-x64/bin:' + environment.get('PATH', '')
work = HERE / 'normal-smew'
work.mkdir(mode=0o700, exist_ok=False)
with tempfile.TemporaryDirectory(prefix='vita-ephemeral-private-') as temporary:
    credentials = Path(temporary) / 'ui.netrc'
    credentials.touch(mode=0o600)
    credentials.write_text('machine ' + urlsplit(config['ui_origin']).hostname + ' login ' + values['UI_BASIC_AUTH_USERNAME'] +
                           ' password ' + values['UI_BASIC_AUTH_PASSWORD'] + '\n')
    environment['NETRC'] = str(credentials)
    command = [str(ROOT / 'SMEW/.venv/bin/python'), '-m', 'smew', 'run',
               '--campaign', str(campaign), '--workdir', str(work), '--command',
               str(ROOT / 'sustainability-measurement-agent/.venv/bin/python') + ' ' +
               str(ROOT / 'sustainability-measurement-agent/cli/main.py') + ' run {config}',
               '--log-dir', str(work / 'supervisor-logs')]
    log_path = work / 'smew-output.private.log'
    with log_path.open('x') as log:
        os.chmod(log_path, 0o600)
        result = subprocess.run(command, cwd=ROOT / 'SMEW', env=environment, stdout=log, stderr=subprocess.STDOUT)
    print('SMEW exit:', result.returncode, 'report directory:', work, flush=True)
    # Do not echo application logs or export owner private keys.
    reports = []
    for path in sorted(work.rglob('result.json')):
        try:
            record = json.loads(path.read_text())
            reports.append({'file': str(path.relative_to(work)), 'status': record.get('status'),
                            'scenario': record.get('scenario'), 'run_id': record.get('run_id')})
        except (ValueError, OSError):
            pass
    print(json.dumps(reports), flush=True)
    raise SystemExit(result.returncode)
