from pathlib import Path
import os, subprocess, sys, tempfile, base64, re
from urllib.parse import urlsplit

root = Path('/home/ramon/master/Master-Thesis')
sys.path.insert(0, str(root / 'vita-fl'))
from phala.deploy import read_environment

out = Path(Path('/tmp/vita-chapter7-lifecycle-directory.txt').read_text())
probe_tokens = __import__('json').loads((out/'probe-token.private.json').read_text())
origin = Path('/tmp/vita-chapter7-ui-origin.txt').read_text()
values = read_environment(root/'vita-fl/.env.shared', root/'vita-fl/.env.phala.anvil')
environment = dict(os.environ)
environment.update(probe_tokens)
for name in ('CONTROL_ADMIN_TOKEN', 'PHALA_CLOUD_API_KEY', 'SELLO_OWNER_HPKE_PRIVATE_KEY'):
    if values.get(name):
        environment[name] = values[name]
owner = environment.get('SELLO_OWNER_HPKE_PRIVATE_KEY', '')
if owner and not re.fullmatch(r'[0-9a-fA-F]{64}', owner):
    raw = base64.urlsafe_b64decode(owner + '=' * (-len(owner) % 4))
    if len(raw) != 32:
        raise ValueError('Invalid local owner-key encoding')
    environment['SELLO_OWNER_HPKE_PRIVATE_KEY'] = raw.hex()
environment['PYTHONPATH'] = os.pathsep.join(str(p) for p in
    (root/'vita-fl-td/src', root/'vita-fl', root/'sustainability-measurement-agent', root/'SMEW'))
environment['PATH'] = '/tmp/node-v24.18.0-linux-x64/bin:/home/ramon/.local/bin:' + environment.get('PATH', '')
with tempfile.TemporaryDirectory(prefix='vita-chapter7-private-') as temporary:
    credentials = Path(temporary)/'ui.netrc'
    credentials.touch(mode=0o600)
    credentials.write_text('machine '+urlsplit(origin).hostname+' login '+values['UI_BASIC_AUTH_USERNAME']+
                           ' password '+values['UI_BASIC_AUTH_PASSWORD']+'\n')
    environment['NETRC'] = str(credentials)
    campaign = Path(sys.argv[1])
    work = out / sys.argv[2]
    work.mkdir(mode=0o700, exist_ok=True)
    command = [str(root/'SMEW/.venv/bin/python'), '-m', 'smew', 'run', '--campaign', str(campaign),
               '--workdir', str(work), '--command',
               str(root/'sustainability-measurement-agent/.venv/bin/python')+' '+
               str(root/'sustainability-measurement-agent/cli/main.py')+' run {config}',
               '--log-dir', str(work/'supervisor-logs')]
    with (work/'smew-output.private.log').open('w') as log:
        os.chmod(log.name, 0o600)
        result = subprocess.run(command, cwd=root/'SMEW', env=environment, stdout=log, stderr=subprocess.STDOUT)
    print('SMEW execution exit:', result.returncode, 'reports:', work, flush=True)
    print((work/'smew-output.private.log').read_text()[-3500:], flush=True)
    raise SystemExit(result.returncode)
