"""Re-run component and archived-evidence checks through SMEW -> SMA -> TD.

No deployment reset, CVM start or worker creation. The loopback HTTP endpoint
satisfies SMA's connectivity check only; measurements are deliberately empty.
Archived inference appraisal still contacts the configured genuine Phala service.
Owner capabilities are read in memory, never copied into configurations/reports.
"""
from __future__ import annotations
import argparse
import re
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import yaml

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
PYTHON = Path('/tmp/vita-fl-chapter7-followup-env/bin/python')
ENV = dict(os.environ)
ENV['PATH'] = '/tmp/node-v24.18.0-linux-x64/bin:' + ENV.get('PATH', '')
ENV['PYTHONPATH'] = os.pathsep.join(str(p) for p in (
    ROOT/'vita-fl-td/src', ROOT/'vita-fl', ROOT/'SMEW', ROOT/'sustainability-measurement-agent',
    ROOT/'sustainability-measurement-agent/.venv/lib/python3.12/site-packages',
    ROOT/'SMEW/.venv/lib/python3.12/site-packages',
))
sys.path[:0] = ENV['PYTHONPATH'].split(os.pathsep)
from vita_fl_td.evaluation_render import render

class ConnectivityOnly(BaseHTTPRequestHandler):
    def log_message(self, *_): pass
    def do_GET(self):
        if self.path != '/':
            self.send_error(404, 'No metrics configured for this execution')
            return
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(b'{"kind":"SMA-connectivity-only","measurements":[]}')


def source_hashes():
    files = sorted((ROOT/'vita-fl-td/src/vita_fl_td').glob('*.py'))
    files += [ROOT/'vita-fl/smart_contracts/test/GMStoragePenalty.t.sol']
    return {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in files}


def prepare(name, attempt):
    if name == 'components':
        config = {
            'schema_version': 1, 'scenario': 'component-security',
            'vita_repo': str(ROOT/'vita-fl'), 'td_repo': str(ROOT/'vita-fl-td'),
            'python': str(PYTHON), 'node': '/tmp/node-v24.18.0-linux-x64/bin/node',
            'forge': '/tmp/vita-fl-tools-foundry-backup-20260830/forge',
            'solc': '/tmp/vita-fl-foundry-home/.svm/0.8.34/solc-0.8.34',
            'timeout_seconds': 1800,
        }
        kind = 'component'
        context = {'environment': 'local-production-component-tests',
                   'hardware_appraisal': 'synthetic-provider-fixtures',
                   'new_case': 'positive-score decrement with idempotent same-tuple penalty'}
    else:
        prior = ROOT/'vita-fl-td/validation/chapter7-integrity-20261013'
        config = yaml.safe_load((prior/(name+'-config.yaml')).read_text())
        kind = 'evidence'
        context = {'environment': 'reassessment-of-original-Phala-evidence',
                   'new_training_execution': False,
                   'historical_authority': 'unchanged independently pinned archive policy',
                   'online_quote_appraisal': name == 'inference-mutations'}
    if name == 'inference-mutations' and attempt.startswith('cross-session'):
        config['target']['cross_session_substitution'] = True
        context['cross_substitution_scope'] = 'two authentic other sessions from the same original workflow; not different-model or live-transport substitution'
    config['context'] = {**context, 'source_sha256': source_hashes(),
                         'measurements': 'none; loopback connectivity endpoint supplies no metrics'}
    path = HERE/(name+('-'+attempt if attempt else '')+'-config.yaml')
    path.write_text(yaml.safe_dump(config, sort_keys=False))
    return kind, path


def run(name, attempt):
    kind, config = prepare(name, attempt)
    env = dict(ENV)
    if name == 'inference-mutations':
        from phala.deploy import read_environment
        values = read_environment(ROOT/'vita-fl/.env.shared', ROOT/'vita-fl/.env.phala.anvil')
        key = values['SELLO_OWNER_HPKE_PRIVATE_KEY']
        if len(key) != 64:
            key = base64.urlsafe_b64decode(key+'='*(-len(key) % 4)).hex()
        if len(bytes.fromhex(key)) != 32: raise ValueError('Owner capability format')
        env['SELLO_OWNER_HPKE_PRIVATE_KEY'] = key
    stem = name+('-'+attempt if attempt else '')
    work = HERE/(stem+'-smew')
    work.mkdir(mode=0o700, exist_ok=False)
    server = ThreadingHTTPServer(('127.0.0.1', 0), ConnectivityOnly)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        campaign = HERE/(stem+'-campaign')
        render(kind, config, campaign, 'http://127.0.0.1:'+str(server.server_port), repetitions=1)
        argv = [str(ROOT/'SMEW/.venv/bin/python'), '-m', 'smew', 'run',
                '--campaign', str(campaign/'campaign.yaml'), '--workdir', str(work),
                '--command', str(ROOT/'sustainability-measurement-agent/.venv/bin/python')+' '+
                    str(ROOT/'sustainability-measurement-agent/cli/main.py')+' run {config}',
                '--log-dir', str(work/'supervisor-logs')]
        log = work/'supervisor.private.log'
        log.touch(mode=0o600)
        with log.open('w') as stream:
            executed = subprocess.run(argv, cwd=ROOT/'SMEW', env=env, stdout=stream,
                                      stderr=subprocess.STDOUT, timeout=2200)
        report = {'campaign': name, 'smew_exit_code': executed.returncode}
        path = work/'result.json'
        if path.exists():
            result = json.loads(path.read_text())
            report.update(status=result['status'], run_id=result['run_id'],
                          checks=len(result['checks']),
                          failed_checks=[c['name'] for c in result['checks'] if not c['passed']],
                          boundary=result.get('boundary'))
        else:
            report.update(status='ERROR', reason='No authoritative driver result published')
        (HERE/(stem+'-summary.json')).write_text(json.dumps(report, indent=2)+'\n')
        print(json.dumps(report), flush=True)
        return executed.returncode
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('names', nargs='+', choices=['components','training-mutations','inference-mutations'])
    parser.add_argument('--attempt', default='')
    args = parser.parse_args()
    if args.attempt and not re.fullmatch('[a-z0-9-]+', args.attempt): raise ValueError('Safe attempt identifier required')
    names = args.names
    if set(names) - {'components','training-mutations','inference-mutations'}:
        raise ValueError('Explicit supported campaign required')
    results = [run(name, args.attempt) for name in names]
    raise SystemExit(0 if all(r == 0 for r in results) else 1)
