"""Wait for the two authorized jobs, then prepare the read-only preflight."""

import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
expected = {38364769658: 115224247473, 38364769560: 115224251540, 38378446531: 115233371174}
final_job = 115233371174
deadline = time.monotonic() + 5400
last = None

def credential():
    result = subprocess.run(['git', 'credential', 'fill'], input='protocol=https\nhost=github.com\n\n',
                            text=True, capture_output=True, cwd=ROOT / 'vita-fl',
                            env=dict(os.environ, GIT_TERMINAL_PROMPT='0'))
    if result.returncode:
        raise RuntimeError('Local GitHub authentication unavailable.')
    values = dict(line.split('=', 1) for line in result.stdout.splitlines() if '=' in line)
    if not values.get('password'):
        raise RuntimeError('Local GitHub authentication unavailable.')
    return values['password']

while time.monotonic() < deadline:
    token = credential()
    statuses = []
    for run, job_id in expected.items():
        request = urllib.request.Request(f'https://api.github.com/repos/uZhW8Rgl/vita-fl/actions/runs/{run}/jobs',
                  headers={'Authorization': 'Bearer ' + token, 'Accept': 'application/vnd.github+json',
                           'X-GitHub-Api-Version': '2022-11-28'})
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                data = json.load(response)
        except urllib.error.HTTPError as error:
            raise SystemExit(f'GitHub job status unavailable (HTTP {error.code}); no experiment started.')
        job = next((j for j in data['jobs'] if j['id'] == job_id), None)
        if job is None:
            raise SystemExit('Expected deployment attempt changed; no experiment started.')
        statuses.append({'run': run, 'job': job_id, 'status': job['status'], 'conclusion': job['conclusion']})
    if statuses != last:
        print(json.dumps(statuses), flush=True)
        last = statuses
    if any(j['job'] == final_job and j['status'] == 'completed' and j['conclusion'] != 'success' for j in statuses):
        raise SystemExit('Final gateway-corrected deployment failed; no experiment started.')
    # Earlier attempts remain recorded as failed. Only the final corrected
    # deployment plus the actual worker/control pins can establish readiness.
    if all(j['status'] == 'completed' for j in statuses) and any(
        j['job'] == final_job and j['conclusion'] == 'success' for j in statuses
    ):
        (HERE / 'deployment-reruns.json').write_text(json.dumps(statuses, indent=2) + '\n')
        raise SystemExit(subprocess.run([sys.executable, str(HERE / 'prepare_normal.py')]).returncode)
    time.sleep(30)
raise SystemExit('Waiting for authorized deployments timed out; no experiment started.')
