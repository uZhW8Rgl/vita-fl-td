"""Reconstruct the isolated interpreter from retained local environments.

Install project dependencies normally if these local environments are absent.
The path file makes the driver available after SMA strips PYTHONPATH.
"""
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[3]
BASE_PYTHON = Path('/tmp/vita-fl-ci-python/cpython-3.12.14-linux-x86_64-gnu/bin/python3.12')
ENV = Path('/tmp/vita-fl-chapter7-followup-env')
PATHS = [Path('/tmp/vita-fl-ci-quality312/lib/python3.12/site-packages')]
PATHS += [ROOT/repo/'.venv/lib/python3.12/site-packages' for repo in
          ('sustainability-measurement-agent','SMEW','vita-fl-td')]
PATHS += [ROOT/'vita-fl-td/src', ROOT/'vita-fl', ROOT/'SMEW', ROOT/'sustainability-measurement-agent']
if not BASE_PYTHON.is_file() or not all(p.is_dir() for p in PATHS):
    raise RuntimeError('Retained local interpreters/dependencies unavailable; install project dependencies first')
if not ENV.exists():
    subprocess.run([str(BASE_PYTHON),'-m','venv',str(ENV)],check=True)
(ENV/'lib/python3.12/site-packages/chapter7-existing-environments.pth').write_text(
    '\n'.join(map(str,PATHS))+'\n')
print(ENV/'bin/python')
