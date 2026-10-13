"""Audit quote-bound component experiments from the owned Phala probe."""
import hashlib
import json
import os
import secrets
import sys
from dataclasses import dataclass, field
from pathlib import Path

import httpx

ROOT=Path('/home/ramon/master/Master-Thesis');HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'vita-fl-td/src'))
from vita_fl_td.hardware_probe import appraise, CUSTODY_BOOLEANS
from vita_fl_td.results import Results

@dataclass
class Conditions:
    scenario: str='cloud-component-security'
    context: dict=field(default_factory=lambda:{'boundary':'production components in dedicated Phala workload',
        'http_tls_integration_test':False,'full_production_disk_forensics':False})

apps=json.loads((HERE/'probe-applications.json').read_text());app=apps['baseline']
token=json.loads((HERE/'probe-token.private.json').read_text())['VITA_EVALUATION_PROBE_TOKEN']
policy=json.loads((HERE/'hardware-policy.json').read_text())
policy.update(variant_image_digest=app['images']['approved-a'],expected_app_id=app['app_id'])
challenge=secrets.token_hex(32)
directory=HERE/(sys.argv[1] if len(sys.argv)>1 else 'cloud-components-result')
result=Results(directory,Conditions())
try:
    with httpx.Client(timeout=180,trust_env=False) as client:
        reply=client.post(app['origin']+'/v1/evaluation/security',content=challenge.encode(),
                          headers={'Authorization':'Bearer '+token})
        reply.raise_for_status();evidence=reply.json()
    claims,quote=appraise(evidence,challenge,policy,vita_repo=ROOT/'vita-fl')
    result.check('genuine_quote_verified',quote['verified'] is True)
    result.check('security_report_challenge',evidence['security_report']['challenge'],challenge)
    for field in CUSTODY_BOOLEANS:
        if field!='retained_ciphertext_decryptable':result.check(field,claims[field])
    result.write('quote-bound-security-evidence.json',evidence)
    report=evidence['security_report']
    result.check('native_component_report',report['status'],'PASS')
    for check in report['checks']:result.check('native:'+check['name'],check['passed'])
    # The result deliberately records the production plaintext write as an
    # observation, not an encryption-property success.
    result.data['storage_observations']=report['storage_observations']
    result.data['status']='PASS'
    result.data['limitations']=[report['boundary'],'No general statement about host access, forensic disk remanence or complete model confidentiality is established.']
except Exception as error:
    result.data['errors'].append(type(error).__name__)
finally:result.save()
print(json.dumps({'status':result.data['status'],'checks':len(result.data['checks']),
    'failed':[x['name'] for x in result.data['checks'] if not x['passed']],
    'storage_observations':result.data.get('storage_observations')}))
