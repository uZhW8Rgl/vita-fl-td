"""Identity-pinned whole-CVM restart; no remote execution or key export."""
import json, sys, time
from pathlib import Path
import httpx
ROOT=Path(__file__).resolve().parents[3]; HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT/'vita-fl'),str(ROOT/'vita-fl-td/src')]
from phala.deploy import read_environment
from vita_fl_td.phala_lifecycle import PhalaLifecycle

def main():
    action=sys.argv[1]; payload=json.load(sys.stdin)
    cfg=payload['configuration']; case=payload['case']; challenge=payload['challenge']
    values=read_environment(ROOT/'vita-fl/.env.shared',ROOT/'vita-fl/.env.phala.anvil')
    identity=cfg['receiver_identity']; api=PhalaLifecycle(values['PHALA_CLOUD_API_KEY'])
    try:
        metadata=api.request('GET','/cvms/'+identity['cvm_id'])
        if metadata['app_id'] != identity['app_id']: raise ValueError('Receiver identity changed')
        if action=='prepare':
            with httpx.Client(timeout=120,trust_env=False) as client:
                r=client.post(cfg['agent_url']+f"/api/sessions/{cfg['agent_session_id']}/evaluation/transport/valid_request",
                    auth=(values['UI_BASIC_AUTH_USERNAME'],values['UI_BASIC_AUTH_PASSWORD']),json={'challenge':challenge})
                r.raise_for_status(); positive=r.json()
                if positive['code']!='ACCEPTED': raise ValueError('Pre-restart positive control failed')
            api.power(identity['cvm_id'],'stop'); api.power(identity['cvm_id'],'start')
            record={'case':case,'challenge':challenge,'cvm_id':identity['cvm_id'],'app_id':identity['app_id'],
                    'provider_stop_start_confirmed':True,'positive_before':positive,'boundary':'whole workload, fresh random keys'}
            (HERE/'whole-cvm-restart.json').write_text(json.dumps(record,indent=2)+'\n')
            time.sleep(20)
            print(json.dumps({'schema_version':1,'ready':True,'case':case,'challenge':challenge}))
        elif action in {'restore','cleanup'}:
            if case=='restart_old_session':
                state=api.request('GET','/cvms/'+identity['cvm_id']+'/state')['status']
                if state!='running': api.power(identity['cvm_id'],'start')
            print(json.dumps({'schema_version':1,'restored':True,'case':case,'challenge':challenge}))
        else: raise ValueError('Unknown action')
    finally: api.close()
if __name__=='__main__': main()
