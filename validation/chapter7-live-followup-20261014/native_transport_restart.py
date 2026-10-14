"""Quote-bound native-process restart within the actual SMEW transport suite."""
import json,sys
from pathlib import Path
import httpx
ROOT=Path(__file__).resolve().parents[3];HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'vita-fl-td/src'))
from vita_fl_td import cloud_agent_bridge as cloud
from vita_fl_td.native_receiver_control import restart,command

payload=json.load(sys.stdin);cfg=payload['configuration'];case=payload['case'];challenge=payload['challenge']
if sys.argv[1]=='prepare':
    with httpx.Client(timeout=180,trust_env=False,follow_redirects=False) as client:
        reply=client.post(cfg['agent_url']+f"/api/sessions/{cfg['agent_session_id']}/evaluation/transport/valid_request",
              auth=cloud._credentials(cfg['agent_url']),json={'challenge':challenge});reply.raise_for_status()
        positive=reply.json()
        if positive['code']!='ACCEPTED':raise ValueError('Fresh pre-restart positive control unavailable')
    proof=restart(cfg,HERE/'native-receiver-control-evidence'/challenge)
    if proof['before']['claims']['pid']==proof['after']['claims']['pid']:raise ValueError('Receiver process not replaced')
    print(json.dumps({'schema_version':1,'ready':True,'case':case,'challenge':challenge}))
elif sys.argv[1] in {'restore','cleanup'}:
    if case=='restart_old_session':
        restored=command(cfg,'none')
        if restored['claims']['mode']!='none':raise ValueError('Neutral receiver mode not confirmed')
    print(json.dumps({'schema_version':1,'restored':True,'case':case,'challenge':challenge}))
else:raise ValueError('Unknown bounded operation')
