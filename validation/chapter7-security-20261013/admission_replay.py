"""Read-only replay of genuine successful registrations on the deployed registry."""
from dataclasses import dataclass, field
import hashlib
import json
import sys
from pathlib import Path

import yaml
from eth_abi import decode, encode
from eth_utils import keccak

ROOT=Path('/home/ramon/master/Master-Thesis')
sys.path.insert(0,str(ROOT/'vita-fl-td/src'))
from vita_fl_td.clients import Chain, Budget
from vita_fl_td.config import load_config
from vita_fl_td.results import Results

HERE=Path(__file__).resolve().parent
POSITIVE=ROOT/'vita-fl-td/validation/chapter7-ephemeral-20261013-preparation'

@dataclass
class Conditions:
    scenario: str='admission-replay'
    context: dict=field(default_factory=lambda:{'boundary':'deployed-registry-read-only-eth_call',
        'positive_run_id':'1dd7476a496c433189f96ff7d221db29'})

cfg=load_config(POSITIVE/'normal-config.yaml')
record=Results(HERE/'admission-replay-chain-log-result',Conditions())
chain=Chain(cfg,Budget(600))
types=['bytes','(uint32,string,bytes)[]','bytes','address','address','string','string','bytes','bytes32','bytes']
signature='registerDeviceWithAttestedAppCompose('+','.join(types)+')'
selector=keccak(text=signature)[:4]
try:
    identity=chain.connect();registry=identity['device_registry']
    block=chain.rpc('eth_blockNumber',[])
    record.check('registry_roster_frozen',chain.call(registry,'runRosterFrozen()',['bool'],block=block)[0])
    source=POSITIVE/'normal-smew/results/abc8d51a6df44e98b509bdbf04362f78/chain-events.json'
    events=json.loads(source.read_text())
    topic='0x'+keccak(text='DeviceRegistered(address,uint256,bytes32)').hex()
    registrations=chain.rpc('eth_getLogs',[{'address':registry,'fromBlock':'0x0','toBlock':block,'topics':[topic]}])
    record.check('six_genuine_registration_events',len(registrations),6)
    observations=[]
    for i,event in enumerate(registrations):
        tx=chain.rpc('eth_getTransactionByHash',[event['transactionHash']])
        receipt=chain.rpc('eth_getTransactionReceipt',[event['transactionHash']])
        data=bytes.fromhex(tx['input'][2:])
        record.check(f'{i}:original_transaction_succeeded',receipt['status'],'0x1')
        record.check(f'{i}:recorded_admission_selector',data[:4].hex(),selector.hex())
        args=list(decode(types,data[4:]));participant=args[3].lower();action=args[4].lower()
        nonce=chain.call(registry,'registrationNonces(address)',['uint256'],[participant],['address'],block)[0]
        record.check(f'{i}:nonce_advanced_after_admission',nonce,int(event['topics'][2],16)+1)
        tests=[('exact_registration_replay',tx['from'],data,'device already registered'),
               ('wrong_enrollment_sender',participant,data,'sender/action key mismatch')]
        replacement=list(args);replacement[4]='0x'+'ab'*20;replacement[7]=b'replacement-public-key'
        tests.append(('replacement_keys_in_frozen_roster',replacement[4],selector+encode(types,replacement),'device already registered'))
        for name,sender,payload,expected in tests:
            chain.sequence+=1
            response=chain.http.post('',json={'jsonrpc':'2.0','id':chain.sequence,'method':'eth_call',
                'params':[{'to':registry,'from':sender,'data':'0x'+payload.hex()},block]},timeout=30)
            response.raise_for_status();body=response.json()
            error=(body.get('error') or {}).get('data','')
            record.check(f'{i}:{name}:reverted',isinstance(error,str) and error.startswith('0x08c379a0'))
            reason=decode(['string'],bytes.fromhex(error[10:]))[0]
            record.check(f'{i}:{name}:specific_guard',reason,expected)
        after=chain.call(registry,'registrationNonces(address)',['uint256'],[participant],['address'])[0]
        record.check(f'{i}:registration_nonce_unchanged',after,nonce)
        observations.append({'participant':participant,'action_key':action,'original_transaction_hash':event['transactionHash'],
            'calldata_sha256':hashlib.sha256(data).hexdigest(),'quote_sha256':hashlib.sha256(args[0]).hexdigest(),
            'quote_bytes':len(args[0]),'nonce_before_and_after':nonce})
    record.write('registrations.json',observations)
    record.data['status']='PASS'
    record.data['limitations']=['These are eth_call probes, not signed/mined replay transactions.',
        'Existing-device and sender guards reject before a second DCAP appraisal; no nonce-only or fresh-enrollment denial is claimed.']
except Exception as error:
    record.data['errors'].append(type(error).__name__)
finally:
    record.save();chain.close()
print(json.dumps({'status':record.data['status'],'checks':len(record.data['checks']),
                  'failed':[x['name'] for x in record.data['checks'] if not x['passed']]}))
