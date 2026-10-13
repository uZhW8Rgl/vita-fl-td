"""Deploy isolated policy once, without touching existing Phala apps."""
import json,time
from pathlib import Path
import sys
import httpx
from eth_abi import encode,decode
from eth_utils import keccak
ROOT=Path('/home/ramon/master/Master-Thesis')
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'vita-fl-td/src'))
from vita_fl_td.phala_lifecycle import manifest
images=json.loads((HERE/'probe-image-pins.json').read_text())
rpc='http://127.0.0.1:18545'
artifact=json.loads((ROOT/'vita-fl/smart_contracts/out/DeviceRegistry.sol/DeviceRegistry.json').read_text())
with httpx.Client(timeout=30,trust_env=False) as c:
    sequence=0
    def call(method,args):
        global sequence
        sequence+=1
        response=c.post(rpc,json={'jsonrpc':'2.0','id':sequence,'method':method,'params':args})
        response.raise_for_status();body=response.json()
        if 'error' in body:
            encoded=body['error'].get('data','')
            if isinstance(encoded,str) and encoded.startswith('0x08c379a0'):
                reason=decode(['string'],bytes.fromhex(encoded[10:]))[0]
                raise RuntimeError('Isolated policy rejection: '+reason[:200])
            raise RuntimeError('Isolated policy RPC '+method+' failed')
        return body['result']
    owner=call('eth_accounts',[])[0]
    def mined(tx):
        deadline=time.monotonic()+30
        while time.monotonic()<deadline:
            receipt=call('eth_getTransactionReceipt',[tx])
            if receipt is not None:return receipt
            time.sleep(.1)
        raise TimeoutError('Isolated policy transaction not mined')
    tx=call('eth_sendTransaction',[{'from':owner,'data':artifact['bytecode']['object']+encode(['bytes32'],[bytes.fromhex('13'*32)]).hex(),'gas':hex(25000000)}])
    receipt=mined(tx);assert receipt['status']=='0x1'
    registry=receipt['contractAddress']
    def policy_function(signature,types,values,outputs=None):
        payload='0x'+(keccak(text=signature)[:4]+encode(types,values)).hex()
        if outputs is not None:return decode(outputs,bytes.fromhex(call('eth_call',[{'to':registry,'data':payload},'latest'])[2:]))
        tx=call('eth_sendTransaction',[{'from':owner,'to':registry,'data':payload,'gas':hex(20000000)}])
        assert mined(tx)['status']=='0x1'
    for variant in ['approved-a','approved-b']:
        raw=json.dumps(manifest(images[variant],ephemeral=True),separators=(',',':')).encode()
        role=policy_function('workerPolicyHash(bytes)',['bytes'],[raw],['bytes32'])[0]
        policy_function('setWorkerPolicyHashAllowed(bytes32,bool)',['bytes32','bool'],[role,True])
    policy_function('setExpectedWorkerImageDigest(bytes32)',['bytes32'],[bytes.fromhex(images['approved-a'].split('sha256:')[1])])
    (HERE/'policy-registry.json').write_text(json.dumps({'rpc_url':rpc,'registry':registry,'owner':owner,'chain_id':31337,
       'boundary':'production workload-policy parser on isolated Anvil; genuine quote appraisal is external; no fresh full on-chain DCAP enrollment claimed'},indent=2)+'\n')
print('Two owned Phala probe apps and isolated workload policy prepared.',flush=True)
