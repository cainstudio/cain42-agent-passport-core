from __future__ import annotations
import hashlib, json, time, uuid
from typing import Any, Dict, List, Optional

def _canon(o): return json.dumps(o, sort_keys=True, separators=(',',':'), ensure_ascii=False).encode()
def _h(o): return hashlib.sha256(_canon(o)).hexdigest()

class PassportRegistry:
    def __init__(self):
        self.passports: Dict[str,Dict[str,Any]] = {}

    def issue(self, *, agent_id:str, owner:str, capabilities:List[str], ttl_seconds:int=3600, metadata:Optional[Dict[str,Any]]=None, now:Optional[float]=None) -> Dict[str,Any]:
        now = time.time() if now is None else now
        if not agent_id or not owner: raise ValueError('agent_id and owner required')
        if not isinstance(capabilities,list): raise ValueError('capabilities must be list')
        pid='pass_'+uuid.uuid4().hex[:16]
        body={'passport_id':pid,'agent_id':agent_id,'owner':owner,'capabilities':capabilities,'metadata':metadata or {},
              'issued_at':now,'expires_at':now+int(ttl_seconds),'status':'active','revoked_at':None}
        body['passport_hash']=_h(body)
        self.passports[pid]=body
        return dict(body)

    def get(self, passport_id:str) -> Dict[str,Any]:
        p=self.passports.get(passport_id)
        if not p: raise KeyError('not found')
        return dict(p)

    def revoke(self, passport_id:str, *, reason:str='revoked', now:Optional[float]=None) -> Dict[str,Any]:
        now=time.time() if now is None else now
        p=self.get(passport_id)
        p2=dict(p); p2['status']='revoked'; p2['revoked_at']=now; p2['revocation_reason']=reason
        p2['passport_hash']=_h({k:v for k,v in p2.items() if k!='passport_hash'})
        self.passports[passport_id]=p2
        return dict(p2)

    def verify(self, passport_id:str, *, capability:Optional[str]=None, now:Optional[float]=None) -> Dict[str,Any]:
        now=time.time() if now is None else now
        try: p=self.get(passport_id)
        except KeyError: return {'ok':False,'reason':'not found'}
        body={k:v for k,v in p.items() if k!='passport_hash'}
        if _h(body)!=p['passport_hash']: return {'ok':False,'reason':'hash mismatch'}
        if p['status']=='revoked': return {'ok':False,'reason':'revoked'}
        if now >= float(p['expires_at']): return {'ok':False,'reason':'expired'}
        if capability and capability not in p.get('capabilities',[]):
            return {'ok':False,'reason':'capability not granted'}
        return {'ok':True,'agent_id':p['agent_id'],'owner':p['owner'],'capabilities':p['capabilities']}

