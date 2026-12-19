import pytest
from agentpassport.engine import PassportRegistry

def test_issue_verify():
    r=PassportRegistry()
    p=r.issue(agent_id='agent1', owner='acme', capabilities=['read','write'], ttl_seconds=60, now=100)
    v=r.verify(p['passport_id'], capability='read', now=120)
    assert v['ok'] is True and v['agent_id']=='agent1'


def test_expired_revoked_capability():
    r=PassportRegistry()
    p=r.issue(agent_id='a', owner='o', capabilities=['read'], ttl_seconds=10, now=100)
    assert r.verify(p['passport_id'], now=111)['ok'] is False
    p2=r.issue(agent_id='b', owner='o', capabilities=['read'], ttl_seconds=100, now=100)
    r.revoke(p2['passport_id'], now=101)
    assert r.verify(p2['passport_id'], now=102)['reason']=='revoked'
    p3=r.issue(agent_id='c', owner='o', capabilities=['read'], ttl_seconds=100, now=100)
    assert r.verify(p3['passport_id'], capability='admin', now=101)['ok'] is False


def test_tamper_and_stress():
    r=PassportRegistry()
    ids=[]
    for i in range(500):
        ids.append(r.issue(agent_id=f'a{i}', owner='o', capabilities=['read'], ttl_seconds=9999, now=0)['passport_id'])
    assert all(r.verify(pid, capability='read', now=1)['ok'] for pid in ids[::50])
    # tamper
    pid=ids[0]
    r.passports[pid]['owner']='evil'
    assert r.verify(pid, now=1)['ok'] is False
