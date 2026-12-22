from datetime import datetime, timedelta, timezone
from test_console import client, snapshot, P
from app.mac_direct import assess, risk_level
from app.models import SecurityEventSeverity as S


def test_scores():
    assert assess('sudo_activity')['score'] == 10
    assert risk_level(10) == S.INFORMATIONAL
    assert risk_level(25) == S.LOW
    assert risk_level(50) == S.MEDIUM
    assert risk_level(75) == S.HIGH
    assert risk_level(80) == S.CRITICAL
    assert assess('ssh_failure', 100)['score'] == 70
    assert assess('sudo_activity', 100)['score'] == 10


def test_risk_flow(client):
    c=client
    assert c.post(P+'assets?demo=false',json={'name':'MAC01','kind':'Workstation','zone':'Lab','ip':'127.0.0.1'}).is_success
    aid=snapshot(c,'false')['assets'][0]['id']
    key=c.post(P+'agents/'+aid+'/key').json()['key']
    headers={'Authorization':'Bearer '+key}
    stamp=datetime.now(timezone.utc)-timedelta(seconds=20)
    records=[{'id':format(i+1,'064x'),'timestamp':(stamp+timedelta(seconds=i)).isoformat(),'kind':'ssh_failure'} for i in range(7)]
    records.append({'id':'a'*64,'timestamp':stamp.isoformat(),'kind':'sudo_activity'})
    post=lambda rs:c.post(P+'agents/macos-events',json={'records':rs},headers=headers)
    assert post(records).json()=={'ok':True,'received':8,'alerts':2,'rejected':0}
    assert post(records).json()['received']==0
    snap=snapshot(c,'false')
    scores=sorted(e['risk']['score'] for e in snap['events'])
    assert scores==[10,25,25,41,49,57,65,70]
    assert sorted(a['risk']['score'] for a in snap['alerts'])==[41,65]
    assert all(e['risk']['model']=='mac-direct-v1.2' for e in snap['events'])
    assert not any(e['source']=='macOS Direct' for e in snapshot(c)['events'])
