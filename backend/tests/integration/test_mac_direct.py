from datetime import datetime, timezone, timedelta
from test_console import client, snapshot, P


def test_mac_direct_ingestion(client):
    c = client
    assert c.post(P+'assets?demo=false', json={'name':'MAC01','kind':'Workstation','zone':'Lab','ip':'127.0.0.1'}).is_success
    aid = snapshot(c,'false')['assets'][0]['id']
    path = P+'agents/'+aid+'/key'
    key = c.post(path).json()['key']
    endpoint = P+'agents/macos-events'
    stamp = datetime.now(timezone.utc).isoformat()
    batch = {'records':[{'id':'a'*64,'timestamp':stamp,'kind':'sudo_activity'}, {'id':'b'*64,'timestamp':stamp,'kind':'gatekeeper_rejection'}]}
    headers = {'Authorization':'Bearer '+key}
    assert c.post(endpoint,json=batch).status_code == 401
    result = c.post(endpoint,json=batch,headers=headers)
    assert result.json() == {'ok':True,'received':2,'alerts':1,'rejected':0}
    assert c.post(endpoint,json=batch,headers=headers).json()['received']==0
    assert c.post(endpoint,json={'records':[]},headers=headers).is_success
    assert c.post(endpoint,json={'records':[dict(batch['records'][0],raw='not allowed')]},headers=headers).status_code==422
    bad = dict(batch['records'][0], id='c'*64, timestamp=(datetime.now(timezone.utc)+timedelta(hours=1)).isoformat())
    assert c.post(endpoint,json={'records':[bad]},headers=headers).json()['rejected']==1
    data=snapshot(c,'false')
    assert data['feed']['received']==2 and data['feed']['state']=='Receiving'
    assert len([x for x in data['events'] if x['source']=='macOS Direct'])==2
    assert len([x for x in data['alerts'] if x['source']=='macOS Direct'])==1
    assert not [x for x in snapshot(c)['events'] if x['source']=='macOS Direct']
    assert c.post(path+'?revoke=true').is_success
    assert c.post(endpoint,json=batch,headers=headers).status_code==401
    assert snapshot(c,'false')['feed']['state']=='Offline'
