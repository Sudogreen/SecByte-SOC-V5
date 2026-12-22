"""Authenticated, local-only ingestion of minimized macOS event summaries."""
from datetime import datetime, timedelta, timezone
from typing import Literal
from pydantic import BaseModel, Field, ConfigDict
from sqlalchemy import select
from app.models import Agent, Asset, AssetStatus, SecurityEvent, SecurityEventSeverity as S, Alert
from app.stream import Progress
from app.detection import uid

SOURCE = 'macOS Direct'
PREFIX = 'mac-direct:'
RULES = {
    'sudo_activity': ('macOS · sudo activity', S.INFORMATIONAL),
    'sudo_failure': ('macOS · sudo authentication or policy failure', S.LOW),
    'ssh_success': ('macOS · SSH authentication accepted', S.INFORMATIONAL),
    'ssh_failure': ('macOS · SSH authentication failed', S.LOW),
    'session_login': ('macOS · Session login notification', S.INFORMATIONAL),
    'session_logout': ('macOS · Session logout notification', S.INFORMATIONAL),
    'gatekeeper_rejection': ('macOS · Gatekeeper rejection indicator', S.MEDIUM),
    'malware_indicator': ('macOS · XProtect malware indicator', S.HIGH),
}

# Risk is a local triage heuristic, not probability or proof of compromise.
BASE_RISK = {
    'sudo_activity': (10, 'Routine sudo activity; authentication outcome is not established.'),
    'session_login': (10, 'Session login notification alone is not suspicious.'),
    'session_logout': (5, 'Routine session logout notification.'),
    'ssh_success': (15, 'SSH acceptance alone is not evidence of misuse.'),
    'sudo_failure': (25, 'Sudo authentication or policy failure; verify the local context.'),
    'ssh_failure': (25, 'SSH authentication failure; may be benign.'),
    'gatekeeper_rejection': (50, 'Gatekeeper rejection indicator; review the blocked item locally.'),
    'malware_indicator': (75, 'XProtect malware indicator; review the original local evidence urgently.'),
}
FAILURES = {'sudo_failure', 'ssh_failure'}
WINDOW = timedelta(minutes=5)


def risk_level(score):
    return (S.CRITICAL if score >= 80 else S.HIGH if score >= 60 else
            S.MEDIUM if score >= 40 else S.LOW if score >= 20 else S.INFORMATIONAL)


def assess(kind, count=1):
    base, reason = BASE_RISK[kind]
    score = base
    if kind in FAILURES and count >= 3:
        score = min(70, base + min(45, (count - 1) * 8))
        reason += f' {count} distinct same-category log summaries in five minutes on this asset; summaries are not necessarily distinct attempts.'
    return {'score': score, 'base': base, 'reason': reason, 'count': count,
            'model': 'mac-direct-v1.2', 'historical': False}


def risk_for_event(event):
    if event.source != SOURCE:
        return None
    data = event.sanitized_details or {}
    if isinstance(data.get('risk'), dict):
        return data['risk']
    kind = data.get('kind')
    if kind not in BASE_RISK:
        return None
    value = assess(kind)
    value['historical'] = True
    value['reason'] += ' Historical event: base score only; no retrospective correlation.'
    return value


def aware(t):
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)

class Record(BaseModel):
    model_config = ConfigDict(extra='forbid')
    id: str = Field(pattern=r'^[a-f0-9]{64}$')
    timestamp: datetime
    kind: Literal['sudo_activity','sudo_failure','ssh_success','ssh_failure','session_login','session_logout','gatekeeper_rejection','malware_indicator']

class MacBatch(BaseModel):
    model_config = ConfigDict(extra='forbid')
    records: list[Record] = Field(max_length=100)

async def ingest(db, agent, asset, batch, at):
    name = PREFIX + asset.id
    state = await db.get(Progress, name)
    if not state:
        state = Progress(name=name, data={})
        db.add(state)
    stats = dict(state.data)
    received = alerts = rejected = 0
    rows = {}
    for r in batch.records:
        if r.timestamp.tzinfo is None or r.timestamp < at - timedelta(days=1) or r.timestamp > at + timedelta(minutes=5):
            rejected += 1
            continue
        rows[uid(SOURCE, asset.id, r.id)] = r
    existing = set((await db.scalars(select(SecurityEvent.id).where(SecurityEvent.id.in_(list(rows))))).all()) if rows else set()
    recent = []
    if rows:
        start = min(r.timestamp for r in rows.values()) - WINDOW
        end = max(r.timestamp for r in rows.values())
        recent = list((await db.scalars(select(SecurityEvent).where(
            SecurityEvent.asset_id == asset.id, SecurityEvent.is_demo == False,
            SecurityEvent.source == SOURCE,
            SecurityEvent.timestamp >= start, SecurityEvent.timestamp <= end,
            SecurityEvent.category.in_([RULES[k][0] for k in FAILURES]),
        ))).all())
    prior = [(aware(e.timestamp), (e.sanitized_details or {}).get('kind')) for e in recent]
    for ident,r in sorted(rows.items(), key=lambda item: item[1].timestamp):
        if ident in existing:
            continue
        title, _ = RULES[r.kind]
        count = 1
        if r.kind in FAILURES:
            count += sum(k == r.kind and r.timestamp - WINDOW <= t <= r.timestamp for t,k in prior)
            prior.append((r.timestamp, r.kind))
        risk = assess(r.kind, count)
        severity = risk_level(risk['score'])
        detail = 'Selected macOS unified log indicator · ' + r.kind + ' · Raw message not collected.'
        event = SecurityEvent(id=ident, asset_id=asset.id, is_demo=False, timestamp=r.timestamp, source=SOURCE, category=title, severity=severity, description=detail, sanitized_details={'kind':r.kind, 'risk':risk})
        db.add(event)
        received += 1
        if severity in (S.MEDIUM,S.HIGH,S.CRITICAL):
            # One alert per same failure category per window; other indicators remain visible.
            if r.kind in FAILURES:
                last = (await db.scalars(select(Alert).where(
                    Alert.asset_id == asset.id, Alert.is_demo == False, Alert.source == SOURCE,
                    Alert.title == title, Alert.timestamp >= r.timestamp - WINDOW,
                    Alert.timestamp <= r.timestamp, Alert.severity == severity,
                ).limit(1))).first()
                if last:
                    continue
            db.add(Alert(asset_id=asset.id, is_demo=False, title=title, description=detail, source=SOURCE, severity=severity, timestamp=r.timestamp, trigger_event=event, recommended_action='Review the original local event and confirm context before responding.'))
            alerts += 1
            await db.flush()
    for k,v in [('received',received),('alerts',alerts),('rejected',rejected)]:
        stats[k] = stats.get(k,0)+v
    stats['checked'] = at.isoformat()
    state.data = stats
    agent.last_seen = asset.last_heartbeat = at
    asset.status = AssetStatus.ONLINE
    await db.commit()
    return {'ok':True,'received':received,'alerts':alerts,'rejected':rejected}

async def feed_status(db, wazuh):
    states = (await db.scalars(select(Progress).where(Progress.name.like(PREFIX+'%')))).all()
    if not states:
        return dict(wazuh)
    now = datetime.now(timezone.utc)
    valid = []
    for row in states:
        asset_id = row.name[len(PREFIX):]
        active = await db.scalar(select(Agent.id).where(Agent.asset_id==asset_id, Agent.status=='active'))
        if active and row.data.get('checked') and now-datetime.fromisoformat(row.data['checked']) < timedelta(seconds=60):
            valid.append(row)
    result = dict(wazuh)
    wazuh_online = wazuh.get('state') == 'Receiving'
    label = 'macOS Direct' + (' (offline)' if not valid else '')
    result['manager'] = (str(wazuh.get('manager'))+' + ' if wazuh.get('manager') else '') + label
    if wazuh.get('manager')=='Local test':
        result['manager']='Local test'
    result['state'] = 'Receiving' if valid or wazuh_online else 'Offline'
    timestamps = [r.data['checked'] for r in states if r.data.get('checked')]
    if wazuh.get('checked'):
        timestamps.append(wazuh['checked'])
    if timestamps:
        result['checked'] = max(timestamps)
    for key in ('received','alerts','rejected'):
        result[key] = wazuh.get(key,0) + sum(r.data.get(key,0) for r in states)
    return result
