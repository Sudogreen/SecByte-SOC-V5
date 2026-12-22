"""One native Wazuh reader. Database changes and the archive cursor commit together."""

import asyncio, sys, json, os, ipaddress, hashlib, re, logging
from pathlib import Path
from datetime import datetime, timezone, timedelta
from sqlalchemy import select, Column, String, JSON
from app.models import (
    Base,
    Asset,
    AssetCategory,
    AssetStatus,
    SecurityEvent,
    SecurityEventSeverity as S,
    Alert,
)
from app.detection import correlate, uid, Signal


class Progress(Base):
    __tablename__ = "archive_progress"
    name = Column(String, primary_key=True)
    data = Column(JSON, nullable=False)


EVENTS = {
    "4624": "Successful logon",
    "4625": "Failed logon",
    "4634": "Logoff",
    "4648": "Explicit credentials used",
    "4672": "Special privileges assigned",
    "4688": "Process created",
    "4720": "Account created",
    "4722": "Account enabled",
    "4725": "Account disabled",
    "4726": "Account deleted",
    "4728": "Global group member added",
    "4729": "Global group member removed",
    "4732": "Local group member added",
    "4733": "Local group member removed",
    "4738": "Account changed",
    "4740": "Account locked",
    "4756": "Universal group member added",
    "4768": "Kerberos ticket requested",
    "4769": "Service ticket requested",
    "4771": "Kerberos pre-authentication failed",
    "4776": "Credential validation",
    "1102": "Audit log cleared",
}
DIRECT = {"1102": 13, "4740": 8, "4726": 8, "4728": 7, "4732": 7, "4756": 7}


def now():
    return datetime.now(timezone.utc)


def valid_ip(raw):
    try:
        return str(ipaddress.ip_address(raw))
    except ValueError:
        return ""


def label(r):
    return re.sub("[^a-zA-Z0-9_.-]", "_", r["host"])[:63] or "Wazuh-host"


def describe(r):
    return " · ".join(
        f"{k}={r[k]}"
        for k in (
            "agent",
            "channel",
            "event",
            "record",
            "user",
            "source",
            "actor",
            "member",
            "rule",
            "description",
        )
        if r.get(k)
    )


async def persist(db, manager, frame):
    if len(frame["items"]) > 100:
        raise ValueError()
    state = await db.get(Progress, manager)
    if not state:
        state = Progress(name=manager, data={})
        db.add(state)
    stats = dict(state.data)
    items = {uid(manager, r["uid"]): r for r in frame["items"]}
    if items:
        for key in (
            await db.scalars(
                select(SecurityEvent.id).where(SecurityEvent.id.in_(list(items)))
            )
        ).all():
            items.pop(key)
    assets = (
        {
            a.hostname.lower(): a
            for a in (
                await db.scalars(select(Asset).where(Asset.is_demo == False))
            ).all()
        }
        if items
        else {}
    )
    grouped = {}
    direct = []
    new = 0
    rejected = frame["rejected"]
    for ident, r in items.items():
        at = datetime.fromisoformat(r["time"])
        if at > now() + timedelta(minutes=5) or at.year < 1970:
            rejected += 1
            continue
        name = label(r)
        group = r["agent"] or name
        tag = "wazuh:" + manager + ":" + group
        host = next((a for a in assets.values() if tag in (a.tags or [])), None)
        if host is None:
            host = assets.get(name.lower())
            if host and any(x.startswith("wazuh:") for x in host.tags or []):
                name = name[:50] + "-" + hashlib.sha256(tag.encode()).hexdigest()[:10]
                host = assets.get(name.lower())
            if not host:
                host = Asset(
                    hostname=name,
                    category=AssetCategory.WINDOWS_SERVER
                    if r["event"] and name.upper().startswith("DC")
                    else AssetCategory.OTHER,
                    department="Wazuh",
                    ip_address=valid_ip(r["ip"]) or valid_ip(name) or "Unknown",
                    is_demo=False,
                    status=AssetStatus.OFFLINE,
                    tags=[tag],
                )
                db.add(host)
                await db.flush()
                assets[name.lower()] = host
            else:
                host.tags = [*(host.tags or []), tag]
        eid = r["event"]
        level = max(r["level"], DIRECT.get(eid, 0))
        sev = (
            S.CRITICAL
            if level >= 13
            else S.HIGH
            if level >= 10
            else S.MEDIUM
            if level >= 7
            else S.LOW
            if level >= 4
            else S.INFORMATIONAL
        )
        title = EVENTS.get(eid) or r["description"] or r["channel"] + " event"
        if eid:
            title = f"{eid} · {title}"
        detail = describe(r)
        signal = None
        if eid in ("4624", "4625") and r["user"] and valid_ip(r["source"]):
            signal = Signal(
                kind="login_failure" if eid == "4625" else "login_success",
                user=r["user"],
                src=r["source"],
                timestamp=at,
                event_id=ident,
            )
        record = SecurityEvent(
            id=ident,
            is_demo=False,
            asset_id=host.id,
            category=title,
            description=detail,
            source="Wazuh Live",
            timestamp=at,
            severity=sev,
            sanitized_details=signal.model_dump(mode="json") if signal else {},
        )
        if signal:
            grouped.setdefault(host, []).append(record)
        else:
            db.add(record)
        if level >= 7:
            direct.append(
                Alert(
                    asset_id=host.id,
                    is_demo=False,
                    title=title,
                    description=detail,
                    source="Wazuh Live",
                    severity=sev,
                    timestamp=at,
                    trigger_event_id=ident,
                )
            )
            new += 1
    # Flush all event rows before their alert foreign keys on PostgreSQL.
    for host, records in grouped.items():
        _, hits = await correlate(db, host, [], prepared=records)
        new += hits
    await db.flush()
    db.add_all(direct)
    for k, delta in dict(
        rejected=rejected,
        received=len(items) - rejected + frame["rejected"],
        alerts=new,
        rotations=int(frame["rotation"]),
    ).items():
        stats[k] = stats.get(k, 0) + delta
    stats["cursor"] = frame["cursor"]
    if items:
        stats["last"] = now().isoformat()
    if frame["cursor"] != state.data.get("cursor") or frame["rotation"] or rejected:
        state.data = stats
        await db.commit()
    return stats


class Collector:
    def __init__(self):
        self.info = {"state": "Not configured"}

    async def connect(self, make, manager, cmd):
        async with make() as db:
            saved = await db.get(Progress, manager)
            cursor = saved.data["cursor"] if saved else {}
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
            limit=2**21,
        )
        try:
            proc.stdin.write(json.dumps(cursor).encode() + b"\n")
            while True:
                raw = await asyncio.wait_for(proc.stdout.readline(), timeout=25)
                if not raw:
                    raise ConnectionError()
                frame = json.loads(raw)
                async with make() as db:
                    stats = await persist(db, manager, frame)
                self.info = {
                    **stats,
                    "state": "Receiving",
                    "checked": now().isoformat(),
                    "manager": manager,
                }
                proc.stdin.write(b"ok\n")
                await proc.stdin.drain()
        finally:
            if proc.returncode is None:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
            await proc.wait()

    async def run(self, make):
        config = os.environ.get("SECBYTE_STREAM_CONFIG")
        if not config:
            return
        root = Path(config).parent
        while True:
            try:
                if not Path(config).is_file():
                    self.info = {"state": "Not configured"}
                    await asyncio.sleep(3)
                    continue
                cfg = json.loads(Path(config).read_text())
                if "file" in cfg:
                    manager = "Local test"
                    reader = (
                        Path(__file__).resolve().parents[2] / "bridge" / "reader.py"
                    )
                    cmd = [
                        sys.executable,
                        "-I",
                        "-u",
                        "-c",
                        "import runpy,sys,pathlib; runpy.run_path(sys.argv[1])['stream'](pathlib.Path(sys.argv[2]),sys.stdin,sys.stdout)",
                        str(reader),
                        cfg["file"],
                    ]
                else:
                    manager = str(ipaddress.IPv4Address(cfg["host"]))
                    cmd = [
                        "ssh",
                        "-F",
                        "/dev/null",
                        "-T",
                        "-oBatchMode=yes",
                        "-oStrictHostKeyChecking=yes",
                        "-oIdentitiesOnly=yes",
                        "-oConnectTimeout=8",
                        "-oServerAliveInterval=10",
                        "-i",
                        str(root / "reader_key"),
                        "secbyte-feed@" + manager,
                    ]
                self.info.update(state="Connecting", manager=manager)
                await self.connect(make, manager, cmd)
            except Exception as e:
                logging.warning(
                    "SecByte collector paused (%s), retrying in 5 s", type(e).__name__
                )
                self.info.update(state="Retrying")
                await asyncio.sleep(5)


collector = Collector()
