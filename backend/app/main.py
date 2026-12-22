"""Single-operator SecByte lab. One origin for the static UI and API."""

import asyncio
from app.stream import collector
from app.mac_direct import MacBatch, ingest as mac_ingest, feed_status as mac_feed_status, risk_for_event as mac_risk_for_event
import random
import csv, hashlib, io, ipaddress, math, os, secrets
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal
from fastapi import (
    FastAPI,
    Request,
    Response,
    Depends,
    HTTPException,
    APIRouter,
    Header,
)
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy import select, delete, func
from starlette.middleware.trustedhost import TrustedHostMiddleware
from reportlab.pdfgen.canvas import Canvas
from app.models import (
    Base,
    Asset,
    AssetCategory,
    AssetStatus,
    Alert,
    AlertStatus,
    SecurityEventSeverity as Severity,
    SecurityEvent,
    Incident,
    IncidentStatus,
    IncidentPriority,
    IncidentAlert,
    User,
    UserSession,
    LoginHistory,
    SystemMetric,
    AuditLog,
    Agent,
)
from app.core.database import AsyncSessionLocal, engine, get_db
from app.core.security import verify_password
from app.core.init_db import init_db_data
from app.core.config import settings
from app.detection import Batch, Signal, Finding, correlate, RULES, training


def now():
    return datetime.now(timezone.utc)


def utc(t):
    return t.replace(tzinfo=timezone.utc) if t and not t.tzinfo else t


def digest(t):
    return hashlib.sha256(t.encode()).hexdigest()


def log(db, demo, action):
    db.add(
        AuditLog(username="admin", category="demo" if demo else "live", action=action)
    )


def event(db, demo, host, title, level, source, at, desc, notify=True):
    e = SecurityEvent(
        asset_id=host.id,
        source=source,
        category=title,
        severity=level,
        description=desc,
        is_demo=demo,
        timestamp=at,
    )
    db.add(e)
    if notify:
        a = Alert(
            asset_id=host.id,
            source=source,
            title=title,
            description=desc,
            severity=level,
            timestamp=at,
            is_demo=demo,
            trigger_event=e,
        )
        db.add(a)
        return a


async def seed(db):
    if await db.scalar(
        select(AuditLog.id).where(AuditLog.action == "Demo initialized").limit(1)
    ):
        return
    t = now()
    machines = [
        ("DC01", 20, 10, "Windows Server"),
        ("WEB01", 40, 20, "Linux Server"),
        ("FG01", 30, 40, "Firewall"),
        ("FS01", 20, 20, "Windows Server"),
        ("PC04", 10, 54, "Workstation"),
        ("WAZUH01", 50, 10, "Linux Server"),
        ("RP01", 40, 10, "Linux Server"),
        ("SW01", 30, 42, "Switch"),
        ("PC01", 10, 51, "Workstation"),
        ("PC02", 10, 52, "Workstation"),
        ("PC03", 10, 53, "Workstation"),
        ("SOPHOS01", 30, 41, "Firewall"),
        ("RH01", 60, 52, "Workstation"),
        ("FIN01", 70, 51, "Workstation"),
        ("BKP01", 120, 10, "Linux Server"),
    ]
    hosts = []
    for i, (name, v, h, kind) in enumerate(machines):
        host = Asset(
            hostname=name,
            ip_address=f"192.168.{v}.{h}",
            category=AssetCategory(kind),
            department=f"VLAN {v}",
            is_demo=True,
            status=AssetStatus.OFFLINE if i == 4 else AssetStatus.ONLINE,
        )
        hosts.append(host)
        db.add(host)
    await db.flush()
    patterns = [
        (
            "Repeated sign-in failures",
            0,
            "Identity",
            "Five sign-in failures recorded in ten minutes.",
        ),
        (
            "Web service unavailable",
            1,
            "Availability",
            "The lab HTTP service did not respond.",
        ),
        ("Policy updated", 2, "Firewall", "Configuration change recorded."),
        (
            "File integrity change",
            3,
            "Integrity",
            "A monitored configuration file changed.",
        ),
        ("Heartbeat missing", 4, "Agent", "The workstation stopped reporting."),
        ("Backup complete", 14, "Backup", "Scheduled backup completed."),
        ("Session started", 8, "Identity", "Sign-in accepted on PC01."),
        ("Service recovered", 6, "Availability", "The reverse proxy is available."),
    ]
    for i in range(96):
        at = t - timedelta(minutes=15 * (95 - i))
        db.add(
            SystemMetric(
                asset_id=hosts[1].id,
                cpu_usage=round(
                    42
                    + 15 * math.sin(i / 6)
                    + 9 * math.cos(i / 2)
                    + 22 * (i % 21 == 0),
                    1,
                ),
                memory_usage=round(62 + 6 * math.sin(i / 10), 1),
                disk_usage=38,
                timestamp=at,
            )
        )
    # Repeatable SOC training data. These records never enter the live scope.
    rng = random.Random(44)
    patterns.extend(
        [
            (
                "Privileged group changed",
                0,
                "Identity",
                "Membership of the lab administrators group changed. Check the change record.",
            ),
            (
                "Outbound connection denied",
                11,
                "Firewall",
                "Inter-zone access was denied by the segmentation policy.",
            ),
            (
                "Certificate nearing expiry",
                6,
                "TLS",
                "The proxy certificate expires in seven days.",
            ),
            (
                "Large file transfer",
                13,
                "Network",
                "The daily transfer volume exceeded the training baseline.",
            ),
            ("Agent connected", 5, "Agent", "Monitoring service reported a heartbeat."),
            (
                "Backup verification failed",
                14,
                "Backup",
                "The most recent backup could not be verified.",
            ),
            ("Session ended", 12, "Identity", "User session ended normally."),
            ("DNS request allowed", 9, "Network", "Query to the approved resolver."),
        ]
    )
    levels = [
        Severity.CRITICAL,
        Severity.HIGH,
        Severity.MEDIUM,
        Severity.MEDIUM,
        Severity.HIGH,
        Severity.INFORMATIONAL,
        Severity.INFORMATIONAL,
        Severity.LOW,
        Severity.HIGH,
        Severity.LOW,
        Severity.MEDIUM,
        Severity.HIGH,
        Severity.INFORMATIONAL,
        Severity.HIGH,
        Severity.INFORMATIONAL,
        Severity.INFORMATIONAL,
    ]
    for i, idx in enumerate([0, 8, 11, 3, 1, 4, 9, 10, 2, 13, 9, 3]):
        title, h, src, desc = patterns[idx]
        a = event(
            db,
            True,
            hosts[h],
            title,
            levels[idx],
            src,
            t - timedelta(minutes=[1, 4, 9, 18, 26, 49, 56, 80, 103, 154, 240, 312][i]),
            desc,
        )
        if i in (3, 6, 8):
            a.status = AlertStatus.ACKNOWLEDGED
        if i >= 10:
            a.status = AlertStatus.RESOLVED
        if i in (2, 9):
            await db.flush()
            case = Incident(
                title=title,
                description=desc,
                incident_number=f"INC-{1040 - i}",
                is_demo=True,
                priority=IncidentPriority.P2_HIGH,
            )
            db.add(case)
            await db.flush()
            db.add(IncidentAlert(alert_id=a.id, incident_id=case.id))
            a.status = AlertStatus.INVESTIGATING
    for bucket in range(72):
        extra = {7: 19, 8: 12, 24: 24, 25: 12, 38: 11, 49: 17, 50: 11, 63: 14}.get(
            bucket, 0
        )
        for _ in range(rng.randint(2, 10) + extra):
            idx = rng.choices(
                range(16), [1, 1, 5, 3, 2, 7, 28, 9, 1, 16, 3, 1, 11, 1, 9, 10]
            )[0]
            title, h, src, desc = patterns[idx]
            if idx in (6, 14, 15):
                h = rng.choice([4, 8, 9, 10, 12, 13])
                desc = "Workstation activity recorded in the lab."
            if bucket in (7, 8, 49) and rng.random() < 0.48:
                idx = rng.choice([0, 8, 1, 11])
                title, h, src, desc = patterns[idx]
            event(
                db,
                True,
                hosts[h],
                title,
                levels[idx],
                src,
                t - timedelta(minutes=bucket * 20 + rng.uniform(1.1, 19.9)),
                desc,
                False,
            )
    samples = training(t)
    for host, kinds in [
        (0, ["login_success", "login_failure", "admin_grant"]),
        (2, ["connection_denied"]),
        (3, ["file_encrypted"]),
        (13, ["outbound_transfer", "dns_nxdomain", "remote_login"]),
    ]:
        await correlate(db, hosts[host], [r for r in samples if r.kind in kinds])
    log(db, True, "Demo initialized")


@asynccontextmanager
async def lifespan(app):
    async with engine.begin() as con:
        await con.run_sync(Base.metadata.create_all)
    async with AsyncSessionLocal() as db:
        if not os.getenv("INITIAL_ADMIN_PASSWORD") and not await db.scalar(
            select(User.id).limit(1)
        ):
            raise RuntimeError("Start via Start.command or set INITIAL_ADMIN_PASSWORD.")
        await init_db_data(db)
        await seed(db)
        await db.commit()
    task = asyncio.create_task(collector.run(AsyncSessionLocal))
    try:
        yield
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        await engine.dispose()


app = FastAPI(title="SecByte SOC", lifespan=lifespan, docs_url=None, redoc_url=None)
app.add_middleware(
    TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost", "testserver"]
)


@app.middleware("http")
async def origin(req: Request, next_call):
    if req.method not in ("GET", "HEAD") and req.headers.get("origin") not in (
        None,
        str(req.base_url).rstrip("/"),
    ):
        return JSONResponse({"detail": "Invalid origin"}, 403)
    res = await next_call(req)
    res.headers["X-Frame-Options"] = "DENY"
    res.headers["X-Content-Type-Options"] = "nosniff"
    if req.url.path.startswith("/api/"):
        res.headers["Cache-Control"] = "no-store"
    return res


@app.get("/health")
async def health():
    return {"status": "ok"}


class Credentials(BaseModel):
    username: str = Field(max_length=80)
    password: str = Field(max_length=256)


@app.post("/api/v1/auth/login")
async def login(data: Credentials, req: Request, res: Response, db=Depends(get_db)):
    ip = req.client.host
    failures = await db.scalar(
        select(func.count())
        .select_from(LoginHistory)
        .where(
            LoginHistory.success == False,
            LoginHistory.ip_address == ip,
            LoginHistory.timestamp > now() - timedelta(minutes=2),
        )
    )
    if failures >= 8:
        raise HTTPException(429, "Wait two minutes before retrying.")
    u = await db.scalar(
        select(User).where(
            User.username == data.username,
            User.is_superuser == True,
            User.is_active == True,
        )
    )
    ok = bool(u and verify_password(data.password, u.hashed_password))
    db.add(
        LoginHistory(
            username=data.username,
            ip_address=ip,
            success=ok,
            user_id=u.id if u else None,
        )
    )
    if not ok:
        await db.commit()
        raise HTTPException(401, "Invalid username or password.")
    raw = secrets.token_urlsafe(48)
    db.add(
        UserSession(
            user_id=u.id,
            session_token=digest(raw),
            expires_at=now() + timedelta(hours=8),
        )
    )
    u.last_login = now()
    await db.execute(delete(UserSession).where(UserSession.expires_at < now()))
    await db.commit()
    res.set_cookie(
        "secbyte",
        raw,
        httponly=True,
        samesite="strict",
        secure=settings.SESSION_COOKIE_SECURE,
        max_age=28800,
    )
    return {"username": u.username}


async def session(req: Request, db=Depends(get_db)):
    s = await db.scalar(
        select(UserSession)
        .join(User)
        .where(
            UserSession.session_token == digest(req.cookies.get("secbyte", "")),
            UserSession.is_active == True,
            UserSession.expires_at > now(),
            User.is_active == True,
            User.is_superuser == True,
        )
    )
    if not s:
        raise HTTPException(401, "Sign in required.")
    return s


api = APIRouter(prefix="/api/v1", dependencies=[Depends(session)])


@api.post("/auth/logout")
async def logout(res: Response, s=Depends(session), db=Depends(get_db)):
    s.is_active = False
    res.delete_cookie("secbyte")
    await db.commit()
    return {"ok": True}


@api.get("/auth/me")
async def me(s=Depends(session), db=Depends(get_db)):
    return {"username": (await db.get(User, s.user_id)).username}


async def snapshot(db, demo):
    assets = (
        await db.scalars(
            select(Asset).where(Asset.is_demo == demo).order_by(Asset.hostname)
        )
    ).all()
    names = {h.id: h.hostname for h in assets}
    status = lambda h: (
        "Offline"
        if h.last_heartbeat and now() - utc(h.last_heartbeat) > timedelta(seconds=60)
        else h.status.value
        if h.last_heartbeat or demo
        else "Unknown"
    )

    async def rows(model, col, limit):
        return (
            await db.scalars(
                select(model)
                .where(model.is_demo == demo)
                .order_by(col.desc())
                .limit(limit)
            )
        ).all()

    alerts = await rows(Alert, Alert.timestamp, 500)
    findings = dict(
        (
            await db.execute(
                select(Finding.alert_id, Finding.evidence).where(
                    Finding.alert_id.in_([a.id for a in alerts])
                )
            )
        ).all()
    )
    events = await rows(SecurityEvent, SecurityEvent.timestamp, 1000)
    mac_trigger_ids = {a.trigger_event_id for a in alerts if a.source == 'macOS Direct' and a.trigger_event_id}
    mac_events_by_id = {e.id: e for e in events if e.source == 'macOS Direct'}
    missing = mac_trigger_ids - mac_events_by_id.keys()
    if missing:
        extra = (await db.scalars(select(SecurityEvent).where(
            SecurityEvent.id.in_(missing), SecurityEvent.is_demo == demo,
            SecurityEvent.source == 'macOS Direct',
        ))).all()
        mac_events_by_id.update({e.id: e for e in extra})
    cases = await rows(Incident, Incident.created_at, 500)
    links = dict(
        (
            await db.execute(
                select(IncidentAlert.alert_id, IncidentAlert.incident_id)
                .join(Incident)
                .where(Incident.is_demo == demo)
            )
        ).all()
    )
    audit = (
        await db.scalars(
            select(AuditLog)
            .where(AuditLog.category == ("demo" if demo else "live"))
            .order_by(AuditLog.timestamp.desc())
            .limit(100)
        )
    ).all()
    metrics = (
        await db.scalars(
            select(SystemMetric)
            .join(Asset)
            .where(Asset.is_demo == demo)
            .order_by(SystemMetric.timestamp.desc())
            .limit(1000)
        )
    ).all()

    def summary(a):
        return dict(
            id=a.id,
            host=names.get(a.asset_id, "System"),
            source=a.source,
            time=utc(a.timestamp),
            severity=a.severity.value,
            detail=a.description,
        )

    return dict(
        demo=demo,
        policies=RULES,
        feed=None if demo else await mac_feed_status(db, collector.info),
        assets=[
            dict(
                id=h.id,
                name=h.hostname,
                ip=h.ip_address,
                kind=h.category.value,
                zone=h.department,
                status=status(h),
                seen=utc(h.last_heartbeat),
                agent=h.agent_installed,
            )
            for h in assets
        ],
        alerts=[
            dict(
                **summary(a),
                title=a.title,
                status=a.status.value,
                incident=links.get(a.id),
                finding=findings.get(a.id),
                risk=mac_risk_for_event(mac_events_by_id[a.trigger_event_id]) if a.source == "macOS Direct" and a.trigger_event_id in mac_events_by_id else None,
            )
            for a in alerts
        ],
        events=[dict(**summary(e), title=e.category, risk=mac_risk_for_event(e)) for e in events],
        cases=[
            dict(
                id=i.id,
                number=i.incident_number,
                title=i.title,
                status=i.status.value,
                priority=i.priority.value,
                time=utc(i.created_at),
                detail=i.description,
                notes=i.remediation_notes,
            )
            for i in cases
        ],
        metrics=[
            dict(
                host=names[m.asset_id],
                time=utc(m.timestamp),
                cpu=m.cpu_usage,
                ram=m.memory_usage,
                disk=m.disk_usage,
            )
            for m in reversed(metrics)
        ],
        audit=[dict(title=a.action, time=utc(a.timestamp), id=a.id) for a in audit],
    )


@api.get("/overview")
async def overview(demo: bool, db=Depends(get_db)):
    return await snapshot(db, demo)


class Host(BaseModel):
    name: str = Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$")
    ip: str
    kind: AssetCategory
    zone: str = Field(max_length=36)


@api.post("/assets")
async def add(h: Host, demo: bool, db=Depends(get_db)):
    try:
        ip = str(ipaddress.ip_address(h.ip))
    except ValueError:
        raise HTTPException(422, "Invalid IP address.")
    if await db.scalar(
        select(Asset.id).where(
            Asset.is_demo == demo,
            (func.lower(Asset.hostname) == h.name.lower()) | (Asset.ip_address == ip),
        )
    ):
        raise HTTPException(409, "Name or IP already registered.")
    db.add(
        Asset(
            hostname=h.name,
            ip_address=ip,
            department=h.zone,
            category=h.kind,
            is_demo=demo,
            status=AssetStatus.OFFLINE,
        )
    )
    log(db, demo, "Registered " + h.name)
    await db.commit()
    return {"ok": True}


@api.delete("/assets/{id}")
async def remove(id: str, demo: bool, db=Depends(get_db)):
    h = await db.get(Asset, id)
    if not h or h.is_demo != demo:
        raise HTTPException(404)
    if await db.scalar(
        select(SecurityEvent.id).where(SecurityEvent.asset_id == id).limit(1)
    ):
        raise HTTPException(409, "Keep this asset for event history.")
    log(db, demo, "Removed " + h.hostname)
    await db.delete(h)
    await db.commit()
    return {"ok": True}


@api.post("/alerts/{id}/{action}")
async def update_alert(
    id: str,
    action: Literal["ack", "resolve", "incident"],
    demo: bool,
    db=Depends(get_db),
):
    a = await db.get(Alert, id, with_for_update=True)
    if not a or a.is_demo != demo:
        raise HTTPException(404)
    if action == "incident":
        if await db.scalar(select(IncidentAlert).where(IncidentAlert.alert_id == id)):
            raise HTTPException(409, "Incident already exists.")
        i = Incident(
            title=a.title,
            description=a.description
            + " / "
            + (await db.get(Asset, a.asset_id)).hostname,
            incident_number="INC-" + secrets.token_hex(3).upper(),
            is_demo=demo,
            priority={
                Severity.CRITICAL: IncidentPriority.P1_CRITICAL,
                Severity.HIGH: IncidentPriority.P2_HIGH,
            }.get(a.severity, IncidentPriority.P3_MEDIUM),
        )
        db.add(i)
        await db.flush()
        db.add(IncidentAlert(alert_id=id, incident_id=i.id))
        a.status = AlertStatus.INVESTIGATING
    elif action == "ack":
        a.status = AlertStatus.ACKNOWLEDGED
        a.acknowledged_at = now()
    else:
        a.status = AlertStatus.RESOLVED
        a.resolved_at = now()
    log(db, demo, action + " · " + a.title)
    await db.commit()
    return {"ok": True}


class Notes(BaseModel):
    text: str = Field(max_length=1500)


@api.post("/incidents/{id}")
async def edit(
    id: str, notes: Notes, status: IncidentStatus, demo: bool, db=Depends(get_db)
):
    i = await db.get(Incident, id)
    if not i or i.is_demo != demo:
        raise HTTPException(404)
    i.status = status
    i.remediation_notes = notes.text
    resolved = status in (IncidentStatus.CLOSED, IncidentStatus.RESOLVED)
    i.resolved_at = now() if resolved else None
    i.closed_at = now() if status == IncidentStatus.CLOSED else None
    for link in await db.scalars(
        select(IncidentAlert).where(IncidentAlert.incident_id == id)
    ):
        a = await db.get(Alert, link.alert_id)
        a.status = AlertStatus.RESOLVED if resolved else AlertStatus.INVESTIGATING
        a.resolved_at = i.resolved_at
    log(db, demo, i.incident_number + " · " + status.value)
    await db.commit()
    return {"ok": True}


@api.post("/agents/{id}/key")
async def issue(id: str, revoke: bool = False, db=Depends(get_db)):
    h = await db.get(Asset, id)
    if not h or h.is_demo:
        raise HTTPException(404)
    a = await db.scalar(select(Agent).where(Agent.asset_id == id))
    if not a:
        a = Agent(asset_id=id, hostname=h.hostname, os="Local", version="2")
        db.add(a)
    raw = secrets.token_urlsafe(40)
    a.agent_key = digest(raw)
    a.status = "revoked" if revoke else "active"
    h.agent_installed = not revoke
    h.last_heartbeat = None
    log(db, False, ("Revoked" if revoke else "Issued") + " agent key · " + h.hostname)
    await db.commit()
    return {"key": None if revoke else raw}


class Sample(BaseModel):
    cpu: float = Field(ge=0, le=100)
    ram: float = Field(ge=0, le=100)
    disk: float = Field(ge=0, le=100)


@app.post("/api/v1/agents/metrics")
async def collect(m: Sample, authorization: str = Header(), db=Depends(get_db)):
    a = await db.scalar(
        select(Agent).where(
            Agent.agent_key == digest(authorization.removeprefix("Bearer ")),
            Agent.status == "active",
        )
    )
    if not a:
        raise HTTPException(401)
    h = await db.get(Asset, a.asset_id)
    if h.is_demo:
        raise HTTPException(403)
    t = now()
    if a.last_seen and (t - utc(a.last_seen)).total_seconds() < 3:
        raise HTTPException(429)
    a.last_seen = h.last_heartbeat = t
    h.status = AssetStatus.ONLINE
    db.add(
        SystemMetric(
            asset_id=h.id, cpu_usage=m.cpu, memory_usage=m.ram, disk_usage=m.disk
        )
    )
    for v, title in [
        (m.cpu, "High CPU usage"),
        (m.ram, "High memory usage"),
        (m.disk, "High disk usage"),
    ]:
        if v >= 90 and not await db.scalar(
            select(Alert.id).where(
                Alert.asset_id == h.id,
                Alert.title == title,
                Alert.status != AlertStatus.RESOLVED,
            )
        ):
            event(
                db,
                False,
                h,
                title,
                Severity.HIGH,
                "Agent",
                t,
                f"{v:.1f}% measured. Threshold 90%.",
            )
    await db.execute(
        delete(SystemMetric).where(
            SystemMetric.asset_id == h.id,
            SystemMetric.timestamp < t - timedelta(days=7),
        )
    )
    await db.commit()
    return {"ok": True}


@app.post("/api/v1/agents/macos-events")
async def mac_events(batch: MacBatch, request: Request, authorization: str = Header(default=""), db=Depends(get_db)):
    if request.client is None or request.client.host not in ("127.0.0.1", "::1", "testclient"):
        raise HTTPException(403, "Local collector only")
    if os.getenv("SECBYTE_SIMULATE") == "1":
        raise HTTPException(403, "Simulation is isolated")
    if not authorization.startswith("Bearer "):
        raise HTTPException(401)
    a = await db.scalar(select(Agent).where(Agent.agent_key == digest(authorization[7:]), Agent.status == "active").with_for_update())
    if not a:
        raise HTTPException(401)
    asset = await db.get(Asset, a.asset_id)
    if not asset or asset.is_demo:
        raise HTTPException(403)
    return await mac_ingest(db, a, asset, batch, now())


@api.get("/reports/{kind}")
async def report(kind: Literal["csv", "pdf"], demo: bool, db=Depends(get_db)):
    snap = await snapshot(db, demo)
    tag = "DEMO" if demo else "LIVE"
    headers = {"Content-Disposition": f"attachment; filename=SecByte-{tag}.{kind}"}
    if kind == "csv":
        s = io.StringIO()
        w = csv.writer(s)
        w.writerow(["Mode", "Name", "IP", "Category", "Zone", "Status"])
        for a in snap["assets"]:
            w.writerow(
                [tag]
                + [
                    ("'" if v.lstrip().startswith(("=", "+", "-", "@")) else "") + v
                    for v in (
                        a["name"],
                        a["ip"],
                        a["kind"],
                        a["zone"] or "",
                        a["status"],
                    )
                ]
            )
        return Response(s.getvalue(), media_type="text/csv", headers=headers)
    s = io.BytesIO()
    c = Canvas(s, pagesize=(595, 842))

    def header():
        c.setFillColorRGB(0.04, 0.09, 0.18)
        c.rect(0, 756, 595, 86, fill=1, stroke=0)
        c.setFillColorRGB(1, 1, 1)
        c.setFont("Helvetica-Bold", 18)
        c.drawString(
            32, 799, "SecByte SOC    /    " + tag + "    /    Operations report"
        )
        c.setFont("Helvetica", 10)
        c.drawString(
            32,
            774,
            now().strftime("%Y-%m-%d %H:%M UTC")
            + "     |     Page "
            + str(c.getPageNumber()),
        )
        return 720

    y = header()
    for key in ["assets", "alerts", "cases"]:
        rows = snap[key]
        if y < 96:
            c.showPage()
            y = header()
        c.setFillColorRGB(0.02, 0.36, 0.45)
        c.setFont("Helvetica-Bold", 14)
        c.drawString(32, y, key.upper() + "   /   " + str(len(rows)))
        y -= 22
        for r in rows:
            if y < 42:
                c.showPage()
                y = header()
            c.setFont("Helvetica", 10)
            c.setFillColorRGB(0.1, 0.17, 0.26)
            line = "    |    ".join(
                str(r.get(f) or "")
                for f in (
                    ["name", "ip", "kind", "status"]
                    if key == "assets"
                    else ["host", "number", "severity", "title", "status"]
                )
                if r.get(f)
            )
            while c.stringWidth(line, "Helvetica", 10) > 525:
                line = line[:-1]
            c.drawString(32, y, line)
            y -= 17
        y -= 20
    c.save()
    return Response(s.getvalue(), media_type="application/pdf", headers=headers)


@api.post("/detections/import")
async def import_security(batch: Batch, demo: bool, db=Depends(get_db)):
    asset = await db.get(Asset, batch.asset, with_for_update=True)
    if not asset or asset.is_demo != demo:
        raise HTTPException(404, "Unknown asset in this workspace")
    count, hits = await correlate(db, asset, batch.records)
    log(
        db,
        demo,
        f"Detection import · {asset.hostname} · {count} events · {hits} alerts",
    )
    await db.commit()
    return {"count": count, "hits": hits}


class WazuhRule(BaseModel):
    id: str = Field(pattern=r"^[0-9]{1,15}$")
    level: int = Field(ge=0, le=16)
    description: str = Field(min_length=1, max_length=256)


class WazuhRecord(BaseModel):
    timestamp: datetime
    rule: WazuhRule
    windows_id: Literal["4624", "4625"] | None = None
    user: str | None = Field(None, max_length=96)
    src: str | None = Field(None, max_length=64)


class WazuhImport(BaseModel):
    asset: str
    records: list[WazuhRecord] = Field(min_length=1, max_length=250)


@api.post("/wazuh/import")
async def ingest(batch: WazuhImport, demo: bool, db=Depends(get_db)):
    import re

    asset = await db.get(Asset, batch.asset)
    if not asset or asset.is_demo != demo:
        raise HTTPException(404, "Unknown asset in this workspace")
    count = 0
    pending = set()
    signals = []
    for r in batch.records:
        if not r.timestamp.tzinfo or r.timestamp > now() + timedelta(minutes=5):
            raise HTTPException(
                422, "Use timestamps with a timezone, no more than five minutes ahead."
            )
        at = r.timestamp.astimezone(timezone.utc)
        if r.windows_id and r.user and r.src:
            try:
                signals.append(
                    Signal(
                        timestamp=at,
                        kind="login_failure"
                        if r.windows_id == "4625"
                        else "login_success",
                        user=r.user,
                        src=r.src,
                    )
                )
            except ValueError:
                pass  # The original Wazuh alert remains available without correlation.
        title = "Wazuh rule " + r.rule.id
        if (at, title) in pending or await db.scalar(
            select(SecurityEvent.id)
            .where(
                SecurityEvent.asset_id == asset.id,
                SecurityEvent.timestamp == at,
                SecurityEvent.category == title,
                SecurityEvent.source == "Wazuh import",
            )
            .limit(1)
        ):
            continue
        pending.add((at, title))
        level = r.rule.level
        sev = (
            Severity.CRITICAL
            if level >= 13
            else Severity.HIGH
            if level >= 10
            else Severity.MEDIUM
            if level >= 7
            else Severity.LOW
            if level >= 4
            else Severity.INFORMATIONAL
        )
        desc = " ".join(r.rule.description.split())
        if re.search(r"(?i)password|token|secret|authorization|api.?key|bearer", desc):
            desc = "Sensitive description omitted"
        event(db, demo, asset, title, sev, "Wazuh import", at, desc, level >= 7)
        count += 1
    derived, hits = await correlate(db, asset, signals)
    log(db, demo, f"Wazuh import · {asset.hostname} · {count} events")
    await db.commit()
    return {"count": count, "hits": hits, "normalized": derived}


app.include_router(api)
web = Path(__file__).resolve().parents[2] / "frontend" / "out"
if web.exists():
    app.mount("/", StaticFiles(directory=web, html=True), name="web")
