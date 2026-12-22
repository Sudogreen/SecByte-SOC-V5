"""Event-time correlations for the local SecByte console."""

from collections import defaultdict
from datetime import datetime, timezone, timedelta
from uuid import uuid5, NAMESPACE_URL
import json
from typing import Literal
from pydantic import BaseModel, Field, ConfigDict, model_validator, IPvAnyAddress
from sqlalchemy import select, Column, String, ForeignKey, JSON
from app.models import Base, Alert, SecurityEvent, SecurityEventSeverity as Severity


class Finding(Base):
    __tablename__ = "secbyte_findings"
    alert_id = Column(
        String, ForeignKey("alerts.id", ondelete="CASCADE"), primary_key=True
    )
    group_id = Column(String, index=True)
    evidence = Column(JSON, nullable=False)


class Signal(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    timestamp: datetime
    kind: Literal[
        "login_failure",
        "login_success",
        "connection_denied",
        "admin_grant",
        "remote_login",
        "file_encrypted",
        "dns_nxdomain",
        "outbound_transfer",
    ]
    user: str | None = Field(None, min_length=1, max_length=96)
    src: IPvAnyAddress | None = None
    port: int | None = Field(None, ge=1, le=65535)
    target: str | None = Field(None, min_length=1, max_length=120)
    bytes: int | None = Field(None, ge=1, le=10**15)
    event_id: str | None = Field(None, min_length=1, max_length=100)

    @model_validator(mode="after")
    def validate_signal(self):
        if not self.timestamp.tzinfo or self.timestamp > datetime.now(
            timezone.utc
        ) + timedelta(minutes=5):
            raise ValueError(
                "Use a timezone and a timestamp no more than five minutes ahead."
            )
        self.timestamp = self.timestamp.astimezone(timezone.utc)
        for key in REQUIRED[self.kind]:
            if getattr(self, key) is None:
                raise ValueError(f"{self.kind} requires {key}")
        return self


REQUIRED = {
    "login_failure": ["src", "user"],
    "login_success": ["src", "user"],
    "connection_denied": ["src", "port"],
    "admin_grant": ["user", "target"],
    "remote_login": ["user", "target"],
    "file_encrypted": ["target"],
    "dns_nxdomain": ["target"],
    "outbound_transfer": ["target", "bytes"],
}


class Batch(BaseModel):
    asset: str
    records: list[Signal] = Field(min_length=1, max_length=250)


def rule(code, name, technique, risk, seconds, threshold, condition, review):
    return dict(
        code=code,
        name=name,
        technique=technique,
        risk=risk,
        seconds=seconds,
        threshold=threshold,
        condition=condition,
        review=review,
    )


RULES = [
    rule(
        "SB-101",
        "Repeated login failures",
        "T1110",
        72,
        300,
        5,
        "5 failed logins from one IP for one account in 5 min",
        "Check user activity and stale service credentials.",
    ),
    rule(
        "SB-102",
        "Possible service discovery",
        "T1046",
        62,
        60,
        10,
        "10 distinct denied ports from one IP in 60 s",
        "Check the source against authorized inventory jobs.",
    ),
    rule(
        "SB-103",
        "Login after repeated failures",
        "T1078",
        91,
        600,
        3,
        "Successful login after 3 failures for the same IP and account in 10 min",
        "Confirm the session with the account owner and review MFA logs.",
    ),
    rule(
        "SB-104",
        "Administrative access granted",
        "T1098",
        84,
        300,
        1,
        "One admin grant per account and role, grouped for 5 min",
        "Verify the change ticket, role and approval.",
    ),
    rule(
        "SB-105",
        "Remote login fan-out",
        "T1021",
        78,
        300,
        3,
        "One account reaches 3 distinct remote hosts in 5 min",
        "Check whether this is an approved maintenance session.",
    ),
    rule(
        "SB-106",
        "Rapid file encryption",
        "T1486",
        96,
        60,
        15,
        "15 distinct files reported encrypted in 60 s",
        "Review endpoint alerts and scheduled encryption or backup jobs.",
    ),
    rule(
        "SB-107",
        "DNS failure burst",
        "T1071.004",
        56,
        120,
        20,
        "20 distinct NXDOMAIN names in 2 min",
        "Inspect resolver health and client misconfiguration before escalation.",
    ),
    rule(
        "SB-108",
        "Large outbound transfer",
        "T1048",
        76,
        300,
        104857600,
        "100 MiB sent to one destination in 5 min",
        "Confirm destination ownership, protocol and expected backup traffic.",
    ),
]
SOURCE = "SecByte Engine"


def uid(*parts):
    return str(uuid5(NAMESPACE_URL, json.dumps(parts, sort_keys=True)))


def utc(t):
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def group(r):
    return tuple(
        r.get(k)
        for k in {
            "login_failure": ["src", "user"],
            "login_success": ["src", "user"],
            "admin_grant": ["user", "target"],
            "remote_login": ["user"],
            "connection_denied": ["src"],
            "outbound_transfer": ["target"],
        }.get(r["kind"], [])
    )


def evaluate(rows):
    history = defaultdict(list)
    for e in rows:
        r = e.sanitized_details
        kind = r["kind"]
        i = {
            "login_failure": 0,
            "connection_denied": 1,
            "login_success": 2,
            "admin_grant": 3,
            "remote_login": 4,
            "file_encrypted": 5,
            "dns_nxdomain": 6,
            "outbound_transfer": 7,
        }[kind]
        policy = RULES[i]
        t = utc(e.timestamp)
        key = group(r)
        seq = history[("login_failure" if i == 2 else kind, key)]
        if i == 2:
            seq = [x for x in seq if utc(x.timestamp) < t]
            history[("login_failure", key)] = []
        else:
            seq.append(e)
        if i != 2:
            oldest = t - timedelta(seconds=600 if i == 0 else policy["seconds"])
            if seq and utc(seq[0].timestamp) < oldest:
                seq[:] = [x for x in seq if utc(x.timestamp) >= oldest]
        cutoff = t - timedelta(seconds=policy["seconds"])
        matched = [x for x in seq if utc(x.timestamp) >= cutoff]
        value = len(matched)
        if i in (1, 4, 5, 6):
            value = len(
                {x.sanitized_details["port" if i == 1 else "target"] for x in matched}
            )
        if i == 7:
            value = sum(x.sanitized_details["bytes"] for x in matched)
        if value >= policy["threshold"]:
            yield policy, key, value, matched + ([e] if i == 2 else [])


async def correlate(db, asset, signals, prepared=()):
    if not signals and not prepared:
        return 0, 0
    demo = asset.is_demo
    fresh = {e.id: e for e in prepared}
    for s in signals:
        record = s.model_dump(mode="json", exclude_none=True)
        ident = uid(asset.id, demo, record)
        fresh[ident] = SecurityEvent(
            id=ident,
            asset_id=asset.id,
            is_demo=demo,
            source=SOURCE,
            timestamp=s.timestamp,
            category=s.kind.replace("_", " ").capitalize(),
            description=" · ".join(
                f"{k}={v}"
                for k, v in record.items()
                if k not in ("timestamp", "kind", "event_id")
            )
            or s.kind,
            severity=Severity.INFORMATIONAL,
            sanitized_details=record,
        )
    for k in (
        await db.scalars(
            select(SecurityEvent.id).where(SecurityEvent.id.in_(list(fresh)))
        )
    ).all():
        fresh.pop(k)
    if not fresh:
        return 0, 0
    db.add_all(fresh.values())
    await db.flush()
    times = [e.timestamp for e in fresh.values()]
    pad = timedelta(minutes=10)
    start, end = min(times) - pad, max(times) + pad
    rows = (
        await db.scalars(
            select(SecurityEvent)
            .where(
                SecurityEvent.asset_id == asset.id,
                SecurityEvent.is_demo == demo,
                SecurityEvent.source.in_([SOURCE, "Wazuh Live"]),
                SecurityEvent.timestamp.between(start, end),
            )
            .order_by(SecurityEvent.timestamp, SecurityEvent.id)
        )
    ).all()
    prior = defaultdict(list)
    for k, t in (
        await db.execute(
            select(Finding.group_id, Alert.timestamp)
            .join(Alert, Alert.id == Finding.alert_id)
            .where(
                Alert.asset_id == asset.id,
                Alert.is_demo == demo,
                Alert.timestamp.between(start - pad, end + pad),
            )
        )
    ).all():
        prior[k].append(utc(t))
    hits = 0
    for policy, key, value, matched in evaluate(
        x for x in rows if (x.sanitized_details or {}).get("kind")
    ):
        if not any(x.id in fresh for x in matched):
            continue
        last = matched[-1]
        at = utc(last.timestamp)
        gid = uid(asset.id, demo, policy["code"], key)
        if any(
            abs((at - prev).total_seconds()) <= policy["seconds"] for prev in prior[gid]
        ):
            continue
        prior[gid].append(at)
        risk = policy["risk"]
        severity = (
            Severity.CRITICAL
            if risk >= 90
            else Severity.HIGH
            if risk >= 70
            else Severity.MEDIUM
        )
        evidence = dict(
            **policy,
            observed=value,
            count=len(matched),
            first=utc(matched[0].timestamp).isoformat(),
            last=at.isoformat(),
            samples=[x.sanitized_details for x in matched[-5:]],
        )
        aid = uid(gid, last.id)
        db.add(
            Alert(
                id=aid,
                title=policy["name"],
                asset_id=asset.id,
                is_demo=demo,
                source=SOURCE,
                timestamp=at,
                severity=severity,
                trigger_event=last,
                description=f"{policy['condition']}. Observed: {value:,}.",
                recommended_action=policy["review"],
            )
        )
        await db.flush()
        db.add(Finding(alert_id=aid, group_id=gid, evidence=evidence))
        hits += 1
    return len(fresh), hits


def training(now):
    records = []

    def add(kind, count, minutes, fields):
        for i in range(count):
            records.append(
                Signal(
                    timestamp=now - timedelta(minutes=minutes, seconds=count - i),
                    kind=kind,
                    **fields(i),
                )
            )

    identity = lambda i: dict(user="lab.user", src="192.0.2.10")
    add("login_failure", 5, 3, identity)
    add("login_success", 1, 2, identity)
    add("connection_denied", 10, 7, lambda i: dict(src="192.0.2.11", port=8000 + i))
    add("admin_grant", 1, 10, lambda i: dict(user="lab.admin", target="Administrators"))
    add("remote_login", 3, 12, lambda i: dict(user="lab.ops", target=f"WS-{i}"))
    add("file_encrypted", 15, 14, lambda i: dict(target=f"document-{i}"))
    add("dns_nxdomain", 20, 18, lambda i: dict(target=f"host{i}.invalid"))
    add(
        "outbound_transfer",
        2,
        20,
        lambda i: dict(target="storage.example", bytes=60000000),
    )
    return records
