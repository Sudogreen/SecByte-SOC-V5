"""Restricted, read-only Wazuh archive stream. No shell arguments or remote paths."""

import os, sys, hashlib, json, time, re
from pathlib import Path
from datetime import datetime, timezone

ARCHIVE = Path("/var/ossec/logs/archives/archives.json")
MAX = 1024 * 1024


def clean(x, n=100):
    if not isinstance(x, (str, int)):
        return ""
    text = " ".join(str(x).split())[:n]
    if re.search(
        r"(?i)password\s*[:=]|secret\s*[:=]|authorization|bearer |token\s*[:=]|api.?key\s*[:=]",
        text,
    ):
        return "[redacted]"
    return text


def obj(x):
    return x if isinstance(x, dict) else {}


def project(line):
    r = json.loads(line)
    stamp = datetime.fromisoformat(r["timestamp"].replace("Z", "+00:00"))
    if not stamp.tzinfo:
        raise ValueError()
    agent = obj(r.get("agent"))
    rule = obj(r.get("rule"))
    data = obj(r.get("data"))
    win = obj(data.get("win"))
    system = obj(win.get("system"))
    ev = obj(win.get("eventdata"))
    aid = clean(agent.get("id"), 32)
    location = clean(r.get("location"), 96)
    name = clean(agent.get("name"), 63)
    # Manager-local Syslog may carry the originating IP as its location.
    if aid in ("000", "") and re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", location):
        name = location
        aid = "syslog:" + location
    if not name:
        name = "agent-" + (aid or "manager")
    uid = hashlib.sha256(line.strip()).hexdigest()
    user = ev.get("targetUserName") or data.get("dstuser") or data.get("srcuser")
    role = ev.get("memberName") or ev.get("memberSid")
    return dict(
        uid=uid,
        time=stamp.astimezone(timezone.utc).isoformat(),
        agent=aid,
        host=name,
        ip=clean(agent.get("ip"), 48),
        channel=clean(
            system.get("channel")
            or obj(r.get("decoder")).get("name")
            or location
            or "Other"
        ),
        event=clean(system.get("eventID"), 15),
        rule=clean(rule.get("id"), 18),
        level=max(0, min(16, int(rule.get("level") or 0))),
        description=clean(rule.get("description"), 180),
        user=clean(user, 96),
        source=clean(ev.get("ipAddress") or data.get("srcip"), 48),
        member=clean(role),
        actor=clean(ev.get("subjectUserName")),
        record=clean(system.get("eventRecordID"), 32),
    )


def stream(path, source, sink, delay=1):
    cur = json.loads(source.readline(2048))
    f = None
    reset = False
    while True:
        if f is None:
            f = path.open("rb")
            st = os.fstat(f.fileno())
            key = str(st.st_ino)
            if cur.get("file") == key and 0 <= cur["pos"] <= st.st_size:
                f.seek(cur["pos"])
            elif cur:
                reset = True
        lines = []
        bad = 0
        for _ in range(100):
            pos = f.tell()
            line = f.readline(MAX + 1)
            if not line:
                break
            if len(line) > MAX:
                while line and not line.endswith(b"\n"):
                    line = f.readline(MAX + 1)
                bad += 1
                continue
            if not line.endswith(b"\n"):
                f.seek(pos)
                break
            try:
                lines.append(project(line))
            except (
                ValueError,
                TypeError,
                KeyError,
                OverflowError,
                AttributeError,
                RecursionError,
            ):
                bad += 1
        frame = dict(
            cursor=dict(file=key, pos=f.tell()),
            items=lines,
            rejected=bad,
            rotation=reset,
        )
        sink.write(json.dumps(frame, ensure_ascii=True) + "\n")
        sink.flush()
        if source.readline(8) != "ok\n":
            return
        reset = False
        if len(lines) + bad < 100:
            time.sleep(delay)
            st = path.stat()
            if str(st.st_ino) != key or st.st_size < f.tell():
                f.close()
                f = None
                cur = {}
                reset = True


if __name__ == "__main__":
    stream(ARCHIVE, sys.stdin, sys.stdout)
