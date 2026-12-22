"""Small synthetic Wazuh-like stream. Never accesses a real system event log."""

import json, sys, time
from datetime import datetime, timezone, timedelta


def sample(i, at=None):
    at = at or datetime.now(timezone.utc)
    eid = ["4625"] * 5 + ["4624", "4720", "4740", "4732", "4722", "4768", "4634"]
    j = i % 14
    base = {
        "timestamp": at.isoformat(),
        "id": str(i),
        "agent": {"name": "DC01", "id": "001", "ip": "10.77.20.10"},
    }
    if j >= 12:
        base["agent"] = {"name": "WEB01", "id": "003", "ip": "10.77.40.10"}
        base["decoder"] = {"name": "sshd"}
        base["rule"] = {"id": "5715", "level": 3, "description": "Linux session opened"}
        base["data"] = {"srcip": "192.0.2.21", "dstuser": "lab.ops"}
    else:
        if j in (6, 11):
            base["agent"] = {"name": "PC01", "id": "002", "ip": "10.77.10.101"}
        base["data"] = {
            "win": {
                "system": {
                    "eventID": eid[j],
                    "eventRecordID": str(i),
                    "channel": "Security",
                },
                "eventdata": {"targetUserName": "lab.user", "ipAddress": "192.0.2.21"},
            }
        }
    return base


if __name__ == "__main__":
    with open(sys.argv[1], "a") as out:
        for i in range(28):
            if i < 14:
                ts = datetime.now(timezone.utc) - timedelta(seconds=14 - i)
            else:
                time.sleep(4)
                ts = datetime.now(timezone.utc)
            print(json.dumps(sample(i, ts)), file=out, flush=True)
