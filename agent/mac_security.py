"""Opt-in local macOS security summaries; never sends raw messages or identities."""
import argparse
from collections import Counter
from datetime import datetime, timezone
import getpass
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import PurePath

PROCESSES = ('sudo', 'sshd', 'loginwindow', 'syspolicyd', 'XProtectService', 'XProtectRemediator')
PREDICATE = ' OR '.join('process == "%s"' % p for p in PROCESSES)


def process_name(row):
    return PurePath(str(row.get('processImagePath') or '')).name or str(row.get('process') or '')


def project(row):
    """Extract a fixed event category. Raw text stays inside this process."""
    if not isinstance(row, dict):
        return None
    process = process_name(row)
    message = str(row.get('eventMessage', ''))
    text = message.lower()
    if process == 'sudo':
        if any(x in text for x in ('incorrect password', 'authentication failure', 'authentication failed', 'not in sudoers')):
            kind = 'sudo_failure'
        elif 'command=' in text or text.strip() == 'reading config':
            # A sudo initialization marker, not evidence of successful authentication.
            kind = 'sudo_activity'
        else:
            return None
    elif process == 'sshd':
        if any(x in text for x in ('failed password', 'failed publickey', 'authentication failure')):
            kind = 'ssh_failure'
        elif re.search(r'\baccepted (password|publickey|keyboard-interactive)\b', text):
            kind = 'ssh_success'
        else:
            return None
    elif process == 'loginwindow' and 'com.apple.sessiondidlogin' in text:
        kind = 'session_login'
    elif process == 'loginwindow' and 'com.apple.sessiondidlogout' in text:
        kind = 'session_logout'
    elif process == 'syspolicyd' and any(x in text for x in ('assessment denied', 'assessment rejected', 'assessment: denied', 'assessment: rejected')):
        kind = 'gatekeeper_rejection'
    elif process in ('XProtectService', 'XProtectRemediator') and any(x in text for x in ('malware detected', 'malware found', 'detected malware')):
        kind = 'malware_indicator'
    else:
        return None
    try:
        at = datetime.fromisoformat(str(row['timestamp']).replace('Z', '+00:00'))
        if at.tzinfo is None:
            return None
        at = at.astimezone(timezone.utc).isoformat()
    except (KeyError, ValueError, TypeError):
        return None
    # Do not derive the identifier from private message content.
    identity = [at, process, kind, row.get('processID'), row.get('threadID'), row.get('machTimestamp')]
    return {'id': hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest(), 'timestamp': at, 'kind': kind}


def read_events(window="90s", diagnostics=False):
    result = subprocess.run(['/usr/bin/log', 'show', '--last', window, '--style', 'json', '--info', '--predicate', PREDICATE], capture_output=True, timeout=35, check=True)
    rows = json.loads(result.stdout)
    if not isinstance(rows, list):
        raise ValueError('Expected log JSON array')
    events = [r for row in rows if (r := project(row))]
    if diagnostics:
        counts = Counter(process_name(row) for row in rows if isinstance(row, dict))
        print('Local log rows:', len(rows))
        print('Local sudo rows:', counts['sudo'])
        for kind, count in sorted(Counter(r['kind'] for r in events).items()):
            print(f'  {kind}: {count}')
    return events


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def run():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true', help='Read once; print count only; do not connect')
    args = parser.parse_args()
    if platform.system() != 'Darwin':
        sys.exit('This collector requires macOS.')
    if args.check:
        try:
            print('Local matching security summaries:', len(read_events(window='5m', diagnostics=True)))
        except (OSError, subprocess.SubprocessError, ValueError) as e:
            sys.exit('Cannot read unified logs: ' + type(e).__name__)
        return
    print('Selected security metadata only. Localhost only. Ctrl+C to stop.')
    key = getpass.getpass('Paste live asset key (hidden): ').strip()
    if not key:
        sys.exit('Empty key')
    port = int(os.getenv('SECBYTE_PORT', '3100'))
    if not 1 <= port <= 65535:
        sys.exit('Invalid port')
    url = f'http://127.0.0.1:{port}/api/v1/agents/macos-events'
    client = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    pending = {}
    sent = {}
    try:
        while True:
            try:
                for row in read_events():
                    if row['id'] not in sent:
                        pending[row['id']] = row
                if len(pending) > 2000:
                    print('Queue full: oldest summaries dropped.', flush=True)
                    pending = dict(list(pending.items())[-2000:])
            except (OSError, subprocess.SubprocessError, ValueError) as e:
                print('Log collection unavailable:', type(e).__name__, flush=True)
                time.sleep(10)
                continue
            # Empty batches are heartbeats, not fabricated events.
            try:
                for batch in [list(pending.values())[i:i+100] for i in range(0, len(pending), 100)] or [[]]:
                    req = urllib.request.Request(url, data=json.dumps({'records': batch}).encode(), headers={'Content-Type': 'application/json', 'Authorization': 'Bearer ' + key})
                    with client.open(req, timeout=10) as response:
                        data = json.load(response)
                    if not data.get('ok'):
                        raise ValueError('Unexpected response')
                    for row in batch:
                        pending.pop(row['id'], None)
                        sent[row['id']] = time.monotonic()
                    print('Received by SOC:', data['received'], '| new alerts:', data['alerts'], '| rejected:', data['rejected'], flush=True)
                sent = {k:v for k,v in sent.items() if time.monotonic()-v < 180}
            except urllib.error.HTTPError as e:
                if e.code in (401, 403):
                    sys.exit('Asset key invalid/revoked or wrong workspace.')
                print('SOC HTTP status:', e.code, flush=True)
            except (OSError, ValueError) as e:
                print('Waiting for local SOC:', type(e).__name__, flush=True)
            time.sleep(10)
    except KeyboardInterrupt:
        print('\nStopped.')


if __name__ == '__main__':
    run()
