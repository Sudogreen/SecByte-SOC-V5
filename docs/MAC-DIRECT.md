# SecByte SOC V5 — macOS Direct V1

## Scope
A voluntary local security event collector for your own Mac, not an EDR or a full SIEM sensor. No Wazuh Manager, VM, remote access, sudo, third-party service, or automatic response required. The existing Wazuh connector and CPU/RAM/disk agent remain unchanged. Intel and Apple Silicon use the native macOS `log` utility; test on your actual macOS release.

## Installation (patch archive)
Stop the running console with Ctrl+C. Extract `SecByte-Mac-Direct-V1.zip` into Downloads. Run from Terminal:

```sh
cd "$HOME/Downloads/SecByte-Mac-Direct-V1"
python3 install.py "$HOME/Downloads/SecByte-SOC-V5" --check
python3 install.py "$HOME/Downloads/SecByte-SOC-V5" --apply
```

The installer verifies exact original source and bundled frontend hashes. If files differ, it refuses rather than overwriting custom work. It backs up changed original files and prints the backup path. It never copies or touches `.local`, `.simulation`, databases, credentials or keys. To undo: stop both processes; restore the original files listed in the backup manifest and remove the newly added files listed there. Existing database events remain unless removed separately by the operator.

## First connection

```sh
cd "$HOME/Downloads/SecByte-SOC-V5"
bash Start.command
```

Open `http://127.0.0.1:3100`, sign in with the local admin details shown in Terminal. Choose **Live → Assets → Add asset** (or use the existing Mac asset). Name `MAC01`, IP `127.0.0.1`, category Workstation, zone Administration. Press Key and copy the current key. Issuing a new key revokes the old one, including for metrics; never share it.

In a separate Terminal:

```sh
cd "$HOME/Downloads/SecByte-SOC-V5"
bash Mac-Agent.command --check
bash Mac-Agent.command
```

Paste the key at the hidden prompt. Open **Live → Live feed**. `Receiving` with 0 events is a successful heartbeat; it does not imply that matching logs have been observed. Choose the Mac host and make sure the Windows security filter is off. The source is `macOS Direct`. Leave both terminals open and the Mac awake. Ctrl+C stops collection. To revoke, use the asset key revoke control. If using a different native console port, set the same `SECBYTE_PORT` in both terminals. The simulation is deliberately excluded. No background installation or login item is created.

## What is collected
The agent queries the last 90 seconds of macOS unified logs with an overlapping polling window (10-second pause between queries). It sends an event timestamp, fixed category and deterministic opaque event ID only. Source process names are allowlisted; private text, command lines, file paths, account names, IP addresses, passwords, and raw logs are not sent or stored by this collector. Selected categories:

- sudo command activity and explicit authentication/policy failures (informational or low)
- SSH accepted or failed authentication messages (informational or low)
- loginwindow session login/logout notifications (informational, not proof of authentication)
- explicit Gatekeeper assessment rejection indicators (medium; creates an alert)
- explicit XProtect malware indicators (high; creates an alert)

No login/SSH service needs to be enabled to use this collector. It only reads already available logs. It doesn't create alerts from normal administrative operations. A lack of matches never proves a system is safe. macOS releases, permissions, privacy redaction and message formats can change which records match. This is not comprehensive monitoring, and the existing eight advanced rules are not automatically mapped from these minimized fields. There are no automatic blocking or isolation actions.

The local API authenticates with an active asset key, accepts up to 100 summaries per request, validates categories/timestamps, uses the enrolled asset (no caller-supplied hostname), deduplicates, stores only in Live, and marks the asset online. Counters are persisted in the existing progress table. Empty batches indicate successful reading and connection. Feed status reflects recent contact, not detection coverage. The UI refreshes every three seconds; collection latency depends on the query duration. Pending records are retried while the agent runs (2,000 in memory maximum). A long sleep, outage, restart or high volume can cause missed records. No durable endpoint queue or full historical backfill is implemented. The native console is loopback-only; do not expose it to the network.

## Diagnostics
- No events: run `bash Mac-Agent.command --check`; zero is normal if none of the selected events occurred in the last 90 seconds. Check the original Console app on your Mac to compare.
- 401: issue a new key for a Live asset, restart agent and use that key.
- No connection: ensure the normal console is running on the same port (3100 by default), not Try-Auto.
- Logs unavailable: inspect macOS permissions; don't disable privacy controls or grant unnecessary access. Some events simply aren't visible to the current account.
- Offline: agent stopped or last successful heartbeat is older than 60 seconds. Restart the agent if needed.

## Verification
Run parser tests with `.venv/bin/python -m unittest discover -s agent -p test_mac_security.py`. A backend integration test is included at `backend/tests/integration/test_mac_direct.py`; install `backend/dev.txt` into the project venv if needed and run `cd backend; ../.venv/bin/python -m pytest tests/integration/test_mac_direct.py -q`. Test records use an isolated temporary database. The delivered patch was syntax-checked (Python, bash and compiled JavaScript), and six parser tests plus SQLite ORM logic checks passed in Linux. Full FastAPI integration was not run because `aiosqlite` was not available here; macOS collection and browser rendering were not tested here. The existing prebuilt JS chunk was updated to mirror the TSX change rather than rebuilding Next.js. The existing V5 pinned dependencies are unchanged.
