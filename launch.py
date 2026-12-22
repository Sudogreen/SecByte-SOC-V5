"""Start the native, loopback-only lab with its own local database."""

import os, sys, secrets, socket, time, webbrowser, threading, urllib.request
from pathlib import Path
import uvicorn

root = Path(__file__).resolve().parent
os.chdir(root)
sys.path.insert(0, str(root / "backend"))
simulation = os.getenv("SECBYTE_SIMULATE") == "1"
state = root / (".simulation" if simulation else ".local")
state.mkdir(mode=0o700, exist_ok=True)
addr = "127.0.0.1"
port = int(os.getenv("SECBYTE_PORT", "3100"))
with socket.socket() as sock:
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind((addr, port))
    except OSError:
        sys.exit(
            "Port in use. Close the existing server or run SECBYTE_PORT=3101 bash Start.command"
        )
pw = state / "admin.txt"
if not pw.exists():
    if (state / "lab.db").exists():
        sys.exit("Missing .local/admin.txt. Restore the matching backup of .local.")
    with pw.open("x") as f:
        f.write(secrets.token_urlsafe(16))
pw.chmod(0o600)
os.environ.update(
    SECBYTE_STREAM_CONFIG=str(state / "stream.json"),
    DATABASE_URL="sqlite+aiosqlite:///./" + state.name + "/lab.db",
    INITIAL_ADMIN_PASSWORD=pw.read_text().strip(),
    INITIAL_ADMIN_USERNAME="admin",
    DEBUG="false",
)
url = f"http://{addr}:{port}"
print(
    f"\nSecByte SOC  |  {url}\nUsername: admin\nPassword: {os.environ['INITIAL_ADMIN_PASSWORD']}\nKeep these credentials private. Ctrl+C to stop.\n",
    flush=True,
)


def open_page():
    client = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for _ in range(60):
        try:
            with client.open(url + "/health", timeout=1) as r:
                if r.status == 200:
                    webbrowser.open(url)
                    return
        except OSError:
            time.sleep(0.5)


if simulation:
    import json, subprocess, atexit

    print("SIMULATION only. Open Live > Live feed. Synthetic stream for 56 seconds.")
    sample = state / "sample.json"
    sample.write_text("")
    (state / "stream.json").write_text(json.dumps({"file": str(sample)}))
    writer = subprocess.Popen([sys.executable, "bridge/simulator.py", str(sample)])
    atexit.register(writer.terminate)
if not os.getenv("SECBYTE_HEADLESS"):
    threading.Thread(target=open_page, daemon=True).start()
uvicorn.run("app.main:app", host=addr, port=port, proxy_headers=False)
