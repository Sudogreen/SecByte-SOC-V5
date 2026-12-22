"""Send only CPU, RAM and disk usage to the local console."""

import os, getpass, sys, time, json, urllib.request, urllib.error
import psutil

url = (
    "http://127.0.0.1:"
    + str(int(os.getenv("SECBYTE_PORT", "3100")))
    + "/api/v1/agents/metrics"
)
key = getpass.getpass("Paste live agent key (hidden): ").strip()
if not key:
    sys.exit("Empty key")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


client = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
try:
    while True:
        sample = dict(
            cpu=psutil.cpu_percent(interval=1),
            ram=psutil.virtual_memory().percent,
            disk=psutil.disk_usage("/").percent,
        )
        req = urllib.request.Request(
            url,
            data=json.dumps(sample).encode(),
            headers={
                "Content-Type": "application/json",
                "Authorization": "Bearer " + key,
            },
        )
        try:
            with client.open(req, timeout=6) as res:
                if not json.load(res).get("ok"):
                    sys.exit("Unexpected response")
            print("Sent", sample, flush=True)
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                sys.exit("Key invalid or revoked")
            print("Server status", e.code)
        except OSError:
            print("Waiting for local server")
        if "--once" in sys.argv:
            break
        time.sleep(14)
except KeyboardInterrupt:
    print("Stopped")
