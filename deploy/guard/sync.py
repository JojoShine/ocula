"""Pull one site's decisions. No web service on the edge and no remote commands."""
import fcntl
import ipaddress
import json
import os
import re
import ssl
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise ValueError("redirect refused")


def fetch(config, receipt):
    url = config["url"]
    origin = urlsplit(url)
    if origin.scheme != "https" or not origin.hostname or origin.username or origin.query or origin.fragment:
        raise ValueError("use an HTTPS console URL")
    token = config["token"]
    if not re.fullmatch(r"ocula_guard_[0-9a-f]{64}", token):
        raise ValueError("invalid pairing token")
    context = ssl.create_default_context(cafile=config.get("ca"))
    client = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(),
                                         urllib.request.HTTPSHandler(context=context))
    body = dict(host=config["host"], firewall=config["firewall"], applied=receipt)
    req = urllib.request.Request(url.rstrip("/") + "/api/v1/ip-guard/sync",
                                 data=json.dumps(body).encode(),
                                 headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    with client.open(req, timeout=4) as response:
        data = response.read(131073)
        if response.status != 200 or len(data) > 131072:
            raise ValueError("invalid policy response")
        return json.loads(data)


def plan(config, data, now):
    if data["host"] != config["host"] or not re.fullmatch(r"[a-f0-9]{64}", data["revision"]):
        raise ValueError("incorrect site or revision")
    if not isinstance(data["blocks"], list) or len(data["blocks"]) > 500:
        raise ValueError("invalid policy length")
    if not isinstance(config["protect"], list) or not config["protect"]:
        raise ValueError("configure management and upstream networks")
    protect = [ipaddress.ip_network(item) for item in config["protect"]]
    files, sets = set(), {4: [], 6: []}
    complete = True
    for row in data["blocks"]:
        value, until, mode = row["ip"], row["until"], row["mode"]
        if not isinstance(value, str) or "%" in value or type(until) is not int or until > now + 86460:
            raise ValueError("invalid address or deadline")
        ip = ipaddress.ip_address(value)
        if str(ip) != value or mode not in ("nginx", "both"):
            raise ValueError("invalid address or layer")
        if until <= now:
            continue
        if (not ip.is_global or ip.is_multicast or getattr(ip, "ipv4_mapped", None)
                or any(ip in network for network in protect)):
            complete = False
            continue
        # Slots expire even if the puller is stopped or disconnected.
        for slot in range(now // 10, min(now // 10 + 3, (until + 9) // 10)):
            files.add(f"{value}.{slot}")
        if mode == "both":
            if not config["firewall"]:
                complete = False
            else:
                sets[ip.version].append(f"{value} timeout {min(30, until-now)}s")
    return files, sets, complete


def nft_batch(profile, sets):
    if not re.fullmatch("[a-z][a-z0-9_]{0,23}", profile):
        raise ValueError("invalid site identifier")
    lines = []
    for version in (4, 6):
        target = f"inet ocula_{profile} deny{version}"
        lines.append("flush set " + target)
        if sets[version]:
            lines.append("add element " + target + " { " + ", ".join(sets[version]) + " }")
    return "\n".join(lines) + "\n"


def markers(directory, files):
    current = {p.name for p in directory.iterdir() if re.fullmatch(r"[a-f0-9:.]+\.[0-9]+", p.name)}
    for name in current - files:
        (directory / name).unlink()
    for name in files - current:
        (directory / name).touch(mode=0o644, exist_ok=False)


def run(profile):
    if not re.fullmatch("[a-z][a-z0-9_]{0,23}", profile):
        raise ValueError("invalid site identifier")
    source = Path("/etc/ocula-guard") / (profile + ".json")
    if source.stat().st_mode & 0o077 or source.stat().st_uid != 0:
        raise PermissionError("configuration must be private and owned by root")
    config = json.loads(source.read_text())
    if type(config["firewall"]) is not bool:
        raise ValueError("invalid firewall setting")
    directory = Path("/run/ocula-guard") / profile
    directory.mkdir(parents=True, mode=0o755, exist_ok=True)
    if directory.stat().st_uid != 0 or directory.stat().st_mode & 0o022 or directory.is_symlink():
        raise PermissionError("unsafe policy directory")
    with (directory / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        receipt = directory / "receipt"
        last = receipt.read_text() if receipt.exists() and 0 <= time.time()-receipt.stat().st_mtime < 15 else None
        if receipt.exists():
            receipt.unlink()
        data = fetch(config, last)
        files, sets, complete = plan(config, data, int(time.time()))
        markers(directory, files)
        if config["firewall"]:
            subprocess.run(["/usr/sbin/nft", "-f", "-"], input=nft_batch(profile, sets).encode(),
                           check=True, timeout=3, stderr=subprocess.DEVNULL)
        if not complete:
            raise ValueError("protected address or unavailable layer")
        receipt.write_text(data["revision"])


if __name__ == "__main__":
    os.umask(0o022)
    try:
        run(sys.argv[1])
    except (OSError, ValueError, TypeError, KeyError, IndexError, subprocess.SubprocessError) as error:
        print("Guard sync failed:", type(error).__name__, file=sys.stderr)
        sys.exit(1)
