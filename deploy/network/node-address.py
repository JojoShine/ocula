"""Print a dedicated Agent IP binding from local inventory, without network queries."""
import argparse
import ipaddress
import json
from pathlib import Path

def binding(agent, interfaces, metadata, public=None):
    private = metadata.get("local-ipv4") or metadata.get("private-ipv4")
    external = ipaddress.IPv4Address(public or metadata.get("public-ipv4") or "")
    addresses = {a["local"] for nic in interfaces for a in nic.get("addr_info", [])
                 if a.get("family") == "inet" and a.get("scope") == "global"}
    if not private and len(addresses) == 1:
        private = next(iter(addresses))
    if private not in addresses or not ipaddress.IPv4Address(private).is_private or not external.is_global or external.is_multicast:
        raise ValueError("Cannot verify a unique private and public IPv4 pair")
    if not agent or any(c not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-" for c in agent):
        raise ValueError("Invalid agent ID")
    return f"{agent}={private}={external}"

if __name__ == "__main__":
    import sys
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("agent")
    parser.add_argument("--dedicated-ip", help="Verified dedicated public IPv4 if missing from cloud-init")
    args = parser.parse_args()
    path = Path("/run/cloud-init/instance-data.json")
    meta = json.loads(path.read_text()).get("ds", {}).get("meta_data", {}) if path.is_file() else {}
    try:
        print(binding(args.agent, json.load(sys.stdin), meta, args.dedicated_ip))
    except ValueError as error:
        parser.error(str(error))
