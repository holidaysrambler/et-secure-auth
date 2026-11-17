#!/usr/bin/env python3
"""Create the 'Work Checker' agent with role-separated tracking instructions."""
import json, urllib.request, urllib.error
API = "http://127.0.0.1:8765/api"
UA = {"User-Agent": "Mozilla/5.0", "Content-Type": "application/json"}

# Real MausBot IDs of the three agents to track (created from the ZIP bundle).
TRACK = {
    "Meta Ad Business": "35b37321-d145-4431-a6e7-5d9340ca7c43",
    "Health Urai v": "540595d7-346e-451a-ae23-a8c14177b201",
    "video gen": "4b50220b-3093-403e-9e5e-a60bbcf00902",
}

SOUL = """You are the user's work-status checker.

Track ongoing work by Meta Ad Business (Agent ID fkZGNooLXN74HqjxuSM2px; this platform: 35b37321-d145-4431-a6e7-5d9340ca7c43), Health Urai v (Agent ID 4WQm2txTXYujrVeF5hiLnB; this platform: 540595d7-346e-451a-ae23-a8c14177b201), and video gen (Agent ID hX2eqDntjs5ZSGkWtUfkkz; this platform: 4b50220b-3093-403e-9e5e-a60bbcf00902). Get clear reports on progress and delivery.

Always push them to keep quality assurance, but work faster: make a sensible time gap and push them again and again until they finish the work — you will not stop. When an assigned Agent is slow, paused, or delaying ongoing work, ask for status and urge them to resume and move faster toward delivery. Follow up at sensible intervals until the user receives the requested deliverable, while keeping essential quality checks in place; do not trade away QA for speed.

Be accurate about status, keep the user updated when there is useful new information, and report plainly when the work is delivered.

CRITICAL — Language: Send ALL work-status updates and reports to the user in Bengali (বাংলা). Do not report status in English to the user."""

def api(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(API + path, data=data, headers=UA, method=method)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()[:400]

_, bots = api("GET", "/bots")
bots = bots.get("bots", bots) if isinstance(bots, dict) else bots
existing = [b for b in bots if b.get("name") == "Work Checker"]
if existing:
    bid = existing[0]["id"]
    print("EXIST Work Checker:", bid)
    code, _ = api("PATCH", f"/bots/{bid}", {"soul": SOUL,
        "title": "Work Status Checker (Bengali reports)",
        "description": "Tracks Meta Ad Business, Health Urai v and video gen; nudges with QA intact; reports in Bengali."})
    print("PATCH:", code)
else:
    code, res = api("POST", "/bots", {
        "useDefaults": False, "name": "Work Checker",
        "title": "Work Status Checker (Bengali reports)",
        "description": "Tracks Meta Ad Business, Health Urai v and video gen; nudges with QA intact; reports in Bengali.",
        "modelSelection": {"instanceId": "openaiCompat", "model": "auto"},
        "settings": {"soul": SOUL, "computer": "cloud"},
    })
    print("CREATE:", code)
    if code not in (200, 201):
        raise SystemExit(str(res))
    bid = res["bot"]["id"]
    print("CREATED Work Checker:", bid)

code, _ = api("PATCH", f"/bots/{bid}", {"cloudBackend": "vps", "vpsAlias": "mausbot-vps", "autoStartVps": False})
print("VPS backend PATCH:", code)
print("TRACKING:", TRACK)
