#!/usr/bin/env python3
import json, urllib.request, os
API = "http://127.0.0.1:8765/api"
UA = {"User-Agent": "Mozilla/5.0"}
def get(path):
    req = urllib.request.Request(API + path, headers=UA)
    return json.loads(urllib.request.urlopen(req, timeout=30).read().decode())

DATA = "/var/www/openmausbot/data/workspaces"
bots = get("/bots")
bots = bots.get("bots", bots) if isinstance(bots, dict) else bots
names = ["video gen", "Health Urai v", "LinkedIn vid gen", "Meta Ad Business"]
print("=== FINAL REGISTRY ===")
for n in names:
    b = [x for x in bots if x.get("name") == n]
    if not b:
        print(n, "MISSING"); continue
    b = b[0]
    skills = get(f"/bots/{b['id']}/skills").get("skills", [])
    en = [s["name"] for s in skills]
    ws = f"{DATA}/{b['id']}"
    refs = sum(len(f) for _,_,f in os.walk(ws + "/references"))
    mem = len([f for f in os.listdir(ws + "/memory")]) if os.path.isdir(ws + "/memory") else 0
    soul = b.get("soul", "")
    print(json.dumps({
        "name": n, "id": b["id"], "title": b.get("title", ""),
        "soul_chars": len(soul), "soul_head": soul[:60].replace("\n", " "),
        "model": b.get("modelSelection"), "skills": en,
        "reference_files": refs, "memory_files": mem,
        "computer": b.get("computer"), "cloudBackend": b.get("cloudBackend"),
    }))
print("\n=== COMPARTMENTALIZATION CHECKS ===")
by = {x["name"]: x for x in bots if x.get("name") in names}
meta = by.get("Meta Ad Business", {})
print("Meta soul empty:", len(meta.get("soul", "")) == 0)
print("Meta skills empty:", len([s for s in get(f"/bots/{meta['id']}/skills").get("skills", [])]) == 0)
health = by.get("Health Urai v", {})
hsoul = health.get("soul", "")
print("Health has health instructions:", "health" in hsoul.lower() and "rimi" in hsoul.lower())
print("Health has NO EngineersTech brand in soul:", "engineerstech" not in hsoul.lower())
vg = by.get("video gen", {})
print("video gen has EngineersTech instructions:", "engineerstech" in vg.get("soul", "").lower())
li = by.get("LinkedIn vid gen", {})
print("LinkedIn has LinkedIn instructions:", "linkedin" in li.get("soul", "").lower())
