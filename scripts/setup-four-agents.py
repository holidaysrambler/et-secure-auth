#!/usr/bin/env python3
"""Create the 4 distinct Cue/Manus agents as MausBot bots from the ZIP bundle.

Role boundaries come from START_HERE/ONE_PROMPT_RECREATE_FOUR_AGENTS.txt:
- video gen / Health Urai v / LinkedIn vid gen: role-specific user-editable
  instructions + handoff + shared production rules; matching skills only.
- Meta Ad Business: EMPTY instructions, no skills, no video memory/assets.
No credentials, IDs, sessions or permissions are cloned.
"""
import json, os, re, shutil, urllib.request, urllib.error
from pathlib import Path

BASE = Path("/home/reeha/four-agents/agents-skills-memory-api-and-work-2026-11-17")
DATA = Path("/var/www/openmausbot/data")
API = "http://127.0.0.1:8765/api"
UA = {"User-Agent": "Mozilla/5.0", "Content-Type": "application/json"}


def api(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(API + path, data=data, headers=UA, method=method)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()[:500]


def read(p):
    return (BASE / p).read_text(encoding="utf-8")


def section(name, text):
    """Extract the 'Agent: <name>' user-editable block from the profile export."""
    m = re.search(r"^Agent:\s*" + re.escape(name) + r"\s*$(.*?)(?=^---\s*$|\Z)",
                  text, re.M | re.S)
    if not m:
        raise SystemExit(f"missing instruction section for {name}")
    return m.group(1).strip()


INSTR = read("instructions/agents-instructions.txt")
SHARED = read("instructions/agent-handoff/shared-production-instructions.md")
HANDOFF = {
    "video gen": read("instructions/agent-handoff/video-gen.md"),
    "Health Urai v": read("instructions/agent-handoff/health-urai-v.md"),
    "LinkedIn vid gen": read("instructions/agent-handoff/linkedin-video-gen.md"),
}

SOULS = {}
for name in ("video gen", "Health Urai v", "LinkedIn vid gen"):
    SOULS[name] = (
        section(name, INSTR)
        + "\n\n---\n\n# Handoff brief\n\n" + HANDOFF[name]
        + "\n\n---\n\n" + SHARED
    )
# Meta: archive explicitly has NO saved user-editable profile instruction.
SOULS["Meta Ad Business"] = ""

ROLES = {
    "video gen": ("Senior EngineersTech Campaign Video & Motion Designer",
                  "Senior motion design and EngineersTech campaign video production; review-only cuts.",
                  ["integrated-motion-graphics-compositing"]),
    "Health Urai v": ("Health Video Creator — Rimi Continuity",
                      "Health-tip videos, Rimi character continuity, medically-sourced, review-only.",
                      ["health-tip-storyteller", "integrated-motion-graphics-compositing"]),
    "LinkedIn vid gen": ("LinkedIn Video Producer",
                         "Polished LinkedIn product/software videos; brand and format preserved; review-only.",
                         ["integrated-motion-graphics-compositing"]),
    "Meta Ad Business": ("Marketing, Audience & Campaign Planning",
                         "Role label only — the archive has no saved profile instructions. Planning/analysis unless separately authorized.",
                         []),  # no skills, no video memory/assets
}

# Get existing bots; keep IDs for exact-name matches.
_, bots = api("GET", "/bots")
BOTS = bots.get("bots", bots) if isinstance(bots, dict) else bots
by_name = {b["name"]: b for b in BOTS}
print("Existing bots:", list(by_name))

ids = {}
for name, (title, desc, _skills) in ROLES.items():
    if name in by_name:
        ids[name] = by_name[name]["id"]
        print(f"EXIST {name}: {ids[name]}")
    else:
        code, res = api("POST", "/bots", {
            "useDefaults": False, "name": name, "title": title, "description": desc,
            "modelSelection": {"instanceId": "openaiCompat", "model": "auto"},
            "settings": {"soul": SOULS[name], "computer": "cloud"},
        })
        if code not in (200, 201):
            raise SystemExit(f"create {name} failed: {code} {res}")
        ids[name] = res["bot"]["id"]
        print(f"CREATE {name}: {ids[name]}")

# Set exact soul on every bot (incl. the pre-created 'video gen' placeholder).
for name, bot_id in ids.items():
    code, res = api("PATCH", f"/bots/{bot_id}", {"soul": SOULS[name], "title": ROLES[name][0],
                                                 "description": ROLES[name][1]})
    print(f"PATCH soul {name}: {code}")

# Install skills. Only the three video agents get them.
def skill_md(name):
    folder = BASE / "skills" / name / "SKILL.md"
    text = folder.read_text(encoding="utf-8")
    desc = ""
    m = re.match(r"^---\s*\n(.*?)\n---", text, re.S)
    if m:
        dm = re.search(r"^description:\s*(.+)$", m.group(1), re.M)
        if dm:
            desc = dm.group(1).strip()
    return text, desc[:1000]

for name, (_t, _d, skills) in ROLES.items():
    bot_id = ids[name]
    for s in skills:
        text, desc = skill_md(s)
        code, res = api("POST", f"/bots/{bot_id}/skill-template", {
            "name": s, "description": desc, "warnings": [],
            "source": f"archive:{s}.skill", "text": text, "enabled": True,
        })
        print(f"SKILL {name} <- {s}: {code}")
        # Copy readable references/templates into the installed skill folder so
        # "even a single text file" from the bundle is available to the bot.
        dst = DATA / "workspaces" / bot_id / "skills" / s
        src = BASE / "skills" / s
        for sub in ("references", "templates"):
            if (src / sub).is_dir():
                shutil.copytree(src / sub, dst / sub, dirs_exist_ok=True)

# Copy the role-relevant project references into each bot's workspace.
project_refs = {
    "video gen": ["assets/engineerstech-campaign-12-model-set",
                  "work/video-gen/engineerstech-ecom-ep01-review-v5"],
    "Health Urai v": ["work/health"],
    "LinkedIn vid gen": ["work/linkedin/engineerstech-established-business-linkedin-v2"],
    "Meta Ad Business": [],  # no video assets / no campaign-analysis file in archive
}
for name, refs in project_refs.items():
    bot_id = ids[name]
    ws = DATA / "workspaces" / bot_id / "references"
    ws.mkdir(parents=True, exist_ok=True)
    for ref in refs:
        src = BASE / ref
        dest = ws / Path(ref).name
        if src.is_dir():
            shutil.copytree(src, dest, dirs_exist_ok=True)
            print(f"FILES {name} <- {ref}")
        elif src.is_file():
            shutil.copy2(src, dest)
            print(f"FILE {name} <- {ref}")

# Durable project memory (only for the roles that have it in the archive).
memory_files = {
    "video gen": {
        "project-memory.md": "skills/integrated-motion-graphics-compositing/references/project-memory.md",
        "asset-catalog.md": "skills/integrated-motion-graphics-compositing/references/asset-catalog.md",
    },
    "Health Urai v": {
        "project-memory.md": "work/health/diabetes-consistency-pack/project-memory.md",
        "production-instructions.md": "work/health/diabetes-consistency-pack/production-instructions.md",
    },
    "LinkedIn vid gen": {
        "project-memory.md": "skills/integrated-motion-graphics-compositing/references/project-memory.md",
    },
    "Meta Ad Business": {},
}
for name, files in memory_files.items():
    bot_id = ids[name]
    mdir = DATA / "workspaces" / bot_id / "memory"
    mdir.mkdir(parents=True, exist_ok=True)
    lines = []
    for out, src in files.items():
        p = BASE / src
        if p.is_file():
            shutil.copy2(p, mdir / out)
            lines.append(f"- memory/{out} · from archive {src}")
    if lines:
        (DATA / "workspaces" / bot_id / "MEMORY.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

print("\n=== REGISTRY ===")
for name, bid in ids.items():
    _, skills = api("GET", f"/bots/{bid}/skills")
    names = [s["name"] for s in skills.get("skills", [])] if isinstance(skills, dict) else []
    print(json.dumps({"name": name, "id": bid, "role": ROLES[name][0],
                      "soul_chars": len(SOULS[name]), "skills": names,
                      "existing": name in by_name}))
