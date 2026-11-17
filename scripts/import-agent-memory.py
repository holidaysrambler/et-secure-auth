#!/usr/bin/env python3
"""Supply durable memory from the Four-Agent ZIP into MausBot's memory system.

MausBot loads MEMORY.md into every prompt; detailed topic notes live in
memory/<topic>.md with YAML frontmatter and are referenced from the index.
Each agent gets only ITS OWN role's memory. Meta Ad Business gets none
(the archive explicitly has no saved memory for it).
"""
import re, shutil
from pathlib import Path

BASE = Path("/home/reeha/four-agents/agents-skills-memory-api-and-work-2026-11-17")
DATA = Path("/var/www/openmausbot/data/workspaces")

BOTS = {
    "video gen": "4b50220b-3093-403e-9e5e-a60bbcf00902",
    "Health Urai v": "540595d7-346e-451a-ae23-a8c14177b201",
    "LinkedIn vid gen": "0b8b660e-d30e-4cd8-a7fe-adf6231941d5",
    "Meta Ad Business": "35b37321-d145-4431-a6e7-5d9340ca7c43",
}

# Topic notes per role: (topic filename, title, source file in archive, aliases)
TOPICS = {
    "video gen": [
        ("compositing-memory.md", "Cross-Agent Compositing Memory",
         "skills/integrated-motion-graphics-compositing/references/project-memory.md",
         ["compositing", "shared method"]),
        ("asset-catalog.md", "EngineersTech 3D Asset Catalog",
         "skills/integrated-motion-graphics-compositing/references/asset-catalog.md",
         ["3d assets", "glb"]),
        ("technique-catalog.md", "Motion/SFX Technique Catalog",
         "skills/integrated-motion-graphics-compositing/references/technique-catalog.md",
         ["techniques", "effects"]),
        ("ecom-ep01-v5.md", "E-commerce Episode 1 v5 Project Notes",
         "work/video-gen/engineerstech-ecom-ep01-review-v5/README.md",
         ["e-commerce", "v5"]),
    ],
    "Health Urai v": [
        ("series-continuity.md", "Health Series Continuity (Rimi)",
         "work/health/diabetes-consistency-pack/project-memory.md",
         ["rimi", "continuity"]),
        ("production-instructions.md", "Health Production Instructions",
         "work/health/diabetes-consistency-pack/production-instructions.md",
         ["production"]),
        ("health-claims.md", "Health Claims & Caption Safety",
         "skills/health-tip-storyteller/references/health-claims-and-captions.md",
         ["medical safety", "claims"]),
        ("series-style.md", "Series Style & Character",
         "skills/health-tip-storyteller/references/series-style-and-character.md",
         ["style"]),
        ("episode-checklist.md", "Episode Production Checklist",
         "skills/health-tip-storyteller/templates/episode-checklist.md",
         ["checklist"]),
        ("inventory-provenance-qa.md", "Diabetes Pack Inventory & Provenance QA",
         "work/health/diabetes-consistency-pack/inventory-provenance-qa.md",
         ["provenance"]),
    ],
    "LinkedIn vid gen": [
        ("compositing-memory.md", "Cross-Agent Compositing Memory",
         "skills/integrated-motion-graphics-compositing/references/project-memory.md",
         ["compositing", "shared method"]),
        ("asset-catalog.md", "EngineersTech 3D Asset Catalog",
         "skills/integrated-motion-graphics-compositing/references/asset-catalog.md",
         ["3d assets", "glb"]),
        ("linkedin-v2.md", "LinkedIn Established-Business v2 Project Notes",
         "work/linkedin/engineerstech-established-business-linkedin-v2/README.md",
         ["linkedin", "v2"]),
    ],
    "Meta Ad Business": [],  # no saved memory in archive
}

# The primary durable memory fact-blocks injected straight into MEMORY.md.
PRIMARY = {
    "video gen": "skills/integrated-motion-graphics-compositing/references/project-memory.md",
    "Health Urai v": "work/health/diabetes-consistency-pack/project-memory.md",
    "LinkedIn vid gen": "skills/integrated-motion-graphics-compositing/references/project-memory.md",
    "Meta Ad Business": None,
}


def frontmatter(title, aliases):
    a = ("aliases: [" + ", ".join(aliases) + "]\n") if aliases else ""
    return f"---\ntitle: {title}\n{a}---\n\n"


def clean(text):
    # strip an existing frontmatter block if the source already has one
    return re.sub(r"^---\r?\n[\s\S]*?\r?\n---(?:\r?\n|$)", "", text, count=1).strip()


for name, bid in BOTS.items():
    ws = DATA / bid
    mdir = ws / "memory"
    mdir.mkdir(parents=True, exist_ok=True)
    # Clear old topic files we previously created (keep any log/ and other agent-authored notes)
    for old in ("project-memory.md", "asset-catalog.md", "production-instructions.md"):
        p = mdir / old
        if p.exists():
            p.unlink()

    index_lines = []
    # 1) Primary durable memory -> top of MEMORY.md (injected every turn)
    prim = PRIMARY[name]
    if prim:
        ptext = clean((BASE / prim).read_text(encoding="utf-8"))
        # keep the whole thing if it fits comfortably under 24KB/200 lines
        if len(ptext) < 18000 and ptext.count("\n") < 150:
            index_lines.append("# Durable memory restored from the previous session (Four-Agent ZIP)\n")
            index_lines.append(ptext)
            index_lines.append("")

    # 2) Detailed topic files + index entries
    index_lines.append("# Detailed notes (read with your memory tools when relevant)\n")
    for fname, title, src, aliases in TOPICS[name]:
        sp = BASE / src
        if not sp.is_file():
            print(f"  SKIP missing source {src}")
            continue
        body = frontmatter(title, aliases) + clean(sp.read_text(encoding="utf-8")) + "\n"
        (mdir / fname).write_text(body, encoding="utf-8")
        index_lines.append(f"- memory/{fname} — {title}")
        print(f"  {name}: wrote memory/{fname} ({len(body)} bytes)")

    if index_lines:
        (ws / "MEMORY.md").write_text("\n".join(index_lines).rstrip() + "\n", encoding="utf-8")
    else:
        # Meta Ad Business: explicitly no memory
        (ws / "MEMORY.md").write_text("", encoding="utf-8")
    print(f"{name}: MEMORY.md = {(ws / 'MEMORY.md').stat().st_size} bytes, topics = {len(TOPICS[name])}")

print("\nDone. Each agent's MEMORY.md is injected into its prompts; topic notes are on disk.")
