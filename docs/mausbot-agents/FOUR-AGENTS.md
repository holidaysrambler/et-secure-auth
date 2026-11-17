# Four MausBot agents (from `Four-Agent_ZIP (1).zip`)

Recreated as four **distinct** MausBot bots per the bundle's
`START_HERE/ONE_PROMPT_RECREATE_FOUR_AGENTS.txt`. No credentials, IDs, sessions,
permissions, or accounts were cloned. All bots use the OpenAI-compatible engine
(`openaiCompat` → urai-router `:8792/v1`) and the BYO-VPS computer backend
(`mausbot-vps`, see `scripts/setup-mausbot-vps-computer.sh`).

| Agent | ID | Instructions | Skills | References / memory |
|---|---|---|---|---|
| video gen | `4b50220b-3093-403e-9e5e-a60bbcf00902` | role section + video-gen handoff + shared compositing | `integrated-motion-graphics-compositing` | 12-model GLB set + e-commerce Ep01 v5 project; skill project-memory + asset catalog |
| Health Urai v | `540595d7-346e-451a-ae23-a8c14177b201` | role section + health-urai-v handoff + relevant shared compositing (EngineersTech-assets block removed) | `health-tip-storyteller`, `integrated-motion-graphics-compositing` | `work/health/` (diabetes pack + source projects); diabetes project-memory + production instructions |
| LinkedIn vid gen | `0b8b660e-d30e-4cd8-a7fe-adf6231941d5` | role section + linkedin-video-gen handoff + shared compositing | `integrated-motion-graphics-compositing` | LinkedIn v2 project; skill project-memory |
| Meta Ad Business | `35b37321-d145-4431-a6e7-5d9340ca7c43` | **empty** (archive has no saved instructions) | **none** | **none** — no video skills/assets/campaign-analysis file assigned |

## Setup
1. Archive uploaded to VPS at `/home/reeha/Four-Agent_ZIP (1).zip` (SHA-256
   `64a84fd39b329e81dd50f0f526dfda09152fe39cf9de04edd47ace4c61fc7574`),
   extracted to `/home/reeha/four-agents/`.
2. `python3 scripts/setup-four-agents.py` (on VPS) creates/updates bots, PATCHes
   exact souls, installs skills, and copies every relevant project file into
   each bot's workspace (`workspaces/<id>/references/`) plus memory files.
3. `python3 scripts/verify-four-agents.py` checks compartmentalization.

## Dependencies installed on the VPS
- System: ffmpeg 8, Pillow, Noto Sans Bengali fonts (already present).
- Python: `numpy`, `playwright` (pip, `--break-system-packages`).
- Per-project npm (Remotion 4.0.542, React 18.3.1) installed in all five source
  projects inside the bot workspaces.
- Blender/`bpy` was **not** installed — it is only referenced by one QA script and
  the bundle treats named tools as technique references, not required installs.

## Boundaries preserved
- Review-only cuts until owner approval; no publishing, ads, targeting, or spend.
- Meta Ad Business keeps empty instructions and no video material.
- Health keeps URAI format, Rimi identity, medical safety; no EngineersTech assets by default.
- The unresolved EngineersTech e-commerce v5-revision-vs-separate-video scope gate
  is retained in the video agents' instructions.


## Work Checker agent (5th agent)
- ID: `c3e6e9a1-5380-42db-be0c-49ff255e11e3`
- Tracks Meta Ad Business, Health Urai v, and video gen (both original Cue IDs
  and real MausBot IDs are in its instructions).
- Pushes the three agents repeatedly at sensible intervals with QA intact;
  reports status to the user in Bengali (বাংলা).
- Created via `scripts/create-work-checker.py`.


## Previous-session memory (restored from ZIP)
`python3 scripts/import-agent-memory.py` (on VPS) supplied each agent's durable
memory from the ZIP into MausBot's memory system:
- `MEMORY.md` (injected into every prompt) holds the primary durable memory block
  from the archive (cross-agent compositing memory / health series continuity).
- Detailed notes are in `memory/<topic>.md` with YAML frontmatter, referenced from
  the index — read with the agents' memory tools when relevant.
- video gen: 4 topics (compositing, asset catalog, technique catalog, e-comm v5);
  Health Urai v: 6 topics (Rimi continuity, production, health claims, style,
  checklist, provenance QA); LinkedIn vid gen: 3 topics (compositing, assets,
  LinkedIn v2). Meta Ad Business: none (archive has no saved memory).
- Verified via `loadMemory()` and `/api/bots/<id>/memory` — all loaded, not truncated.
