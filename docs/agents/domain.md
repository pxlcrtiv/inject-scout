# Domain Doc Consumer Rules

**Layout:** single-context — one CONTEXT.md at the repo root, ADRs in docs/adr/.
**CONTEXT.md:** present at repo root — read it first for system context.
**ADR format:** docs/adr/YYYY-MM-DD-short-title.md
**Consumer rule:** agents read CONTEXT.md before writing code; ADRs explain past decisions.

If CONTEXT.md or docs/adr/ is absent for the area you're working in, proceed silently — don't flag the absence or suggest creating them upfront. The domain-modeling skill creates them lazily when terms or decisions actually get resolved.
