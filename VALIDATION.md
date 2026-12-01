# Offline validation

2026-12-01, Python 3.14.2, standard library only.

- `python -B -m unittest discover -s tests -v`: **24 passed**, exit 0.
- `python -B examples/demo.py`: two identical outputs, exit 0. Three source lines covered exactly once; three role contracts and one coverage matrix built in memory. The missing host schema grants no root tools.
- `python -B scripts/compile_policy.py --check`: exit 0, four artifacts, no writes.
- Tests include byte-identical artifact generation across source locations, source tampering, gap/overlap rejection, invalid aliases and roles, prompt path escape, default source binding, permission intersection and fail-closed cases.
- Source/export hash check: all four entries in `PROVENANCE.json` match their respective files. Two adapted modules independently matched their documented substitutions exactly; the permission resolver is byte-identical.
- License: byte-identical to the installed upstream working-tree notice; text matches the pinned upstream commit after normalizing CRLF/LF. No new license grant.
- Targeted content audit: zero hits for private path/identity markers, original policy identifiers, source fingerprint and common credential patterns. Only the files in `ALLOWLIST.txt` are intended for publication. This is a bounded audit, not a proof of absence of every possible secret.

The demo and tests run without any Hermes agent, provider, gateway, memory, or network calls. The generated examples are synthetic. Runtime enforcement, live authorization and model behavior are outside the scope of these tests. The original CLI emits an absolute output-directory path at runtime; no such reports are included in this repository.
