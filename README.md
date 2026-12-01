# Alfons Policy Compiler

A standalone, source-derived extraction of the policy compiler, role registry, and runtime permission resolver from the custom Alfons orchestration layer for [Hermes Agent](https://github.com/NousResearch/hermes-agent).

The compiler validates an explicitly authored policy against the exact bytes of its SOUL document, rejects missing or multiply assigned source lines, and emits deterministic JSON role contracts and a coverage matrix. The registry validates role metadata and aliases. The permission resolver narrows the allowed tool names to the caller's capability registry and host-provided schema, with explicit denials taking precedence.

## Try it locally

Python 3.11+; standard library only. No account, model, network, or running Hermes installation is required.

```sh
python -B examples/demo.py
python -B -m unittest discover -s tests -v
python -B scripts/compile_policy.py --check
python -B scripts/compile_policy.py --output-dir policy/generated
```

The example is a fictional catalog workflow with three roles, three source lines, and three rules. The demo builds artifacts in memory and prints their hashes and example grants. The compiler's write mode produces three contracts and a coverage matrix; check mode does not write them. The original CLI report includes the local output directory; the demo deliberately omits machine-specific paths.

## Boundaries

- The source binding checks bytes, not whether policy rules faithfully interpret natural-language intent.
- Permission resolution is a pure decision function; a trusted host must materialize tool names and enforce the decision at dispatch. It is not a process sandbox.
- The default registry binds a synthetic source hash. Explicit registry paths and source overrides are intended for inspection and compilation. They do not establish live authorization.
- Registry snapshots wrap top-level mappings; nested metadata is not deeply immutable. The compiler expects trusted input and does not sandbox arbitrary user-supplied paths.
- No production policies, prompts, contracts, routing configuration, state, or credentials are included. No claim is made about live integration, formal model qualification, or upstream acceptance.

See `PROVENANCE.json` for source and export hashes and exact adaptation scope. The three source modules retain their original logic except for the documented synthetic default binding. The demonstration and tests are newly authored.

Hermes Agent is developed by Nous Research. Its MIT license notice is retained in `third_party/HERMES-LICENSE.txt`. This public source snapshot grants no additional license or redistribution rights to custom Alfons work.
