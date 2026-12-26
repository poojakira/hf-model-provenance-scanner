# Product Brief: HF Model Provenance Scanner

*Reviewed December 25, 2026 against `main` (`f7f29fd`). Independent product, not commercially released. Latest reviewed release assessment: **PARTIAL**; independent closing security review **BLOCKED**.*

## Problem

Teams download model weights, tokenizers and loader code from public hubs and load them in trusted environments. Some serialization formats (Python pickle in particular) run code when they are loaded, so "just loading the model to check it" is itself the risk. Reviewers need to inspect an artifact without executing it, and need to know when a trusted model changes.

## Intended users

| Persona | Job to be done | Current alternative |
| --- | --- | --- |
| ML engineer adopting a public model | Decide whether a model is safe enough to load in a dev or CI environment | Trust the publisher; convert to SafeTensors when possible |
| Security reviewer | Approve or reject a model artifact with a written reason | Manual inspection, hub-provided scanning |
| Platform team | Block risky artifacts in CI or at admission | Custom scripts |

Intended users only. No external organization is known to use the scanner.

## Reviewer journey (verified December 25, 2026 with committed fixtures, no network)

| Step | Input | Result | Reviewer decision |
| --- | --- | --- | --- |
| 1. Select artifact | Local directory with `model.safetensors` + `config.json` | `--enforce`: exit 0, risk LOW, completeness COMPLETE, 0 findings | Proceed with normal review. A clean scan is **not** proof of safety |
| 2. Dangerous serialization | `pytorch_model.bin` that is a pickle calling `os.system` | Exit 1; HFS-050 critical, CWE-502, remediation "Do NOT load this model" | Reject; ask for SafeTensors from a trusted source |
| 3. Unanalyzable artifact | Truncated pickle | Exit 1; completeness INDETERMINATE (HFS-096), risk HIGH | Treat as unreviewed; never as clean |
| 4. Change after approval | Save baseline, then replace weights with a file whose metadata contains scripts/URLs | Exit 1; HFS-053 high plus HFS-061 critical "new finding since trusted baseline" | Stop the rollout; investigate the change |

`tests/test_reviewer_journey.py` pins all four outcomes.

## Which risks it can and cannot identify

| Can identify (static) | Needs human review | Out of scope |
| --- | --- | --- |
| Pickle opcodes that call dangerous functions | Whether a flagged loader script is actually malicious | Backdoors or poisoned behavior in weights |
| Suspicious SafeTensors/GGUF metadata | Whether a new dependency is legitimate | Whether the publisher is who they claim |
| Unsafe loader code patterns (exec, subprocess, obfuscation) | Whether a change since baseline is an expected update | Training-data lineage |
| Unanalyzable or truncated streams | | Runtime behavior after loading |
| Changes since a trusted baseline | | Model quality or bias |

## Why non-executing inspection matters

The scanner never deserializes the model or imports its code. That lets a reviewer look at an untrusted artifact on a workstation or CI runner without giving it a chance to run.

## Finding during this review: ATT&CK mapping install path was broken

- The README said `pip install -e ".[attack]"`. That cannot work: `attack-v19-core` is not on PyPI (HTTP 404, December 25, 2026), so the extra has no distribution to resolve.
- The README's `python -m scanner.attack_mapping.reporter --output ...` command writes nothing, because the module has no CLI entry point.
- Corrected in this change. The README now shows a pinned Git install and a short Python example. With that install, the four ATT&CK mapping tests pass.
- The `[attack]` extra in `pyproject.toml` is unchanged and still unresolvable. Fixing it means either publishing attack-v19-core or changing the extra to a direct URL, which is a packaging decision for the owner.

## Requirements

| ID | Requirement | Status |
| --- | --- | --- |
| F1 | Inspect supported formats without executing them | Met: static analysis only |
| F2 | Never report an unanalyzable artifact as clean | Met: INDETERMINATE (tested) |
| F3 | Detect change relative to a trusted baseline | Met: HFS-061 (tested) |
| F4 | CI-friendly output and exit codes | Met: JSON, SARIF, HTML; `--fail-on`, `--enforce` |
| F5 | Resolve remote revisions to immutable SHAs | Implemented; not exercised in this review (needs network) |
| R1 | Large-artifact handling | Bounded by `--max-binary-mb`; large-model acceptance not verified |

## Roadmap

| Item | Problem | State |
| --- | --- | --- |
| Reviewer-journey regression test and brief | Outcomes were documented without a pinned test | **Shipped (this change)** |
| Working ATT&CK mapping instructions | Documented install and export commands failed | **Shipped (this change)** |
| Resolvable `[attack]` extra | Extra cannot install | Planned (owner decision: publish or use a direct reference) |
| Independent closing security review | Required to move past PARTIAL | Blocked |
| Benign-model false-positive benchmark | Fixture results are not a field rate | Planned |
| Behavioral or backdoor analysis | n/a | Out of scope |

## Measures

| Measure | Value | Basis |
| --- | --- | --- |
| Journey outcomes matching documentation | 4 of 4 | Measured, fixtures |
| Test suite | 259 passed, 3 skipped, 6 subtests | Local, Python 3.12, with the `service` extra |
| Fixture detection | See LIMITATIONS.md | Fixture-only; not a field detection rate |
| False positives on real benign models | Not measured | |

## Feedback

Open an issue. Do not upload private model files or tokens. Report vulnerabilities privately as described in [SECURITY.md](../SECURITY.md).
