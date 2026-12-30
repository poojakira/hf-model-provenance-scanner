# Product Brief: HF Model Provenance Scanner

*Original fixture review on December 25, 2026 against `main` (`f7f29fd`). Independent product, not commercially released. Latest reviewed release assessment: **PARTIAL**; independent closing security review **BLOCKED**.*

**Inspect artifacts before loading them.** Hold the rollout when a required comparison is unavailable, the scanner reports incomplete evidence or a new high-risk finding needs investigation.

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

## Why the scanner separates inspection from approval

A platform reviewer needs a repeatable decision without giving an untrusted loader access to the runner. The scanner uses static inspection and supports a saved baseline for comparison. That sacrifices visibility into runtime behavior. A trusted publisher can still ship a changed model, and matching hashes establish byte equality only.

1. [Remote discovery](../scanner/utils/hf_api.py) resolves revisions to commit IDs. The organization check supplies context, separate from artifact integrity. Restrict token scope and record the revision.
2. [The CLI](../scanner/cli.py) routes inputs to format-specific checks. Local file limits constrain reads. Parser work runs in process, and the outer file limit alone cannot bound all memory used by expanded archives. Keep resource limits outside the scanner. Decline dynamic execution.
3. [Temporal comparison](../scanner/analyzer/temporal_scanner.py) uses file hashes and findings from a separately trusted baseline. Previously, an unavailable baseline could leave a clean result unchanged and risk comparison used the initial score. The CLI now rejects missing or unparseable requested baselines with exit 2 and computes risk before comparing. A reviewer still has to establish the baseline's origin and relevance.
4. Inspect the exit status and JSON completeness before using findings, SARIF or the generated AIBOM. Require the current report from the same run. These outputs cannot attest to publisher identity, model behavior or training lineage.

Run `python -m pytest tests/test_reviewer_journey.py -q` to reproduce the four decisions and missing-baseline and risk-escalation controls. The [optional enrichment instructions](../README.md#mitre-attck-v19-enrichment) use the Git pin declared in [pyproject.toml](../pyproject.toml). Run `python -m pytest tests/test_attack_mapping.py -q` after provisioning Core and its verified data. A skipped module provides no integration evidence.

## Requirements

| ID | Requirement | Status |
| --- | --- | --- |
| F1 | Inspect supported formats without executing them | Met: static analysis only |
| F2 | Never report an unanalyzable artifact as clean | The truncated pickle fixture yields INDETERMINATE. Unverified formats still require review |
| F3 | Detect change relative to a trusted baseline | Met: HFS-061 (tested) |
| F4 | CI-friendly output and exit codes | Met: JSON, SARIF, HTML; `--fail-on`, `--enforce` |
| F5 | Resolve remote revisions to immutable SHAs | Implemented; not exercised in this review (needs network) |
| R1 | Large-artifact handling | Bounded by `--max-binary-mb`; large-model acceptance not verified |

## Roadmap

| Item | Problem | State |
| --- | --- | --- |
| Reviewer-journey regression test and brief | Outcomes were documented without a pinned test | Implemented |
| Working ATT&CK mapping instructions | Documented install and export commands failed | Implemented |
| Resolvable `[attack]` extra | Git must be installed | Implemented using a direct immutable reference |
| Independent closing security review | Required to move past PARTIAL | Blocked |
| Benign-model false-positive benchmark | Fixture results are not a field rate | Planned |
| Behavioral or backdoor analysis | n/a | Out of scope |

## Decision record · preserve uncertainty across handoffs

A monitor operator can mistake an exit-zero scan for full inspection because the CLI defaults to a severity threshold. Changing every exit code would disrupt advisory pipelines. Instead, the [polling monitor](../scanner/monitor.py) requires explicit COMPLETE evidence, a risk object and a successful exit without errors before returning CLEAN. CLEAN requires an empty findings list. REVIEW means findings did not trip the configured threshold. HIT takes priority even for a partial result. SKIPPED needs manual review. Polling deduplicates by repository, so rerun the exact revision separately. [Monitor cases](../tests/test_monitor.py) cover missing status, failures and threshold precedence.

The [CLI](../scanner/cli.py) refuses to save incomplete comparison baselines even with the severity gate disabled. Use different paths for the reviewed baseline, candidate baseline, reports and AIBOM. Restrict writes to approved copies. A complete scan can include a critical finding. Require human approval before promotion. For gating, require exit zero with `--enforce`, JSON COMPLETE and an explicit severity policy. A missing report blocks approval. SARIF invocation properties, text and HTML expose completeness. A result viewer may hide invocation properties. Keep the JSON decision alongside exported artifacts.

## Proposed measurement and investment decision

Before expanding format support, ask consenting ML reviewers to classify the four local cases blind, then observe their normal process on an approved benign corpus. Compare with their current [Hub checks](https://huggingface.co/docs/hub/security) on matched revisions where available. Repeat with a larger corpus only if the independent review closes. The trade-off is analyst time spent adjudicating findings against fewer unnecessary holds. Never upload private artifacts to run a comparison.

The proposed product owner reviews these measures per pilot round, split by format and size. Baselines are **Not measured** and targets await a pilot. Record only case IDs, timestamps, status and adjudication. Keep incomplete and abandoned cases visible. A missed dangerous fixture blocks rollout regardless of speed.

| Decision | Measure and source | Guardrail or limitation |
| --- | --- | --- |
| Simplify handoff | Median time from assignment to signed decision in review log | Report unresolved count separately |
| Invest in parser coverage | Non-COMPLETE or missing reports / attempts in runner log | Separate infrastructure errors |
| Tune rules | Incorrect flags / adjudicated flags in blinded review | Track unflagged harmful controls too |
| Improve comparisons | Median minutes from drift alert to disposition in review log | Stratify by change type |
| Improve instructions | Decisions matching independently adjudicated action / assigned cases | Fixture agreement cannot estimate field safety |

## December 25 fixture snapshot

| Measure | Value | Basis |
| --- | --- | --- |
| Journey outcomes matching documentation | 4 of 4 | Measured, fixtures |
| Test suite | 259 passed, 3 skipped, 6 subtests | Local, Python 3.12, with the `service` extra |
| Fixture detection | See LIMITATIONS.md | Fixture-only; not a field detection rate |
| False positives on real benign models | Not measured | |

## Feedback

Open an issue. Do not upload private model files or tokens. Report vulnerabilities privately as described in [SECURITY.md](../SECURITY.md).

### Protect the review record

Use distinct files for the trusted baseline, proposed replacement, scan report and AI bill of materials. The CLI checks resolved destinations and existing file identities before scanning. Keep these paths in a controlled directory. Concurrent filesystem changes are outside that check. The monitor’s flagged-only feed can omit REVIEW and SKIPPED results. Inspect the full scan record and arrange a fresh scan after resolving incomplete evidence.
