> **READ THIS LICENSE BEFORE USING THIS REPOSITORY.** Owner-controlled new releases are subject to the [proprietary All Rights Reserved LICENSE](LICENSE): copying, modification, and redistribution require written authorization except where law or GitHub's Terms allow. Previously granted Apache-2.0 rights remain valid for versions covered by that license; see the [historical license](docs/license-history/LICENSE-BEFORE-2026-10-13.txt). Third-party rights remain unaffected.

# HF Model Provenance Scanner

**Inspect the AI model supply chain before loading the model.**

Model artifacts are software supply-chain inputs. This scanner makes supported repository files, serialization formats, loader code, dependencies and provenance indicators inspectable through a non-executing static analysis path. It combines structured binary parsing with code analysis and temporal comparison to produce findings for engineering review and CI.

**Product brief:** [docs/PRODUCT.md](docs/PRODUCT.md) covers the reviewer journey from artifact to decision, which risks are in and out of scope, and the roadmap. A clean scan is not proof that a model is safe. Status: release assessment PARTIAL; independent closing review BLOCKED.

[Architecture](#system-architecture) · [Quick start](#quick-start) · [Verification](#verification) · [Documentation](#documentation) · [License](LICENSE)

Maintainer: [Pooja Kiran](https://github.com/poojakira) · [Engineering portfolio](https://poojakira.github.io/Pooja_Kiran_Portfolio_Website/)

## Design principles

| Layer | Responsibility |
| --- | --- |
| Discovery | Resolve target files and repository revisions. |
| Static analysis | Inspect supported serialized model formats, source and configuration without loading the model. |
| Provenance | Inspect metadata, hashes, dependency and signature evidence. |
| Comparison | Compare baselines and revisions. |
| Integration | Export normalized findings and remediation as text, JSON, SARIF or HTML. |

## System architecture

```text
Target repository / local directory
        |
        v
File discovery and immutable revision resolution
        |
        +--> Python / shell / config / dependency analysis
        +--> Pickle / SafeTensors / GGUF / ONNX / Keras analysis
        +--> Provenance / signature / SBOM checks
        +--> Taint / symbolic / obfuscation analysis
        +--> Temporal baseline comparison
        |
        v
Normalized findings + severity + remediation
        |
        +--> text
        +--> JSON
        +--> SARIF
        +--> HTML
```

The default scanner path is designed to inspect artifacts without importing or executing model repository code.

**Signature scope:** The scanner flags missing signature evidence and can invoke an installed external verifier for local detached signatures. It does not create model signatures or implement Ed25519 signing.

## Quick start

Requires **Python 3.10+**.

```bash
git clone https://github.com/poojakira/hf-model-provenance-scanner.git
cd hf-model-provenance-scanner
python -m pip install -e .
```

Scan a local directory:

```bash
hf-scanner ./model-repo --mode local
```

Scan a Hugging Face repository:

```bash
hf-scanner org/model-name --mode remote
```

Write SARIF for CI or code-scanning workflows:

```bash
hf-scanner ./model-repo --mode local --format sarif --output results.sarif
```

Create a baseline and compare later revisions:

```bash
hf-scanner ./model-repo --mode local --save-baseline baseline.json
hf-scanner ./model-repo --mode local --baseline baseline.json
```

Generate a CycloneDX AI Bill of Materials:

```bash
hf-scanner ./model-repo --mode local --aibom aibom.json
```

Use `--enforce` in CI when incomplete or indeterminate scans must fail rather than pass silently.

## Engineering reference

### Core Capabilities

The scanner combines static and metadata-driven checks across source, configuration, dependencies, and model artifacts.

- **Unsafe serialization:** pickle-derived artifacts and suspicious deserialization behavior.
- **Model-format inspection:** SafeTensors, GGUF, ONNX, Keras, and common binary model extensions.
- **Suspicious source behavior:** Python AST analysis, shell/config scanning, symbolic string resolution, taint analysis, and obfuscation indicators.
- **Supply-chain provenance gaps:** missing signature, SBOM/AIBOM, and provenance/attestation markers.
- **Repository risk signals:** executable loaders, suspicious entry points, dependency anomalies, and organization/publisher policy checks.
- **Temporal drift:** baseline creation and comparison for model/repository changes over time.
- **Machine-readable output:** JSON, SARIF, text, and HTML reports for CI/CD and review workflows.
- **Optional ATT&CK enrichment:** maps selected finding families to MITRE ATT&CK v19 when the optional `attack-v19-core` package is installed.

### Output and CI Use

The CLI supports:

```text
--format text|json|sarif|html
--fail-on critical|high|medium|low|info|never
--enforce
--revision <branch|tag|sha>
--baseline <file>
--save-baseline <file>
--aibom <file>
--no-network
```

This makes the scanner usable as a local review tool, a CI security gate, or an evidence-producing component in a broader model-governance workflow.

### Evidence and Reproduction

The repository keeps evidence separate from marketing claims so results can be checked independently.

- [`VERIFIED_METRICS.md`](VERIFIED_METRICS.md) - latest hosted CI plus separately dated historical poster evidence and red-team counts.
- [`RESUME_EVIDENCE.md`](RESUME_EVIDENCE.md) - historical validation snapshots and reconciliation with later CI growth.
- [`evidence/DETECTION_PROOF.md`](evidence/DETECTION_PROOF.md) - committed detection evidence and reproduction notes.
- [`tests/redteam/`](tests/redteam/) - attack and benign fixtures used for regression testing.
- [`benchmarks/scan_perf.py`](benchmarks/scan_perf.py) - performance regression harness.

Reproduce the principal regression checks with:

```bash
pytest tests/
python tests/redteam/simulate_attacks.py
python tests/redteam/extended_attacks.py
python tests/redteam/test_large_scale.py
```

`tests/redteam/test_detection_counts.py` pins the advertised fixture totals so changes to those counts fail regression tests.

### Fail-Closed Isolation Executor

The existing `--sandbox` subprocess backend is **not** isolation. This adds an
explicit execution boundary in `scanner/isolation/executor.py`:

- **`ExecutorBackend` interface + `RestrictedSubprocessBackend`** enforcing, portably (Windows/POSIX):
  wall-clock timeout with kill, output-size caps, working-dir confinement, and env scrubbing.
- **POSIX-only (guarded):** `resource.setrlimit` for CPU/AS/NOFILE/FSIZE plus `os.setsid`.
- **Fail-closed:** refuses to run untrusted code without an explicit acknowledgment flag.

**UNVERIFIED — requires Linux host + KVM:** committed seccomp / namespace / cgroup-v2 profiles
under `scanner/isolation/profiles/` and a gVisor / Firecracker backend **stub** that raises
`NotImplementedError`. These kernel-isolation pieces are inert on Windows and are **not**
verified here. True kernel isolation is **not** verified on Windows.

Tests: `tests/test_executor.py` = **12 passed, 1 skipped** (the POSIX-only test is skipped on
Windows). Full suite: **260 passed / 1 skipped, plus 6 subtests, no regressions** (Oct 13 2026 CI run [38462464074](https://github.com/poojakira/hf-model-provenance-scanner/actions/runs/38462464074)). See
[`scanner/isolation/README.md`](scanner/isolation/README.md) for the verified-vs-Linux matrix.

### Supply-Chain Signing & Attestation

`.github/workflows/supply-chain-attest.yml` adds cosign **keyless** image signing, a signed
CycloneDX SBOM attestation, SLSA build provenance, and a verify gate.

**UNVERIFIED locally — requires a CI runner with OIDC + registry:** this workflow has not been
executed in the local dev environment. The **verified** part is the existing CycloneDX AIBOM
generator (`scanner/aibom_generator.py`); the signing/attestation pipeline is not verified here.
See [`docs/supply-chain/SIGNING.md`](docs/supply-chain/SIGNING.md).

### MITRE ATT&CK v19 Enrichment

ATT&CK mapping is an **optional library component**, not part of the default scanner CLI output path.

The implementation lives under `scanner/attack_mapping/` and requires the optional [`attack-v19-core`](https://github.com/poojakira/attack-v19-core) dependency. The current enricher covers **10 finding families** through `ATTACKEnricher._rule_table`; it does not map every possible scanner finding.

`attack-v19-core` is not published on PyPI, so `pip install -e ".[attack]"` cannot resolve it. Install it from a pinned Git commit, download the ATT&CK data, then build a Navigator layer from Python. `scanner.attack_mapping.reporter` is a library module, not a CLI.

```bash
pip install "attack-v19-core @ git+https://github.com/poojakira/attack-v19-core.git@471072af019ca2f170a5f50020f4d0ddcf4ccac0"
pip install -e .
python -m attack_v19_core.download
python - <<'PY'
from attack_v19_core import ATTACKIndex, ATTACKLoader
from scanner.attack_mapping.enricher import ATTACKEnricher
from scanner.attack_mapping.reporter import NavigatorLayerReporter

mappings = ATTACKEnricher(ATTACKIndex(ATTACKLoader())).enrich("dependency_confusion", {"confidence": 0.8})
open("navigator_layer.json", "w").write(NavigatorLayerReporter().generate("my-model", mappings))
PY
```

Verified December 25, 2026: the four `tests/test_attack_mapping.py` tests pass with this install; `dependency_confusion` maps to T1195.001.

Selected mappings include supply-chain compromise, unsafe Python execution, impersonation, dependency confusion, credential exposure, and model-card or tokenizer manipulation. See the implementation and tests for the exact current mapping table.

### Additional Documentation

- [`INCIDENT_RUNBOOK.md`](INCIDENT_RUNBOOK.md) - incident-response guidance for the scanner.
- [`docs/API_VERSIONING.md`](docs/API_VERSIONING.md) - CLI and API stability notes.
- [`docs/PERFORMANCE_BASELINE.md`](docs/PERFORMANCE_BASELINE.md) - performance-baseline documentation.
- [`evidence/DETECTION_PROOF.md`](evidence/DETECTION_PROOF.md) - red-team detection evidence.
- [`RESUME_EVIDENCE.md`](RESUME_EVIDENCE.md) - auditable resume-claim evidence.
- [`VERIFIED_METRICS.md`](VERIFIED_METRICS.md) - latest hosted result and archived poster snapshot, with separate run anchors.

## Verification

### December 1 hosted main-branch snapshot

**260 passed, 1 skipped, 6 separate passing subtests, 75.67% Python statement coverage** on hosted Python 3.12 at [source `7fc15fff00a7`](https://github.com/poojakira/hf-model-provenance-scanner/tree/7fc15fff00a792648ff753c539f5316b983ba2bb), [CI run 46725899963](https://github.com/poojakira/hf-model-provenance-scanner/actions/runs/46725899963) and [test job 142923777770](https://github.com/poojakira/hf-model-provenance-scanner/actions/runs/46725899963/job/142923777770). This result is for the December 1 main-branch source, not the 317-pass November candidate. The November local candidate and its PARTIAL release assessment remain distinct; passing CI does not establish production readiness or field effectiveness.

### November 18 reviewed candidate

**Reviewed local candidate (not default branch): 317 passed, 3 skipped, 6 separate passing subtests, 76.08% statement coverage; release decision PARTIAL.** Source: [`ab26ad5cd6fe`](https://github.com/poojakira/hf-model-provenance-scanner/tree/ab26ad5cd6fe28ae1b0986e20da46be9ebb2f27a) · [assessment](https://github.com/poojakira/hf-model-provenance-scanner/blob/ed25d66b72e374f86e2975930b0ed83b9acf3c09/release-evidence/RELEASE_ASSESSMENT.md) · [manifest](https://github.com/poojakira/hf-model-provenance-scanner/blob/ed25d66b72e374f86e2975930b0ed83b9acf3c09/release-evidence/manifest.json) · [draft review #103](https://github.com/poojakira/hf-model-provenance-scanner/pull/103).

The reviewed candidate is separate from the default-branch snapshot. Independent security closure remains BLOCKED; the static scanner does not establish universal model safety.

## Integration boundaries

Static inspection is not proof of publisher identity, training lineage, behavioral safety or absence of backdoors. The November reviewed candidate remains PARTIAL and independent closing security review is BLOCKED. OS-level isolation and signing/attestation features must be assessed against their documented verification states; the default static path does not execute model code. Consult the supported format and deployment limitations before integrating.

## Documentation

[Getting started](GETTING_STARTED.md) · [Integration](INTEGRATION.md) · [Limitations](LIMITATIONS.md) · [Threat and user runbook](ATTACKER_AND_USER_RUNBOOK.md) · [Verified metrics](VERIFIED_METRICS.md)

- [Complete historical README at its original commit](https://github.com/poojakira/hf-model-provenance-scanner/blob/2b4676f8b31d1d0ddd72c9b70f04a3aaf6c8d141/README.md) — earlier metrics, audit history, manual workflow boundaries and integration notes.
- [Reviewed-candidate evidence graphic](poster/reviewed-candidate-evidence.svg) — archived visual evidence.
- [Security policy](SECURITY.md) · [Contribution guidance](CONTRIBUTING.md)

## Security and credentials

Use only authorized targets and credentials. Keep secrets in ignored local environment files or a secret manager. Revoke or rotate exposed credentials at the provider before removing them from source and history. The manual HF scan workflow does not post to Hub discussions or create issues; optional Slack notification requires explicit configuration.

## License

Proprietary / All Rights Reserved. See [LICENSE](LICENSE) and the prior-license history referenced above.
