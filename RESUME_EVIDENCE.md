# Resume Evidence

## Portfolio and release evidence — November 18, 2026

**Reviewed local candidate (not default branch): 317 passed, 3 skipped, 6 separate passing subtests, 76.08% statement coverage; release decision PARTIAL.** Source: [`ab26ad5cd6fe`](https://github.com/poojakira/hf-model-provenance-scanner/tree/ab26ad5cd6fe28ae1b0986e20da46be9ebb2f27a) · [assessment](https://github.com/poojakira/hf-model-provenance-scanner/blob/ed25d66b72e374f86e2975930b0ed83b9acf3c09/release-evidence/RELEASE_ASSESSMENT.md) · [manifest](https://github.com/poojakira/hf-model-provenance-scanner/blob/ed25d66b72e374f86e2975930b0ed83b9acf3c09/release-evidence/manifest.json) · [draft review #103](https://github.com/poojakira/hf-model-provenance-scanner/pull/103).

This is the portfolio/resume snapshot, not a new main-branch or hosted CI result. Independent security closure remains blocked. Static inspection cannot prove artifact safety or universal detection effectiveness. October CI, poster and fixture measurements retain their original scope.


This file distinguishes quantitative claims in the currently tracked portfolio resume, older locally recorded test runs, and separate committed fixture reports.

## Historical portfolio resume snapshot (audited 2026-10-11)

The October portfolio resume used the 260-pass/75.67%-coverage evidence; the fixture results listed here are supporting project evidence and are not all separately printed on the one-page resume:

- **260 passing tests, 1 skipped, 6 additional pytest subtests passed**
- **75.67% statement coverage**
- **12/12 core incident reproductions detected**
- **18/18 extended variants detected**
- **0 actionable false positives across four committed benign samples**

### Historical 195 passing tests (not the current resume claim)

The **195** figure is an archived local-validation snapshot recorded in the committed `RUNBOOK.md` at commit:

`267618d3f7799d70c8c8d85b079f4a39d211aefa`

That runbook records:

```text
pytest tests/ is green: 195 passed, 2 skipped, 6 subtests passed
```

The documented environment was Windows 11 / PowerShell / Python 3.12.10.

Important reconciliation: the repository has continued to grow after this snapshot. Current main CI is tracked separately in `VERIFIED_METRICS.md`; that historical 195 figure is not the current resume test count, not a claim about the present test suite.

It should not be represented as the latest CI total or as the current resume total.

### 12/12 core and 18/18 extended fixtures

Committed sources:

- `tests/redteam/redteam_report.json`
- `tests/redteam/extended_report.json`
- `evidence/DETECTION_PROOF.md`
- `tests/redteam/test_detection_counts.py`

The committed evidence records:

- **12/12** core incident fixtures detected
- **18/18** extended variants detected
- **3/3** large-scale fixtures detected

### Zero actionable false positives across four benign samples

The extended fixture evidence records **0 actionable (non-INFO) false positives across four committed benign samples**.

This is deliberately narrow. It is **not** a claim of a universal 0% false-positive rate across arbitrary Hugging Face repositories or real-world model ecosystems.

## Repository state and evidence history

The repository's earlier `VERIFIED_METRICS.md` record previously reported 241 passed at its cited commit (historical). The historical October 13 PR result was **260 passed, 1 skipped, 6 subtests and 75.67% statement coverage** (October 13, 2026 CI run [38462464074](https://github.com/poojakira/hf-model-provenance-scanner/actions/runs/38462464074), commit `4304853a`). The separately archived 195-pass Windows run remains historical evidence only.

The historical October portfolio resume used 260 passing tests and 1 skipped. The active portfolio and approved resumes use the November 18 reviewed candidate: 317 passing tests, 3 skipped, 6 separate passing subtests and 76.08% statement coverage. Historical claims and fixture results remain scoped to their specific commits and samples.

## Historical October hosted verification reference

- Main commit: [`2f937ba51f31c678e43a064e95d6939e3feb9226`](https://github.com/poojakira/hf-model-provenance-scanner/commit/2f937ba51f31c678e43a064e95d6939e3feb9226)
- [GitHub Actions CI run 38002138828](https://github.com/poojakira/hf-model-provenance-scanner/actions/runs/38002138828), Python 3.12 job: **260 passed, 1 skipped, 6 subtests passed, 75.67% coverage**.
- These results are hosted test evidence, not a real-world detection rate or deployment claim.

## December 1 hosted verification

The separate hosted main snapshot recorded 260 passed, 1 skipped, 6 separate passing subtests and 75.67% statement coverage at [source `7fc15fff00a7`](https://github.com/poojakira/hf-model-provenance-scanner/tree/7fc15fff00a792648ff753c539f5316b983ba2bb), [CI run 46725899963](https://github.com/poojakira/hf-model-provenance-scanner/actions/runs/46725899963). Independent closing review of the November candidate remains blocked. See the [engineering evidence register](https://github.com/poojakira/Pooja_Kiran_Portfolio_Website/blob/main/docs/ENGINEERING_EVIDENCE.md).
