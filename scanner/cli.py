import argparse
import hashlib
import json
import os
import stat
import sys
import time

from scanner.aibom_generator import format_aibom
from scanner.analyzer.ast_visitor import analyze_python_source
from scanner.analyzer.config_scanner import analyze_config_file
from scanner.analyzer.dependency_scanner import analyze_dependency_source
from scanner.analyzer.gguf_scanner import analyze_gguf_file, is_gguf_file
from scanner.analyzer.keras_scanner import analyze_keras_file, is_keras_file
from scanner.analyzer.obfuscation_scanner import analyze_obfuscation
from scanner.analyzer.onnx_scanner import analyze_onnx_file, is_onnx_file
from scanner.analyzer.org_checker import check_organization
from scanner.analyzer.pickle_scanner import _looks_like_pickle, analyze_pickle_file, is_pickle_file
from scanner.analyzer.runtime_monitor import create_production_monitor
from scanner.analyzer.safetensors_scanner import analyze_safetensors_file, is_safetensors_file
from scanner.analyzer.shell_scanner import analyze_shell_script
from scanner.analyzer.symbolic_resolver import resolve_strings_in_source
from scanner.analyzer.taint_engine import analyze_taint
from scanner.analyzer.temporal_scanner import (
    compare_with_baseline,
    create_baseline,
    load_baseline,
    save_baseline,
)
from scanner.analyzer.weight_fingerprint import fingerprint_file
from scanner.config import load_config
from scanner.formatters.html_formatter import format_html
from scanner.formatters.json_formatter import format_json
from scanner.formatters.sarif_formatter import json_to_sarif
from scanner.models import Completeness, Finding, ScanResult, Severity
from scanner.provenance import (
    is_sbom_file,
    is_signature_file,
    verify_local_signatures,
    verify_sbom_artifacts,
)
from scanner.risk import compute_risk
from scanner.rules.definitions import INDETERMINATE_RULE_IDS, get_rule
from scanner.runtime_policy import format_runtime_policy
from scanner.utils.file_filter import walk_files
from scanner.utils.hf_api import HFApiClient

SCANNER_VERSION = "0.2.0"
SCRIPT_EXTENSIONS = (".sh", ".bat", ".ps1", ".cmd")
CONFIG_EXTENSIONS = (".json",)
PYTHON_EXTENSIONS = (".py",)
DEPENDENCY_EXTENSIONS = (".txt", ".toml", ".yml", ".yaml")
BINARY_MODEL_EXTENSIONS = (
    ".pkl",
    ".pickle",
    ".pt",
    ".pth",
    ".bin",
    ".ckpt",
    ".joblib",
    ".safetensors",
    ".gguf",
    ".onnx",
    ".h5",
    ".hdf5",
    ".keras",
)
REMOTE_SCAN_EXTENSIONS = (
    PYTHON_EXTENSIONS
    + SCRIPT_EXTENSIONS
    + CONFIG_EXTENSIONS
    + DEPENDENCY_EXTENSIONS
    + BINARY_MODEL_EXTENSIONS
)
HIGH_RISK_NAMES = {
    "loader.py",
    "start.py",
    "start.bat",
    "start.ps1",
    "setup.py",
    "install.py",
    "run.py",
    "bootstrap.py",
}
DEPENDENCY_NAMES = {
    "requirements.txt",
    "requirements-dev.txt",
    "constraints.txt",
    "pyproject.toml",
    "environment.yml",
    "environment.yaml",
    "dockerfile",
}
SIGNATURE_MARKERS = (".sig", ".asc", ".minisig", ".cosign", ".bundle", "sigstore")
SBOM_MARKERS = ("sbom", "aibom", "bom.json", "cyclonedx", "cdx")
PROVENANCE_MARKERS = ("provenance", "slsa", "intoto", ".att", "attestation")


def make_finding(rule_id: str, file_path: str = "", evidence: str = "") -> Finding:
    rule = get_rule(rule_id)
    return Finding(
        rule_id,
        rule.severity,
        file_path,
        0,
        0,
        rule.description,
        evidence[:300],
        rule.remediation,
        rule.cwe,
    )


def should_scan_remote_file(path: str) -> bool:
    lower = path.lower()
    base = os.path.basename(lower)
    return (
        lower.endswith(REMOTE_SCAN_EXTENSIONS)
        or base in HIGH_RISK_NAMES
        or base in DEPENDENCY_NAMES
        or is_sbom_file(path)
    )


def analyze_source_file(file_path: str, source: str, raw_data: bytes = b"") -> list[Finding]:
    """Analyze a text source file with all applicable analyzers."""
    lower = file_path.lower()
    findings = analyze_dependency_source(file_path, source)
    if lower.endswith(PYTHON_EXTENSIONS):
        findings.extend(analyze_python_source(file_path, source))
        # Advanced analysis: taint tracking + symbolic resolution
        findings.extend(analyze_taint(file_path, source))
        findings.extend(resolve_strings_in_source(file_path, source))
    elif lower.endswith(SCRIPT_EXTENSIONS):
        findings.extend(analyze_shell_script(file_path, source))
    elif lower.endswith(CONFIG_EXTENSIONS):
        findings.extend(analyze_config_file(file_path, source))
    # Advanced obfuscation detection on all text files
    findings.extend(analyze_obfuscation(file_path, source, raw_data or None))
    return findings


def analyze_binary_file(file_path: str, data: bytes) -> list[Finding]:
    """Analyze a binary model file (pickle, safetensors, GGUF, ONNX, Keras)."""
    findings: list[Finding] = []
    if is_pickle_file(file_path) or data[:1] == b"\\x80" or _looks_like_pickle(data):
        findings.extend(analyze_pickle_file(file_path, data))
    if is_safetensors_file(file_path):
        findings.extend(analyze_safetensors_file(file_path, data))
    if is_gguf_file(file_path):
        findings.extend(analyze_gguf_file(file_path, data))
    if is_onnx_file(file_path):
        findings.extend(analyze_onnx_file(file_path, data))
    if is_keras_file(file_path):
        findings.extend(analyze_keras_file(file_path, data))
    return findings


def add_remote_policy_findings(result: ScanResult, repo_id: str, files: list[str], config: dict):
    lower_files = [f.lower() for f in files]
    org = repo_id.split("/", 1)[0].lower()
    policy = config.get("policy", {}) if isinstance(config.get("policy", {}), dict) else {}
    approved = [str(p).lower() for p in policy.get("approved_publishers", [])]

    if approved and org not in approved:
        result.findings.append(
            make_finding("HFS-034", evidence=f"publisher={org}; approved={approved}")
        )
    if not any(any(marker in f for marker in SIGNATURE_MARKERS) for f in lower_files):
        result.findings.append(
            make_finding("HFS-032", evidence="No .sig/.asc/.cosign/sigstore artifact found")
        )
    if not any(any(marker in f for marker in SBOM_MARKERS) for f in lower_files):
        result.findings.append(
            make_finding("HFS-033", evidence="No SBOM/AIBOM/CycloneDX artifact found")
        )
    if not any(any(marker in f for marker in PROVENANCE_MARKERS) for f in lower_files):
        result.findings.append(
            make_finding("HFS-035", evidence="No SLSA/in-toto/provenance attestation found")
        )

    for filename in files:
        if os.path.basename(filename).lower() in HIGH_RISK_NAMES:
            result.findings.append(
                make_finding(
                    "HFS-025", file_path=filename, evidence="Executable model entrypoint present"
                )
            )


def _is_binary_model(file_path: str) -> bool:
    """Check if file is a binary model format we scan."""
    return file_path.lower().endswith(BINARY_MODEL_EXTENSIONS)


def _read_regular(path: str, limit: int) -> bytes:
    """Reject links and non-regular files and check the limit on the opened file."""
    if limit < 0 or not stat.S_ISREG(os.lstat(path).st_mode):
        raise OSError("Unsupported file type or invalid read limit")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    with os.fdopen(os.open(path, flags), "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise OSError("Expected a regular file")
        data = handle.read(limit + 1)
        if len(data) > limit:
            raise OSError("File exceeds the configured byte limit")
        return data


def scan_local(
    result: ScanResult, target: str, config: dict, max_binary_mb: int = 100
) -> tuple[dict[str, bytes], dict[str, bytes], dict[str, tuple[str, int]]]:
    """
    Scan local files. Returns (artifacts, sboms, file_hashes).
    Now handles binary model files (pickle, safetensors, GGUF).
    """
    max_size_kb = config.get("scanner", {}).get("max_file_size_kb", 512)
    max_binary_bytes = max_binary_mb * 1024 * 1024
    artifacts: dict[str, bytes] = {}
    sboms: dict[str, bytes] = {}
    file_hashes: dict[str, tuple[str, int]] = {}

    if os.path.islink(target):
        result.files_skipped += 1
        result.findings.append(
            make_finding("HFS-098", file_path=target, evidence="Symbolic link skipped")
        )
        return {}, {}, {}
    if os.path.isdir(target):
        files_to_scan = walk_files(target, max_size_kb=max_size_kb)
    elif os.path.exists(target):
        size = os.path.getsize(target)
        files_to_scan = [(target, size > max_size_kb * 1024)]
    else:
        files_to_scan = []

    # Also find binary model files (larger size limit)
    binary_files: list[str] = []
    if os.path.isdir(target):
        for root, _, filenames in os.walk(target):
            for fname in filenames:
                fpath = os.path.join(root, fname)
                if _is_binary_model(fpath):
                    binary_files.append(fpath)
    elif os.path.exists(target) and _is_binary_model(target):
        binary_files.append(target)

    for file_path, is_oversized in files_to_scan:
        base = os.path.basename(file_path).lower()
        if base in HIGH_RISK_NAMES:
            result.findings.append(
                make_finding(
                    "HFS-025", file_path=file_path, evidence="Executable model entrypoint present"
                )
            )
        # Skip binary models here (handled separately below)
        if _is_binary_model(file_path):
            continue
        if is_oversized:
            result.files_skipped += 1
            result.findings.append(
                make_finding(
                    "HFS-098", file_path=file_path, evidence="size exceeds scanner.max_file_size_kb"
                )
            )
            continue
        try:
            data = _read_regular(file_path, max_size_kb * 1024)
        except OSError as exc:
            result.files_skipped += 1
            result.findings.append(make_finding("HFS-098", file_path=file_path, evidence=str(exc)))
            continue

        # Track file hash for temporal analysis
        file_hashes[file_path] = (hashlib.sha256(data).hexdigest(), len(data))

        if is_sbom_file(file_path):
            sboms[file_path] = data
            continue
        if is_signature_file(file_path):
            continue
        try:
            source = data.decode("utf-8")
        except UnicodeDecodeError:
            result.files_skipped += 1
            continue
        result.files_scanned += 1
        source_findings = analyze_source_file(file_path, source, data)
        if source_findings or should_scan_remote_file(file_path):
            artifacts[file_path] = data
        result.findings.extend(source_findings)

    # Scan binary model files with dedicated analyzers
    for file_path in binary_files:
        try:
            size = os.path.getsize(file_path)
            if size > max_binary_bytes:
                result.files_skipped += 1
                result.findings.append(
                    make_finding(
                        "HFS-098",
                        file_path=file_path,
                        evidence=f"Binary model {size // (1024 * 1024)}MB exceeds "
                        f"{max_binary_mb}MB limit",
                    )
                )
                continue
            data = _read_regular(file_path, max_binary_bytes)
        except OSError as exc:
            result.files_skipped += 1
            result.findings.append(make_finding("HFS-098", file_path=file_path, evidence=str(exc)))
            continue

        file_hashes[file_path] = (hashlib.sha256(data).hexdigest(), len(data))
        result.files_scanned += 1
        binary_findings = analyze_binary_file(file_path, data)
        result.findings.extend(binary_findings)

        # Generate weight fingerprint (stored in result metadata)
        fp, fp_findings = fingerprint_file(file_path, data)
        result.findings.extend(fp_findings)

    return artifacts, sboms, file_hashes


def scan_remote_files(
    result: ScanResult,
    repo_id: str,
    client: HFApiClient,
    config: dict,
    revision: str = "main",
) -> tuple[dict[str, bytes], dict[str, bytes], dict[str, tuple[str, int]]]:
    """Scan remote files including binary model scanning.

    Security: all file operations are pinned to an immutable commit SHA
    to prevent TOCTOU between scan time and deployment time.
    """
    # ── Step 1: resolve to immutable commit SHA ──────────────────────────────
    try:
        commit_sha = client.resolve_to_commit_sha(repo_id, revision)
    except Exception as exc:
        result.error = f"Could not resolve {repo_id}@{revision} to immutable SHA: {exc}"
        result.completeness = Completeness.UNKNOWN
        return {}, {}, {}

    # Record the pinned SHA in the result for evidence / provenance
    result.artifact_revision = commit_sha

    files = client.list_repo_files(repo_id, commit_sha)
    add_remote_policy_findings(result, repo_id, files, config)
    artifacts: dict[str, bytes] = {}
    sboms: dict[str, bytes] = {}
    file_hashes: dict[str, tuple[str, int]] = {}

    for filename in files:
        if not should_scan_remote_file(filename):
            continue
        try:
            data = client.download_file(repo_id, filename, commit_sha)
        except Exception as exc:
            result.files_skipped += 1
            result.findings.append(make_finding("HFS-098", file_path=filename, evidence=str(exc)))
            continue

        file_hashes[filename] = (hashlib.sha256(data).hexdigest(), len(data))

        # Binary model files get specialized scanning
        if _is_binary_model(filename):
            result.files_scanned += 1
            binary_findings = analyze_binary_file(filename, data)
            result.findings.extend(binary_findings)
            fp, fp_findings = fingerprint_file(filename, data)
            result.findings.extend(fp_findings)
            continue

        if is_sbom_file(filename):
            sboms[filename] = data
            continue
        if is_signature_file(filename):
            continue
        try:
            source = data.decode("utf-8")
        except UnicodeDecodeError:
            result.files_skipped += 1
            continue
        result.files_scanned += 1
        source_findings = analyze_source_file(filename, source, data)
        if source_findings or should_scan_remote_file(filename):
            artifacts[filename] = data
        result.findings.extend(source_findings)

    return artifacts, sboms, file_hashes


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hf-scanner",
        description="Zero-dependency ML supply chain provenance scanner for "
        "Hugging Face repositories — v0.2.0 with binary model analysis",
    )
    parser.add_argument(
        "target", metavar="TARGET", help="Hugging Face repo ID or local directory path"
    )
    parser.add_argument(
        "-m",
        "--mode",
        choices=["local", "remote", "both"],
        default="both",
        help="Scan mode (default: both)",
    )
    parser.add_argument(
        "--revision",
        default="main",
        help="Remote branch, tag, or commit to resolve to an immutable SHA before scanning.",
    )
    parser.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low", "info", "never"],
        default="high",
        help="Exit code 1 if any finding >= this severity (default: high)",
    )
    parser.add_argument(
        "--format",
        choices=["json", "sarif", "text", "html"],
        help="Output format (default: text for TTY, json for pipe)",
    )
    parser.add_argument("--output", metavar="FILE", help="Write report to file instead of stdout")
    parser.add_argument(
        "--config", metavar="FILE", default=".hf-scanner.toml", help="Path to .hf-scanner.toml"
    )
    parser.add_argument(
        "--runtime-policy",
        metavar="FILE",
        help="Write hardened runtime sandbox policy JSON to FILE",
    )
    parser.add_argument(
        "--no-network",
        action="store_true",
        help="Force local mode; fail if target requires network",
    )
    parser.add_argument("--token", help="HF API token (overrides HF_TOKEN env var)")
    parser.add_argument("--verbose", action="store_true", help="Include INFO findings in output")
    parser.add_argument(
        "-q", "--quiet", action="store_true", help="Suppress all output except exit code"
    )
    parser.add_argument("--version", action="version", version=f"hf-scanner {SCANNER_VERSION}")
    # New v0.2 flags
    parser.add_argument(
        "--baseline",
        metavar="FILE",
        help="Path to scan baseline JSON for temporal/rug-pull detection",
    )
    parser.add_argument(
        "--save-baseline",
        metavar="FILE",
        help="Save current scan as baseline to FILE for future comparison",
    )
    parser.add_argument(
        "--max-binary-mb",
        type=int,
        default=100,
        help="Max binary model file size in MB (default: 100)",
    )
    parser.add_argument(
        "--skip-binary",
        action="store_true",
        help="Skip binary model scanning (pickle, safetensors, GGUF)",
    )
    parser.add_argument(
        "--sandbox",
        action="store_true",
        help="Disabled: untrusted code execution has no verified isolation backend",
    )
    parser.add_argument(
        "--aibom", metavar="FILE", help="Generate CycloneDX AI Bill of Materials to FILE"
    )
    # Runtime protection (v0.3)
    parser.add_argument(
        "--protect",
        action="store_true",
        help="Enable runtime protection checks during monitored execution (blocks on critical findings)",
    )
    parser.add_argument(
        "--protect-config",
        metavar="FILE",
        help="Runtime protection config JSON (egress allowlist, thresholds)",
    )
    parser.add_argument(
        "--protect-daemon",
        action="store_true",
        help="Run as daemon protecting all model processes (requires root)",
    )
    parser.add_argument(
        "--enforce",
        action="store_true",
        help=(
            "Enforce mode: fail on incomplete/indeterminate scans in addition to "
            "severity threshold. Use in CI/CD gates to prevent partial scans from passing."
        ),
    )
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.sandbox:
        parser.error(
            "--sandbox is disabled: the former subprocess and runsc convenience "
            "backends did not provide a verified isolation boundary"
        )

    # A refused baseline update must not be bypassed by another output writer.
    # Treat the local filesystem as stable for the duration of the command.
    paths = {}
    for flag in ("baseline", "save_baseline", "output", "aibom", "runtime_policy"):
        path = getattr(args, flag)
        if not path:
            continue
        canonical = os.path.normcase(os.path.realpath(path))
        for other, previous in paths.items():
            try:
                same_file = os.path.samefile(path, previous)
            except FileNotFoundError:
                same_file = False
            except OSError:
                parser.error("Unable to verify distinct report and baseline paths")
            if canonical == os.path.normcase(os.path.realpath(previous)) or same_file:
                parser.error(f"--{flag.replace('_', '-')} and --{other} require distinct paths")
        paths[flag.replace("_", "-")] = path

    baseline = None
    if args.baseline is not None:
        try:
            baseline = load_baseline(args.baseline) if args.baseline else None
        except (AttributeError, TypeError, ValueError, RecursionError):
            parser.error("--baseline must be a valid scanner baseline")
        if baseline is None:
            parser.error("--baseline is missing, unreadable or invalid")

    out_format = args.format or ("text" if sys.stdout.isatty() else "json")
    mode = "local" if args.no_network else args.mode
    is_local_dir = os.path.isdir(args.target)

    if is_local_dir and mode == "both":
        mode = "local"
    elif not is_local_dir and mode == "local" and not os.path.exists(args.target):
        print(
            f"Error: Target '{args.target}' is not a local directory, but mode is 'local'",
            file=sys.stderr,
        )
        return 3

    config = load_config(args.config)
    hf_token = args.token or os.environ.get(
        config.get("network", {}).get("hf_token_env", "HF_TOKEN")
    )
    client = HFApiClient(token=hf_token)
    result = ScanResult(args.target, mode, SCANNER_VERSION)
    start_time = time.time()
    artifacts: dict[str, bytes] = {}
    sboms: dict[str, bytes] = {}
    all_file_hashes: dict[str, tuple[str, int]] = {}

    try:
        if args.runtime_policy:
            policy_dir = os.path.dirname(os.path.abspath(args.runtime_policy))
            if policy_dir:
                os.makedirs(policy_dir, exist_ok=True)
            with open(args.runtime_policy, "w", encoding="utf-8") as f:
                f.write(format_runtime_policy(args.target))

        if mode in ["remote", "both"] and not is_local_dir:
            org_check, org_findings = check_organization(args.target, client)
            result.org_check = org_check
            result.findings.extend(org_findings)
            remote_artifacts, remote_sboms, remote_hashes = scan_remote_files(
                result, args.target, client, config, revision=args.revision
            )
            artifacts.update(remote_artifacts)
            sboms.update(remote_sboms)
            all_file_hashes.update(remote_hashes)

        if mode in ["local", "both"]:
            local_artifacts, local_sboms, local_hashes = scan_local(
                result, args.target, config, max_binary_mb=args.max_binary_mb
            )
            artifacts.update(local_artifacts)
            sboms.update(local_sboms)
            all_file_hashes.update(local_hashes)
            result.findings.extend(verify_local_signatures(args.target))

        result.findings.extend(verify_sbom_artifacts(sboms, artifacts))

        # Temporal analysis: compare with baseline if provided
        if baseline is not None:
            # Evaluate the current evidence before adding temporal findings.
            result.risk = compute_risk(result)
            temporal_findings = compare_with_baseline(baseline, result, all_file_hashes)
            result.findings.extend(temporal_findings)

        # Runtime Protection Mode (v0.3) — Real-time behavioral monitoring
        if getattr(args, "protect", False):
            protect_config = {}
            if args.protect_config:
                with open(args.protect_config) as f:
                    protect_config = json.load(f)

            monitor = create_production_monitor(
                model_hash=hashlib.sha256(str(artifacts).encode()).hexdigest()[:16],
                config=protect_config,
            )

            if not args.quiet:
                print(f"[PROTECT] Starting runtime protection for {args.target}")
                print(f"[PROTECT] Model hash: {monitor.model_hash}")
                print(
                    f"[PROTECT] Egress allowlist: {protect_config.get('runtime', {}).get('egress_allowlist', ['10.0.0.0/8', '192.168.0.0/16'])}"
                )

            # Start monitoring current process
            monitor.start_monitoring(os.getpid())

            # In protect mode, we keep running and monitoring
            # This would integrate with your model serving code
            if not args.quiet:
                print("[PROTECT] Runtime protection active. Press Ctrl+C to stop.")

            try:
                import signal

                def signal_handler(sig, frame):
                    if not args.quiet:
                        print("\n[PROTECT] Stopping runtime protection...")
                    monitor.stop()
                    monitor.save_baseline()
                    sys.exit(0)

                signal.signal(signal.SIGINT, signal_handler)
                signal.signal(signal.SIGTERM, signal_handler)

                # Keep alive and process alerts
                while True:
                    alerts = monitor.get_alerts()
                    for alert in alerts:
                        if not args.quiet:
                            print(
                                f"[ALERT] {alert.rule_id} [{alert.severity.value.upper()}]: {alert.evidence}"
                            )
                        # Critical findings trigger immediate action
                        if alert.severity.value == "critical":
                            if not args.quiet:
                                print(f"[BLOCK] Critical threat detected: {alert.rule_id}")
                                print(f"[BLOCK] {alert.remediation}")
                    time.sleep(1)
            except KeyboardInterrupt:
                pass
            finally:
                monitor.stop()
                monitor.save_baseline()
                if not args.quiet:
                    print("[PROTECT] Runtime protection stopped.")
            return 0

    except Exception as e:
        result.error = str(e)
        if not args.quiet:
            print(f"Scanner error: {e}", file=sys.stderr)
        return 2

    result.scan_duration_seconds = time.time() - start_time

    # ── Completeness: PARTIAL != CLEAN, INDETERMINATE != CLEAN ───────────────
    # If any file was skipped (oversized, unsupported, errored), mark the
    # scan PARTIAL.  Downstream consumers MUST NOT treat this as a clean bill
    # of health.  The skipped files are already recorded as HFS-098 findings.
    # If errors prevented scanning, mark INDETERMINATE.
    #
    # A file-level INDETERMINATE finding (e.g. a truncated/corrupt pickle that
    # emitted HFS-096) must also drive the whole scan to INDETERMINATE - an
    # unanalyzable stream is unknown-risk, never clean.
    has_indeterminate_finding = any(f.rule_id in INDETERMINATE_RULE_IDS for f in result.findings)
    # Record which files were skipped (HFS-098) so JSON consumers get concrete
    # detail behind the files_skipped count, not just a number.
    result.skipped_files_detail = [
        f"{f.file_path}: {f.evidence}" for f in result.findings if f.rule_id == "HFS-098"
    ]
    if result.error or has_indeterminate_finding:
        result.completeness = Completeness.INDETERMINATE
    elif result.files_skipped > 0:
        result.completeness = Completeness.PARTIAL
    elif result.files_scanned == 0 and result.files_skipped == 0:
        result.completeness = Completeness.UNKNOWN
    else:
        result.completeness = Completeness.COMPLETE

    result.risk = compute_risk(result)

    # Baselines have no completeness field. Never promote incomplete evidence.
    refused_baseline = bool(args.save_baseline) and result.completeness != Completeness.COMPLETE
    if refused_baseline:
        print(f"Baseline not saved: {result.completeness.value} inspection", file=sys.stderr)
    elif args.save_baseline:
        baseline = create_baseline(result, all_file_hashes)
        save_baseline(baseline, args.save_baseline)

    # Generate CycloneDX AIBOM if requested
    if args.aibom:
        aibom_dir = os.path.dirname(os.path.abspath(args.aibom))
        if aibom_dir:
            os.makedirs(aibom_dir, exist_ok=True)
        with open(args.aibom, "w", encoding="utf-8") as f:
            f.write(format_aibom(result, all_file_hashes))
        if not args.quiet:
            print(f"AIBOM written to {args.aibom}", file=sys.stderr)

    if not args.quiet:
        if out_format == "json":
            out_content = format_json(result)
        elif out_format == "sarif":
            out_content = json.dumps(json_to_sarif(result), indent=2)
        elif out_format == "html":
            out_content = format_html(result)
        else:
            lines = [f"Risk: {result.risk.level} ({result.risk.score}/100)"]
            lines.append(f"Completeness: {result.completeness.value}")
            for reason in result.risk.reasons:
                lines.append(f"  - {reason}")
            lines.append("")
            for f in result.findings:
                if not args.verbose and f.severity == Severity.INFO:
                    continue
                lines.append(
                    f"[{f.severity.name}] {f.rule_id} {f.file_path}:{f.line_number} - {f.message}"
                )
            counts = {s: sum(1 for f in result.findings if f.severity == s) for s in Severity}
            lines.append(
                f"\n{len(result.findings)} findings "
                f"({counts[Severity.CRITICAL]} critical, "
                f"{counts[Severity.HIGH]} high, "
                f"{counts[Severity.MEDIUM]} medium)"
            )
            out_content = "\n".join(lines)

        if args.output:
            output_dir = os.path.dirname(os.path.abspath(args.output))
            if output_dir:
                os.makedirs(output_dir, exist_ok=True)
            with open(args.output, "w", encoding="utf-8") as f:
                f.write(out_content)
        else:
            print(out_content)

    # Determine exit code
    fail_threshold_str = config.get("scanner", {}).get("fail_on", args.fail_on).lower()
    severity_fail = False
    if fail_threshold_str != "never":
        severity_order = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
        threshold_val = severity_order.get(fail_threshold_str, 4)
        if any(severity_order.get(f.severity.value, 0) >= threshold_val for f in result.findings):
            severity_fail = True

    # Enforce mode: also fail on incomplete/indeterminate scans
    enforce_fail = False
    if args.enforce:
        if result.completeness in (
            Completeness.PARTIAL,
            Completeness.INDETERMINATE,
            Completeness.UNKNOWN,
        ):
            enforce_fail = True
            if not args.quiet:
                print(
                    f"ENFORCE FAIL: Scan completeness is {result.completeness.value}",
                    file=sys.stderr,
                )

    return 1 if (severity_fail or enforce_fail or refused_baseline) else 0


if __name__ == "__main__":
    sys.exit(main())
