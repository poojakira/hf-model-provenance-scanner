# Capabilities & Limitations (v0.2.0 — Current)

## Fixture Evidence Only

The values below are fixture-suite results, not real-world detection-rate or false-positive-rate claims. They must not be quoted without the exact commit, command, fixture hash, environment, and raw result artifact.

Regenerate locally with:
`python tests/redteam/simulate_attacks.py` and `python tests/redteam/extended_attacks.py`
(guarded in CI by `tests/redteam/test_detection_counts.py`).

| Suite | Attacks | Detected | False Positives |
|---|---|---|---|
| Core incident-reproduction fixtures | 12 | 12/12 | N/A for malicious-only core set |
| Extended malicious variants (env gating, decorators, generators, DNS exfil) | 18 | 18/18 | 0 actionable findings across 4 separate benign samples |
| Large-scale committed fixtures (multi-MB files, 300+ line code) | 3 | 3/3 | N/A for malicious-only set |
| Historical real-model smoke checks | — | See committed reports if reproducing | Not a broad benign-model benchmark |

**How "detected" and "false positive" are counted:** only *actionable*
(non-INFO) findings count. INFO-level capability notices are excluded from both the detection and
false-positive tallies. Dynamic execution is disabled; fixture results now
reflect the static analysis paths only.

## Fail-Loud on Unanalyzable Streams

A truncated or corrupt pickle, or one containing an unknown opcode, is reported
as `HFS-096` and drives the scan `completeness` to `INDETERMINATE` — it is
**never** silently reported as clean. INDETERMINATE elevates risk to at least
HIGH, and `--enforce` turns it into a non-zero exit code. This closes the
classic "malware executes before deserialization completes" bypass, where a
truncated payload could otherwise slip through as a zero-finding scan.

## What Each Engine Catches

### Engine 1: AST Pattern Matching
| Catches | Misses |
|---|---|
| exec/eval/subprocess calls | Deeply nested decorator chains |
| SSL bypass (verify=False) | Meta-programming via type() |
| base64 decode + execute | Reflection-heavy code |
| getattr on dangerous modules | — |
| ctypes FFI usage | — |
| codecs.decode(rot_13) | — |
| __import__ with dynamic arg | — |
| compile() + exec() | — |
| raw socket / DNS primitives (socket.socket, getaddrinfo, create_connection) in any file → HFS-095 | — |

### Engine 2: Taint Tracking
| Catches | Misses |
|---|---|
| Variable indirection (x = os; x.system) | Cross-file taint (imports from other modules) |
| Container lookups (__builtins__["exec"]) | Complex OOP inheritance chains |
| Decode function output → exec | Closure-captured variables from outer scope |
| __import__ return value propagation | — |
| lambda + map + exec patterns | — |

### Engine 3: Symbolic String Resolver
| Catches | Misses |
|---|---|
| chr(111)+chr(115) → "os" | Runtime-computed values (API responses) |
| ''.join([chr(x) for x in [...]]) | Dictionary lookups as encoders |
| bytes([...]).decode() | Custom codec implementations |
| Reversed string construction | — |

### Dynamic analysis is disabled

The CLI rejects `--sandbox`. A static report cannot establish which runtime paths execute under a particular operating system, device or account.

### Engine 4: Binary Format Parsers
| Format | What's Caught |
|---|---|
| Pickle (.pkl/.pt/.pth/.bin/.ckpt) | Selected dangerous callable references, opcode patterns and malformed streams |
| SafeTensors (.safetensors) | Metadata injection (URLs, scripts), oversized headers, malformed structure |
| GGUF (.gguf) | Metadata shell injection, encoded commands, invalid format |
| ONNX (.onnx) | Custom operators (native code loading), suspicious strings |
| Keras (.h5/.keras) | Lambda layers (arbitrary code execution), custom_objects |

## Real Model Testing Boundaries

| Model | Size | Tensors | Scan Time | Findings | Result |
|---|---|---|---|---|---|
| GPT-2 metadata/tokenizer path | 2.4MB configs + tokenizer | 147 | Historical local result | 0 | Fixture/local result only |
| Llama-3-8B structure simulation | 4 shards | 288 | Historical local result | 0 | Simulation, not full model scan |
| Malicious PyTorch fixture | 2.9MB | — | Historical local result | 1 CRITICAL | Fixture/local result only |
| Malicious SafeTensors fixture | 1.9MB, 60 tensors | 60 | Historical local result | 2 HIGH | Fixture/local result only |

## Known limitations

| Limitation | Reason | Workaround |
|---|---|---|
| Pure social engineering | No scanner can stop humans voluntarily running commands | Use runtime sandbox policy |
| Neural backdoors in weights | Requires inference-time behavioral testing | Different tool class needed |
| Attacks gated on specific GPU/hardware | Static inspection cannot observe device-specific runtime behavior | Accept as residual risk |
| Cross-file taint (malicious import from another package) | Would require whole-program analysis | Review imports and dependencies separately |
| Delayed behavior | The static path never runs the artifact | Require a separate behavioral review |

## What This Tool IS

- A defensive static scanner
- A source of provenance and publisher signals for review
- A CI/CD signal that can block deployments when wired into a policy gate
- An evidence helper for SBOM/provenance-oriented review workflows

## What This Tool IS NOT

- Not a neural network behavior analyzer
- Not a replacement for human security review
- Not a network monitoring tool
- Not a guarantee against all future novel attacks
- Not effective unless deployed in the user's workflow
- Not a compliance certification tool
- Not proof that an artifact is benign


## Dynamic Execution Boundary

Dynamic execution is disabled. `--sandbox` returns a nonzero error rather
than running untrusted code in a regular subprocess or a runsc convenience
mode with host filesystem visibility. Static scanning cannot guarantee that
an artifact is safe to load or execute.

### Release decision for ambiguous artifacts

Hold promotion if a header cannot be trusted, a ZIP has duplicate member names,
or local traversal fails. The CLI treats GGUF structural failures, oversized
SafeTensors headers and ONNX structural warnings as indeterminate. This
conservative choice can delay review of legitimate metadata. Request a smaller
export or an independent format check before accepting the artifact.

The pickle ZIP path rejects more than 10,000 members or more than 256 MiB of
declared expansion after reading the directory. These checks do not bound total
process memory or CPU. Use an isolated worker with resource limits and a stable,
read-only input snapshot. Keep all output paths outside that snapshot. Require
successful execution, complete inspection and a separate severity decision.
An inventory entry alone cannot establish safety or exploitability.

GGUF review stops for more than 10,000 metadata entries, nested arrays or
arrays over 100 elements. This includes some legitimate tokenizer exports.
Large metadata values fully read in a valid SafeTensors header can still
raise a review warning without making inspection incomplete.
