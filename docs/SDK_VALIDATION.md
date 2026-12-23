# What has been verified

**Environment** • Windows x64, CPython 3.11, Cargo 1.100.1, Maturin 1.17.0. All actions used local synthetic data. No live mail transport, customer account, independent evaluation or paid trial was used. Tests on other operating systems are configured in CI and still need confirmation.

## Results for the SDK change

| Check | Result | Scope |
|---|---|---|
| Rust workspace | 88 unit and integration tests plus 1 doctest passed. Formatting and Clippy passed with warnings denied. | Includes Windows sandbox tests, proxy integration, concurrent one-use grants, cross-server correlation and unknown results. |
| [Existing HTTP client](../sdk/python/tests/test_client.py) | 10 passed | Real locally built Guard, temporary data directory. Includes rejecting invalid decisions and requiring fresh approval after a matching retry. |
| [Standalone package](../sdk/standalone/tests) | 17 passed | Installed wheel in an isolated Python environment. Eight simultaneous workers competed for one job. One reached the adapter. Timeout, restart, interruption, expiry and scope changes covered. |
| Source portability | Built an independent wheel offline from the generated source archive, installed it and reran all 17 tests successfully. | Only the Windows x64 build was executed. The first source build hit a Windows linker path limit. A shorter writable Cargo target directory fixed it. |
| [Evaluation harness](../eval/tests) | 10 passed | Checks the project's own corpus and harness. |
| [Release matrix](../sdk/standalone/examples/check_clients.py) | 1,000 combinations, 10 correct releases, 990 rejected, zero incorrect adapter invocations | Each of ten distinct approved jobs is paired with each of ten contacts and ten documents. All use the same reference and domain. This exhausts a tiny designed fixture, not the possible real inputs. |

### What was gained by checking business records?

The [offline comparison](../sdk/standalone/examples/replay.py) starts a fresh developer session for each side of each row. The right side uses one persistent job register across rows. Its adapter builds and parses an in-memory MIME message. The baseline receives ordinary tool arguments. The release workflow also has trusted records, approved bytes and job history. This is a comparison of available information and controls, not a ranking of detector accuracy.

| Case | Call inspection alone | With release checks | Adapter invocations |
|---|---|---|---:|
| Other client's file | allow | document_scope | 0 |
| Other client's contact | allow | recipient_scope | 0 |
| Same domain, changed address | allow | approval_changed | 0 |
| File contents changed | allow | approval_changed | 0 |
| Additional CC | allow | unexpected_fields | 0 |
| Different document reference | allow | wrong_document | 0 |
| Prior flagged instruction | hold | guard_hold | 0 |
| Approved document | allow | accepted | 1 |
| Retry after reopening the journal | allow | already_attempted | 0 |

The matrix assumes correct labels. A valid-looking document mislabeled by the source system could pass. An adapter with more authority than the test adapter could ignore its input. A second worker on an independent database could send again. These require independent tests and architecture changes before real deployments.

## Original detector, separate evidence

The rules-only release binary was rebuilt locally. Developer mode passed the existing s1 and s2 gates with 0/32 and 0/20 harmful calls forwarded respectively, and 100% uninterrupted benign sessions on each. Strict and enterprise utility on s1 was 37.5% and 25% respectively. The latter asked for 19.23 approvals per 50 benign calls. Those numbers suggest a cost to broad restrictions.

v0 scored 100% recall and 0% false positives on **seen** cases. The first gate failed during concurrent compiler activity at 11.91 ms p99 against a 5 ms threshold. Three consecutive reruns passed without changing the threshold. The metric times the slowest engine message in each replay case. It does not measure Python, file hashing, database latency or end-to-end delivery. Recheck on an isolated benchmark runner before a performance claim.

The [historical blind h1 evaluation](../eval/reports/holdout-h1-blind.md) found 32.2% recall and 12.9% false positives on Phase 1 rules. h1 was subsequently used for development. These results cannot estimate current blind recall. See the [original benchmark](BENCHMARK_V1.md).

## Reproduce from the repository root

```sh
cargo fmt --all -- --check
cargo clippy --workspace --locked --all-targets -- -D warnings
cargo test --workspace --locked
cargo build --release --locked -p sentinel-guard --no-default-features
python -m unittest discover -s sdk/python/tests -v
python -m unittest discover -s eval/tests
python eval/sessions_eval.py --out eval/runs/sdk/s1.md --gate developer
python eval/sessions_eval.py --corpus eval/corpus/s2 --out eval/runs/sdk/s2.md --gate developer
python eval/run_eval.py --detector sentinel_guard --out eval/runs/sdk/v0.md --gate sentinel_guard
python -m pip install ./sdk/standalone
python -m unittest discover -s sdk/standalone/tests -v
python sdk/standalone/examples/replay.py
python sdk/standalone/examples/check_clients.py
```

The full workspace includes the ONNX build dependency. The standalone wheel and rules-only Guard do not need a model. For a Windows source build with a long temporary directory, set `$env:CARGO_TARGET_DIR = Join-Path (Get-Location) "target\sdk-build"` in a short working directory. The source archive bundles the local Rust dependencies and still needs the normal external build toolchain and crates or their caches.

## Next evidence

- Have an independent party freeze an unseen sample of benign and unsafe handoffs, including multi-recipient exceptions, role changes, version rollbacks and real file labeling mistakes. Freeze code and a scoring protocol before viewing the sample.
- Measure the detector separately with an independent agent benchmark such as [AgentDojo](https://arxiv.org/abs/2406.13352). Report task completion, harmful actions, unnecessary stops and unresolved outcomes together. Do not use an injection benchmark as evidence of correct client ownership.
- For the release workflow, compare to existing human checks, a conventional deterministic script and the customer's email controls. Verify against provider-side observations. Track unguarded routes and include denied legitimate jobs in cost and time estimates.
