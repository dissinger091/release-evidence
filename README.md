# Release Evidence

**A release gate that turns SARIF findings into a reviewable CI decision.**

Security teams need to know what changed in a release, whether any of it should block deployment, and who approved the exceptions. Release Evidence compares a candidate scan against a known baseline, applies a versioned policy, and produces both machine-readable evidence and a Markdown summary for engineers.

| Change in the demo | Decision |
| --- | --- |
| A known application finding moves three lines with the same scanner fingerprint | Baseline |
| A new audit-log finding has a scoped exception owned by Platform Security through January 15 | Exception |
| A new storage encryption finding exceeds the configured threshold | Block |
| The team remediates the storage finding and reruns the gate | Pass |
| The same remediated release is evaluated after the exception expires | Block |

The sample reports are synthetic. The project has no third-party Python dependencies and requires Python 3.10 or later.

## Run the demo

```bash
python3 -m unittest discover -s tests -v

python3 release_gate.py \
  --baseline examples/baseline.sarif \
  --current examples/candidate.sarif \
  --policy examples/policy.json \
  --as-of 2027-01-01 --out out/candidate
```

The candidate exits with code **1** and writes `out/candidate/summary.md` and `out/candidate/evidence.json`. Run again with `--current examples/remediated.sarif --out out/remediated` in place of the original current report and output directory to see a pass. The included GitHub Actions workflow runs both scenarios, checks the expected outcome, and retains both reports as an artifact.

### Exit codes

| Code | Decision | Meaning |
| --- | --- | --- |
| 0 | PASS | No new or escalated finding crosses policy without a valid exception |
| 1 | BLOCK | At least one finding blocks the release |
| 2 | ERROR | Required evidence or policy is missing, invalid, or could not be written |

## How it works

1. **Validate evidence.** Read one or more SARIF 2.1.0 files for each side. Require every configured scanner on both sides. Treat a reported failed scanner invocation as an evidence error.
2. **Match findings.** Use scanner name, rule ID, repository-relative file path, and `primaryLocationLineHash`. Fall back to line number when a scanner does not emit that fingerprint. Duplicate matches keep the highest observed severity.
3. **Apply policy.** Track existing findings as baseline debt. Block new findings and severity increases at or above the configured threshold. An exception must match a scanner fingerprint and include an owner, ticket, reason, and inclusive expiration date. Severity increases require fresh review.
4. **Write evidence.** Markdown summarizes each finding and its decision. JSON includes the matching identity and exception metadata for downstream use.

## Input and trust boundaries

- The supported SARIF subset uses explicit results, rule IDs, text messages, and a primary location with a repository-relative URI. Reports that only use artifact indexes, absolute paths, or locationless findings need an adapter. Policy severity uses SARIF result levels. Normalize scanner-specific severity scales before applying a shared threshold.
- Fingerprints are scoped to a file, so a rename can appear as a new finding. Line-based matching can shift when code changes and is ineligible for exceptions. If your scanner emits the same fingerprint for distinct findings within one file and rule, use an adapter that emits distinct stable fingerprints.
- A baseline is accepted release evidence. Keep baseline updates and exception policy under review. Promoting a finding into the baseline accepts it as existing debt, including after a former exception expires. Track that debt separately.
- In production, run scanners in a trusted workflow and source the policy, baseline, and gate code from a protected ref. Restrict access to the resulting reports because findings can expose repository details. The example workflow exercises the fixtures. It does not run a scanner or establish report provenance.
- The gate evaluates the reports it receives. It cannot detect incomplete scans that report success, verify scanner identity from a name string, or establish that a missing finding was fixed. Treat missing findings as absent from the candidate report.

## Repository layout

| Path | Purpose |
| --- | --- |
| `release_gate.py` | CLI, evidence parsing, policy evaluation, and report generation |
| `examples/` | Synthetic scanner evidence and a scoped exception policy |
| `tests/` | Regression tests for blocking, exceptions, and invalid evidence |
| `.github/workflows/release-evidence.yml` | GitHub Actions demonstration and evidence upload |
