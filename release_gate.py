"""Evaluate SARIF release evidence against a baseline and an exception policy."""

import argparse
import json
import re
import sys
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from urllib.parse import unquote, urlsplit

LEVELS = {"none": 0, "note": 1, "warning": 2, "error": 3}
DATE_PATTERN = re.compile(r"\d{4}-\d{2}-\d{2}")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def obj(value, label):
    require(isinstance(value, dict), f"{label} must be an object")
    return value


def array(value, label):
    require(isinstance(value, list), f"{label} must be an array")
    return value


def nonempty(value, label):
    require(isinstance(value, str) and value.strip(), f"{label} must be nonempty text")
    return value


def read_json(file):
    return obj(json.loads(file.read_text(encoding="utf-8")), str(file))


def calendar_date(value):
    require(isinstance(value, str) and DATE_PATTERN.fullmatch(value), "Expected YYYY-MM-DD")
    return date.fromisoformat(value)


def repo_path(value):
    uri = urlsplit(nonempty(value, "artifact URI"))
    path = unquote(uri.path, errors="strict")
    require(
        not (uri.scheme or uri.netloc or uri.query or uri.fragment)
        and not any(part in {"", ".", ".."} for part in path.split("/"))
        and not any(char in path for char in ("\\", ":"))
        and all(ord(char) >= 32 and ord(char) != 127 for char in path),
        "Artifact URI must be a repository-relative file path",
    )
    return path


@dataclass(frozen=True, order=True)
class FindingKey:
    scanner: str
    rule: str
    path: str
    identity: str


@dataclass(frozen=True)
class Finding:
    key: FindingKey
    level: str
    line: int
    message: str


@dataclass(frozen=True)
class ExceptionRecord:
    owner: str
    ticket: str
    reason: str
    expires: date


def parse_finding(result, scanner):
    result = obj(result, "result")
    # SARIF pass and informational results do not represent open findings.
    kind = result.get("kind", "fail")
    require(isinstance(kind, str) and kind in {"fail", "pass", "open", "informational", "notApplicable", "review"},
            "Unsupported SARIF result kind")
    if kind not in {"fail", "open", "review"}:
        return None
    level = result.get("level", "warning")
    require(isinstance(level, str) and level in LEVELS, "Unsupported SARIF result level")
    rule = nonempty(result.get("ruleId"), "ruleId")
    locations = array(result.get("locations"), "locations")
    require(locations, "Every finding needs a primary location")
    location = obj(locations[0], "location")
    physical = obj(location.get("physicalLocation"), "physicalLocation")
    artifact = obj(physical.get("artifactLocation"), "artifactLocation")
    # The input contract requires an explicit repository-relative URI.
    path = repo_path(artifact.get("uri"))
    region = obj(physical.get("region", {}), "region")
    line = region.get("startLine", 0)
    require(type(line) is int and line >= 0, "Invalid startLine")
    fingerprints = obj(result.get("partialFingerprints", {}), "partialFingerprints")
    fingerprint = fingerprints.get("primaryLocationLineHash")
    if fingerprint is None:
        require(line > 0, "Finding needs a fingerprint or a positive startLine")
        identity = f"line:{line}"
    else:
        identity = "hash:" + nonempty(fingerprint, "primaryLocationLineHash")
    message = obj(result.get("message"), "message")
    return Finding(FindingKey(scanner, rule, path, identity), level, line,
                   nonempty(message.get("text"), "message.text"))


def parse_reports(files):
    findings = {}
    scanners = set()
    for file in files:
        try:
            report = read_json(file)
            require(report.get("version") == "2.1.0", "Expected SARIF 2.1.0")
            runs = array(report.get("runs"), "runs")
            require(runs, "Report has no scanner runs")
            for run in runs:
                run = obj(run, "run")
                driver = obj(obj(run.get("tool"), "tool").get("driver"), "tool.driver")
                scanner = nonempty(driver.get("name"), "scanner name")
                scanners.add(scanner)
                for invocation in array(run.get("invocations", []), "invocations"):
                    require(obj(invocation, "invocation").get("executionSuccessful") is True,
                            f"{scanner} reported an unsuccessful invocation")
                for result in array(run.get("results"), "results"):
                    finding = parse_finding(result, scanner)
                    if finding is None:
                        continue
                    previous = findings.get(finding.key)
                    if previous:
                        # Break ties consistently when reports arrive in a different order.
                        rank = lambda f: (LEVELS[f.level], f.line, f.message)
                        finding = max(previous, finding, key=rank)
                    findings[finding.key] = finding
        except (ValueError, OSError) as error:
            raise ValueError(f"{file}: {error}") from error
    return findings, scanners


def parse_policy(file):
    policy = read_json(file)
    required_scanners = {
        nonempty(item, "required scanner")
        for item in array(policy.get("required_scanners"), "required_scanners")
    }
    require(required_scanners, "At least one scanner must be required")
    block_at = policy.get("block_at")
    require(block_at in ("note", "warning", "error"), "Invalid block_at")
    exceptions = {}
    for item in array(policy.get("exceptions", []), "exceptions"):
        item = obj(item, "exception")
        identity = nonempty(item.get("identity"), "identity")
        require(identity.startswith("hash:") and identity[5:].strip(),
                "Exceptions require a scanner fingerprint (hash:...)")
        key = FindingKey(
            nonempty(item.get("scanner"), "scanner"),
            nonempty(item.get("rule"), "rule"),
            repo_path(item.get("path")),
            identity,
        )
        require(key not in exceptions, "Duplicate exception scope")
        exceptions[key] = ExceptionRecord(
            nonempty(item.get("owner"), "owner"),
            nonempty(item.get("ticket"), "ticket"),
            nonempty(item.get("reason"), "reason"),
            calendar_date(item.get("expires")),
        )
    return required_scanners, block_at, exceptions


def evaluate(current, baseline, exceptions, block_at, as_of):
    rows = []
    for key, finding in sorted(current.items()):
        previous = baseline.get(key)
        opened = previous is None
        escalated = previous is not None and LEVELS[finding.level] > LEVELS[previous.level]
        exception = exceptions.get(key)
        active = exception is not None and as_of <= exception.expires
        blocking = (opened or escalated) and LEVELS[finding.level] >= LEVELS[block_at]
        # A severity escalation requires fresh review, even under an active exception.
        status = "BLOCK" if blocking else "REVIEW" if opened or escalated else "BASELINE"
        if blocking and active and not escalated:
            status = "EXCEPTION"
        rows.append({
            "status": status,
            "change": "new" if opened else "escalated" if escalated else "existing",
            "scanner": key.scanner,
            "rule": key.rule,
            "path": key.path,
            "identity": key.identity,
            "line": finding.line,
            "level": finding.level,
            "message": finding.message,
            "exception": None if exception is None else {
                "state": "active" if active else "expired",
                "owner": exception.owner,
                "ticket": exception.ticket,
                "expires": exception.expires.isoformat(),
                "reason": exception.reason,
            },
        })
    return rows


def cell(value):
    # Treat scanner text as data, even when rendered by GitHub.
    return "".join(
        char if char.isalnum() or char in " .:/-_" else f"&#{ord(char)};"
        for char in " ".join(str(value).split())
    ).replace("_", "&#95;")


def render_markdown(report):
    if report["decision"] == "ERROR":
        return "# Release security evidence\n\n**ERROR**\n\n" + cell(report["error"]) + "\n"
    output = [
        "# Release security evidence", "",
        f"**{report['decision']}** · {report['as_of']} · threshold: `{report['block_at']}`",
        "", "Scanners: " + ", ".join(map(cell, report["scanners"])), "",
        "| Status | Change | Severity | Finding | Location | Exception |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for row in report["findings"]:
        exception = row["exception"]
        details = "—" if exception is None else (
            f"{exception['state']} · {exception['ticket']} · "
            f"{exception['owner']} · through {exception['expires']}"
        )
        values = [row["status"], row["change"], row["level"],
                  f"{row['scanner']} / {row['rule']}: {row['message']}",
                  f"{row['path']}:{row['line']}", details]
        output.append("| " + " | ".join(map(cell, values)) + " |")
    if not report["findings"]:
        output.extend(["", "No findings reported."])
    return "\n".join(output) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--current", type=Path, nargs="+", required=True)
    parser.add_argument("--baseline", type=Path, nargs="+", required=True)
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--as-of", type=calendar_date, default=None,
                        help="Override date for reproducible demonstrations")
    args = parser.parse_args(argv)
    as_of = args.as_of or date.today()
    try:
        required, block_at, exceptions = parse_policy(args.policy)
        current, scanners = parse_reports(args.current)
        baseline, baseline_scanners = parse_reports(args.baseline)
        for label, observed in (("Current", scanners), ("Baseline", baseline_scanners)):
            missing = required - observed
            require(not missing, f"{label} missing required scanners: {', '.join(sorted(missing))}")
        findings = evaluate(current, baseline, exceptions, block_at, as_of)
        decision = "BLOCK" if any(row["status"] == "BLOCK" for row in findings) else "PASS"
        report = {"decision": decision, "as_of": as_of.isoformat(), "block_at": block_at,
                  "scanners": sorted(scanners), "findings": findings}
    except (ValueError, OSError) as error:
        report = {"decision": "ERROR", "error": str(error)}
    try:
        args.out.mkdir(parents=True, exist_ok=True)
        (args.out / "evidence.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        (args.out / "summary.md").write_text(render_markdown(report), encoding="utf-8")
    except OSError as error:
        print(f"Could not write report: {error}", file=sys.stderr)
        return 2
    print(report["decision"])
    return {"PASS": 0, "BLOCK": 1, "ERROR": 2}[report["decision"]]


if __name__ == "__main__":
    sys.exit(main())
