#!/usr/bin/env python3
"""
detonate.py — run an untrusted sample in the disposable sandbox, collect its
syscall behaviour, apply behavioural rules, and produce a verdict.

The heavy lifting (isolation + tracing) happens inside the container via the C
monitor. This orchestrator is the control plane: it launches one throwaway
container per sample, captures the JSONL event stream, scores it, and reports.

Isolation flags applied to every run:
  --rm --network none --read-only --cap-drop ALL --cap-add SYS_PTRACE
  --security-opt no-new-privileges --pids-limit --memory --tmpfs /tmp
The sample is mounted read-only; nothing it does survives the container.

Usage:
  detonate.py SAMPLE [--timeout N] [--image detonator-sandbox] [--json out.json]
"""
import argparse
import ipaddress
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
RULES_PATH = os.path.join(HERE, "..", "rules", "rules.json")
SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def load_rules():
    with open(RULES_PATH) as fh:
        return json.load(fh)["rules"]


def is_external_ip(addr):
    """True if a decoded connect() target is a routable, non-local address."""
    if not isinstance(addr, dict) or "ip" not in addr:
        return False
    try:
        ip = ipaddress.ip_address(addr["ip"])
    except ValueError:
        return False
    return not (ip.is_loopback or ip.is_private or ip.is_link_local or
                ip.is_multicast or ip.is_unspecified)


def event_matches(ev, when):
    """Evaluate one event against a rule's `when` clause."""
    sc = when.get("syscall")
    if sc is not None:
        allowed = sc if isinstance(sc, list) else [sc]
        if ev.get("syscall") not in allowed:
            return False
    pm = when.get("path_matches")
    if pm is not None:
        path = ev.get("path", "")
        if not any(frag in path for frag in pm):
            return False
    if when.get("external_ip"):
        if not is_external_ip(ev.get("addr")):
            return False
    return True


def apply_rules(events, rules):
    findings = []
    for rule in rules:
        matched = [ev for ev in events if event_matches(ev, rule["when"])]
        if len(matched) >= rule.get("threshold", 1):
            findings.append({
                "id": rule["id"], "title": rule["title"],
                "severity": rule["severity"], "score": rule["score"],
                "hits": len(matched),
                "evidence": matched[:3],   # a few representative events
            })
    findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f["severity"], 0), -f["score"]))
    return findings


def verdict_for(score):
    if score >= 60:
        return "MALICIOUS"
    if score >= 20:
        return "SUSPICIOUS"
    return "BENIGN"


def run_sandbox(sample, image, timeout):
    """Copy the sample into an isolated dir, mount it read-only, detonate."""
    if not os.path.isfile(sample):
        sys.exit(f"detonate: no such file: {sample}")
    workdir = tempfile.mkdtemp(prefix="deto_")
    try:
        name = "sample.bin"
        dst = os.path.join(workdir, name)
        shutil.copy(sample, dst)
        os.chmod(dst, 0o755)
        cmd = [
            "docker", "run", "--rm", "--platform", "linux/amd64",
            "--network", "none", "--read-only",
            "--cap-drop", "ALL", "--cap-add", "SYS_PTRACE",
            "--security-opt", "no-new-privileges",
            "--pids-limit", "128", "--memory", "512m",
            "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
            "-v", f"{workdir}:/sample:ro",
            image,
            "--timeout", str(timeout), "--", f"/sample/{name}",
        ]
        # give docker a hard ceiling well above the in-sandbox timeout
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 30)
        return proc.stdout, proc.stderr
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def parse_events(stdout):
    events, bad = [], 0
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            bad += 1
    return events, bad


def summarise_syscalls(events):
    counts = {}
    for ev in events:
        counts[ev["syscall"]] = counts.get(ev["syscall"], 0) + 1
    return dict(sorted(counts.items(), key=lambda kv: -kv[1]))


def main():
    ap = argparse.ArgumentParser(description="Detonate a sample in the sandbox")
    ap.add_argument("sample")
    ap.add_argument("--timeout", type=int, default=10)
    ap.add_argument("--image", default="detonator-sandbox")
    ap.add_argument("--json")
    args = ap.parse_args()

    stdout, stderr = run_sandbox(args.sample, args.image, args.timeout)
    events, bad = parse_events(stdout)
    rules = load_rules()
    findings = apply_rules(events, rules)
    total = min(100, sum(f["score"] for f in findings))
    verdict = verdict_for(total)

    report = {
        "sample": os.path.basename(args.sample),
        "verdict": verdict, "score": total,
        "event_count": len(events),
        "syscall_summary": summarise_syscalls(events),
        "findings": findings,
        "monitor_log": stderr.strip(),
        "malformed_lines": bad,
    }
    if args.json:
        with open(args.json, "w") as fh:
            json.dump(report, fh, indent=2)

    # ---- human-readable report ----
    mark = {"MALICIOUS": "🔴", "SUSPICIOUS": "🟠", "BENIGN": "🟢"}[verdict]
    print(f"\n{mark}  {report['sample']}  ->  {verdict}  (score {total}/100)")
    print(f"    {len(events)} syscalls observed"
          + (f", {bad} malformed lines" if bad else ""))
    top = list(report["syscall_summary"].items())[:8]
    print("    top syscalls: " + ", ".join(f"{k}×{v}" for k, v in top))
    if findings:
        print("\n    behavioural findings:")
        for f in findings:
            print(f"      [{f['severity'].upper():8}] {f['title']}  (+{f['score']}, {f['hits']} hit(s))")
            for ev in f["evidence"]:
                detail = ev.get("path") or ev.get("addr") or ev.get("request", "")
                print(f"                └ {ev['syscall']}  {detail if detail != '' else ''}")
    else:
        print("\n    no behavioural findings.")
    if stderr.strip():
        print(f"\n    monitor: {stderr.strip()}")
    print()
    return 0


if __name__ == "__main__":
    main()
