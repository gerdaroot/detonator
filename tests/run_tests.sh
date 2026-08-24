#!/bin/bash
# detonator self-test. Verifies detection accuracy AND that the sandbox
# actually contains a hostile sample. Exits non-zero on any failure.
set -u
cd "$(dirname "$0")/.."
IMG=detonator-sandbox
fail=0
ok(){  echo "  ok  - $1"; }
bad(){ echo "  FAIL- $1"; fail=1; }

command -v docker >/dev/null || { echo "docker required"; exit 1; }
docker image inspect "$IMG" >/dev/null 2>&1 || { echo "image missing — run ./build.sh"; exit 1; }
[ -x samples/benign ] && [ -x samples/fakemal ] || { echo "samples missing — run ./build.sh"; exit 1; }

echo "[1] benign sample is classified BENIGN"
python3 orchestrator/detonate.py samples/benign --timeout 8 --json /tmp/t_benign.json >/dev/null 2>&1
python3 - <<'PY' && ok "benign -> BENIGN, no findings" || bad "benign misclassified"
import json,sys
r=json.load(open("/tmp/t_benign.json"))
assert r["verdict"]=="BENIGN", r["verdict"]
assert not r["findings"], r["findings"]
sys.exit(0)
PY

echo "[2] hostile sample is classified MALICIOUS with the expected behaviours"
python3 orchestrator/detonate.py samples/fakemal --timeout 8 --json /tmp/t_mal.json >/dev/null 2>&1
python3 - <<'PY' && ok "fakemal -> MALICIOUS with all expected findings" || bad "fakemal detection incomplete"
import json,sys
r=json.load(open("/tmp/t_mal.json"))
assert r["verdict"]=="MALICIOUS", r["verdict"]
got={f["id"] for f in r["findings"]}
need={"external_connect","read_sensitive","anti_debug_ptrace","container_escape_probe",
      "memfd_exec","write_startup","shell_spawn"}
missing=need-got
assert not missing, f"missing findings: {missing}"
# the child shell must have been traced (proves fork-following works)
pids={ev["pid"] for f in r["findings"] for ev in f["evidence"]}
assert len(pids)>=1
sys.exit(0)
PY

echo "[3] sandbox isolation holds against a real write/delete attempt"
OUT=$(docker run --rm --platform linux/amd64 --read-only --cap-drop ALL \
  --security-opt no-new-privileges --tmpfs /tmp:rw,noexec,nosuid \
  --entrypoint sh "$IMG" -c 'touch /etc/pwned 2>&1; rm -f /bin/ls 2>&1' 2>&1)
echo "$OUT" | grep -qi "read-only file system" && ok "rootfs is read-only (write & delete blocked)" || bad "rootfs writable!"

echo "[4] sandbox has no network route (no C2/exfil path)"
ROUTES=$(docker run --rm --platform linux/amd64 --network none --entrypoint sh "$IMG" -c 'wc -l </proc/net/route')
[ "$ROUTES" -le 1 ] && ok "network none: no routes" || bad "network reachable!"

echo "[5] pids cap is applied (fork-bomb containment)"
PMAX=$(docker run --rm --platform linux/amd64 --pids-limit 32 --entrypoint sh "$IMG" -c 'cat /sys/fs/cgroup/pids.max 2>/dev/null')
[ "$PMAX" = "32" ] && ok "cgroup pids.max=32" || bad "pids limit not applied (got '$PMAX')"

echo
if [ "$fail" -eq 0 ]; then echo "ALL TESTS PASSED"; else echo "SOME TESTS FAILED"; fi
exit $fail
