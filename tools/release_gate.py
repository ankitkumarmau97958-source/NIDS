"""Release gate: run the full test suite; the version passes only if every test passes
and nothing was skipped. Run:  python tools/release_gate.py
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / "data" / "output" / "test-report.xml"


def keep_awake() -> None:
    """Windows: ask the OS not to idle-sleep while the gate runs (a sleeping host stalls Docker and
    breaks timing-based tests). Applies to this process only and ends when it exits."""
    if sys.platform == "win32":
        import ctypes
        ES_CONTINUOUS, ES_SYSTEM_REQUIRED = 0x80000000, 0x00000001
        ctypes.windll.kernel32.SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED)


def main() -> int:
    keep_awake()
    version = (ROOT / "VERSION").read_text().strip()
    print(f"=== NIDS release gate for v{version} ===")
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    res = subprocess.run([sys.executable, "-m", "pytest", "-v", "-rs", f"--junitxml={REPORT}"], cwd=ROOT)

    import xml.etree.ElementTree as ET
    suite = ET.parse(REPORT).getroot()
    suite = suite if suite.tag == "testsuite" else suite.find("testsuite")
    tests, fails, errs, skips = (int(suite.get(k, 0)) for k in ("tests", "failures", "errors", "skipped"))
    ok = res.returncode == 0 and fails == 0 and errs == 0 and skips == 0
    print(f"\ntests={tests} failures={fails} errors={errs} skipped={skips}")
    print(f"RELEASE GATE v{version}: {'PASSED - next version may start' if ok else 'FAILED - fix before proceeding'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
