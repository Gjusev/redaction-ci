"""Score the detector on the PDFs made by synthetic.py.

    python benchmark/synthetic.py /tmp/corpus 50 && python benchmark/score.py /tmp/corpus
"""
import math
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import redaction_ci as rci  # noqa: E402


def wilson(k: int, n: int, z: float = 1.96) -> str:
    p, d = k / n, 1 + z * z / n
    centre, half = (p + z * z / (2 * n)) / d, z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return f"{k}/{n} = {100 * p:.1f}% (95% CI {100 * max(centre - half, 0):.1f} to {100 * min(centre + half, 1):.1f})"


def main() -> int:
    kinds: dict = defaultdict(lambda: [0, 0])
    for path in sorted(Path(sys.argv[1]).glob("*.pdf")):
        label, kind, _ = path.name.split("__")
        findings, _, _ = rci.scan_file(path, path.name, rci.Options())
        kinds[label, kind][0] += any(f.severity == rci.SEVERITY_CONFIRMED for f in findings)
        kinds[label, kind][1] += 1
    for (label, kind), (k, n) in sorted(kinds.items(), reverse=True):
        print(f"{label:6}{kind:26}{k}/{n} flagged")
    total = {}
    for label, title in (("leak", "leaks found"), ("clean", "false alarms")):
        total[label] = [sum(v[i] for (x, _), v in kinds.items() if x == label) for i in (0, 1)]
        print(f"{title}: {wilson(*total[label])}")
    return 0 if total["leak"][0] == total["leak"][1] and total["clean"][0] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
