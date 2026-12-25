"""Print a compact view of saved runs: python -m benchmarks.dast.show <out-dir> [--misses]"""

import json
import sys
from pathlib import Path

for path in sorted(Path(sys.argv[1]).glob("*.json")):
    if not path.stat().st_size:
        print(f"{path.stem}: no result (see {path.with_suffix('.log')})")
        continue
    s = json.loads(path.read_text())["score"]
    # The key "precision_strict" covers the main list only, unlike the SAST strict figure.
    print(
        f"{s['app']}: A {s['tier_a']['score']}  B {s['tier_b']['score']}"
        f"  precision (main list) {s['precision_strict']} (+hardening {s['precision_with_hardening']})"
        f"  all findings {s.get('precision_all_findings', 'n/a')}"
        f"  without wildcards {s.get('precision_without_wildcards', 'n/a')}  {s['main_list']}  {s['scan']}"
    )
    wildcard = s["tier_a"].get("hit_by_wildcard", []) + s["tier_b"].get("hit_by_wildcard", [])
    if wildcard:
        print("   credited by a wildcard answer-key entry:", ", ".join(wildcard))
    if "--misses" in sys.argv:
        print("   hit   ", s["tier_a"]["hit"], s["tier_b"]["hit"])
        print("   missed", s["tier_a"]["missed"], s["tier_b"]["missed"])
        print("   unmatched", *s["unmatched"], sep="\n      ")
