"""Print a compact view of saved runs: python -m benchmarks.dast.show <out-dir> [--misses]"""

import json
import sys
from pathlib import Path

for path in sorted(Path(sys.argv[1]).glob("*.json")):
    if not path.stat().st_size:
        print(f"{path.stem}: no result (see {path.with_suffix('.log')})")
        continue
    s = json.loads(path.read_text())["score"]
    print(
        f"{s['app']}: A {s['tier_a']['score']}  B {s['tier_b']['score']}  precision {s['precision_strict']}"
        f" (+hardening {s['precision_with_hardening']})  {s['main_list']}  {s['scan']}"
    )
    if "--misses" in sys.argv:
        print("   hit   ", s["tier_a"]["hit"], s["tier_b"]["hit"])
        print("   missed", s["tier_a"]["missed"], s["tier_b"]["missed"])
        print("   unmatched", *s["unmatched"], sep="\n      ")
