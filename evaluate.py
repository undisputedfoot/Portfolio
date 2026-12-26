import json
from pathlib import Path
from sentinel.evaluation import evaluate_cases

ROOT = Path(__file__).resolve().parent
cases = json.loads((ROOT / "evaluation" / "cases.json").read_text(encoding="utf-8"))
print(json.dumps(evaluate_cases(cases), indent=2))
