import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
for path in (_ROOT, _ROOT / "src"):
    text = str(path)
    if text not in sys.path:
        sys.path.insert(0, text)
