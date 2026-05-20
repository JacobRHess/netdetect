"""Add the repo root to sys.path so tests can `import fixtures.generate`.

The `netdetect` package itself is editable-installed by `uv sync`, so no
extra path manipulation is needed for it.
"""

import sys
from pathlib import Path

_ROOT = str(Path(__file__).resolve().parents[1])
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)
