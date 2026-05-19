# Contributing

## Setup

```bash
git clone https://github.com/JacobRHess/netdetect
cd netdetect
uv sync --extra dev --frozen
```

`--frozen` installs exactly what `uv.lock` pins. If you change a
dependency in `pyproject.toml`, regenerate the lockfile with `uv lock`
and commit both files together.

## Gates the CI runs

Run them locally in the same order before pushing:

```bash
uv run ruff format --check .
uv run ruff check .
uv run mypy
uv run bandit -c pyproject.toml -q -r src
uv run pip-audit --skip-editable --ignore-vuln GHSA-cq46-m9x9-j8w2
uv run pytest -q --cov
uv run python -m fixtures.generate    # diff must be empty afterwards
uv run python -m netdetect.attackdoc > docs/ATTACK.md  # same
```

The `Suricata -T` and `zeek --parse-only` syntax checks plus the live
replays only happen in CI, because they need the engines installed.
Local tests skip the engine cases automatically.

## Adding a detection

1. Write the source: a `.rules` file under `rules/` (Suricata) or a
   `.zeek` file under `rules/zeek/` (Zeek). Include `reference:` URLs
   and conventional metadata for Suricata; declare the notice in
   `module NetDetect` for Zeek.
2. Add two builders to `fixtures/generate.py`: one capture that the
   detection must alert on, one benign capture it must stay silent on.
   Set every field that randomises by default (IP IDs, sequence
   numbers, timestamps) so the output is byte-reproducible.
3. Add the entry to `detections.yaml` with the engine, source, signal
   (sid for Suricata, notice name for Zeek), ATT&CK ids and the two
   fixtures.
4. Add the ATT&CK technique names you reference to
   `src/netdetect/attackdoc.py` so `docs/ATTACK.md` can render with
   no blank cells.
5. Add a short section to `docs/DETECTIONS.md` explaining the logic
   *and the blind spots*. Honest limits are required.
6. Run the gates. Regenerate the fixtures and the ATT&CK doc. Commit.

## Pre-commit (optional)

```bash
uv run pre-commit install
```

The hooks run ruff, ruff format and mypy on every commit so the local
gate matches CI by default.
