from __future__ import annotations

import sys
sys.dont_write_bytecode = True
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / '.getzilla'))

# Tool checks require this checkout's .venv, even when GETZILLA_HOME names another
# installation. Defer creation until arguments and the offline mirror are validated.
from getzilla.interpreter import bootstrap_project_venv, reexec_in_project_venv  # noqa: E402

reexec_in_project_venv(ROOT, local_only=True, updater_handoff=True)

from getzilla.updater import main  # noqa: E402

raise SystemExit(main(prepare=lambda args: bootstrap_project_venv(ROOT, quiet=args.quiet, updater_handoff=True)))
