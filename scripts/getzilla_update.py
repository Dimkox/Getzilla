from __future__ import annotations

import sys
sys.dont_write_bytecode = True
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / '.getzilla'))

# The docs say `python3 scripts/getzilla_update.py`, but the agent and tool steps verify
# that they run under Getzilla's own .venv (managed_software.verify_environment). Run
# again under that interpreter when it exists; GETZILLA_NO_VENV=1 opts out.
from getzilla.interpreter import reexec_in_project_venv  # noqa: E402

reexec_in_project_venv(ROOT)

from getzilla.updater import main  # noqa: E402

raise SystemExit(main())
