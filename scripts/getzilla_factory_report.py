#!/usr/bin/env python3
"""Publish a small operator report from the local Factory lab, without mutation."""

import sys
sys.dont_write_bytecode = True

from pathlib import Path

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from getzilla_factory.task_report import main
from scripts.getzilla_factory_intake import lab_transaction

if __name__ == "__main__":
    raise SystemExit(main(lab_transaction))
