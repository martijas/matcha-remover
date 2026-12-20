"""Share the fake-Windows fixture from test_engine.py with the other test files."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_engine import fake  # noqa: E402,F401  (pytest fixture)
