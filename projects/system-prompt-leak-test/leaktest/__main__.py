"""`python -m leaktest ...` runs the CLI (an empty __main__ would exit 0 without testing)."""
import sys

from .cli import main

sys.exit(main())
