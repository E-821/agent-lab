# Makes `import logparsegen` work when pytest runs from the repo root.
import pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
