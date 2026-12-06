# Makes `import waf` work when pytest runs from anywhere.
import pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
