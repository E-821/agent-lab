# Makes `import increport` work when pytest runs from the project root.
import pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
