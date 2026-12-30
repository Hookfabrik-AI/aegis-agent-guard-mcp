import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from evidence import collector
if __name__ == '__main__':
    collector(int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4])
