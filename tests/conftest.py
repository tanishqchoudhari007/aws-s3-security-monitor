import os
import sys

sys.dont_write_bytecode = True  # keep src/ clean so Terraform's zip hash stays stable
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.path.insert(0, os.path.join(ROOT, "tests"))
