import os
import glob

def fix_files():
    files = glob.glob("**/*.py", recursive=True)
    for file in files:
        if "venv" in file or "mac_venv" in file:
            continue
        with open(file, "r") as f:
            content = f.read()
        if "from __future__ import annotations" not in content:
            with open(file, "w") as f:
                f.write("from __future__ import annotations\n" + content)

if __name__ == "__main__":
    fix_files()
