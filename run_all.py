"""
run_all.py - ONE command that reproduces everything:

    python run_all.py

Steps (all use the fixed seed 42, no manual edits needed):
  1. make_data.py         -> data/phish_urls.csv
  2. train_eval.py        -> baseline vs Random Forest, charts, errors
  3. adversarial_check.py -> attacks, defense, poisoning
Results go to the results/ folder. Then start the demo with: python src/app.py
"""
import subprocess
import sys
from pathlib import Path

SRC = Path(__file__).resolve().parent / "src"

for script in ["make_data.py", "train_eval.py", "adversarial_check.py"]:
    print(f"\n===== running {script} =====")
    result = subprocess.run([sys.executable, script], cwd=SRC)
    if result.returncode != 0:
        sys.exit(f"{script} failed. See the message above.")

print("\nAll done. Results are in the results/ folder.")
print("Start the interactive demo with:  python src/app.py   (then open http://127.0.0.1:5000)")
