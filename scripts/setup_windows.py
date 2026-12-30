"""Bootstrap CyberHunt AI using a supported 64-bit Python on Windows."""
import shutil
import struct
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
VENV = ROOT / ".venv"
SUPPORTED_VERSIONS = {(3, 11), (3, 12)}


def setup():
    if sys.version_info[:2] not in SUPPORTED_VERSIONS or struct.calcsize("P") != 8:
        raise SystemExit("Install 64-bit Python 3.11 or 3.12 and run setup again.")

    python = VENV / "Scripts" / "python.exe"
    if VENV.exists():
        try:
            subprocess.run([python, "-c",
                            "import struct, sys; assert sys.version_info[:2] in {(3, 11), (3, 12)} and struct.calcsize('P') == 8"],
                           cwd=ROOT, check=True)
        except (OSError, subprocess.CalledProcessError):
            raise SystemExit("The existing .venv is unusable on this PC. Rename .venv to .venv-old and run setup again.") from None
    else:
        subprocess.run([sys.executable, "-m", "venv", VENV], cwd=ROOT, check=True)

    subprocess.run([python, "-m", "pip", "install", "--only-binary=:all:", "-r", "requirements.txt"], cwd=ROOT, check=True)
    subprocess.run([python, "-m", "pip", "check"], cwd=ROOT, check=True)
    if not (ROOT / ".env").exists():
        shutil.copyfile(ROOT / ".env.example", ROOT / ".env")
    subprocess.run([python, "-m", "scripts.initialize_database"], cwd=ROOT, check=True)
    if not (ROOT / "data/sample/dataset_metadata.json").exists():
        subprocess.run([python, "-m", "scripts.generate_demo_data"], cwd=ROOT, check=True)
    print("Setup complete. Run scripts\\start.bat and open http://127.0.0.1:8501.")


if __name__ == "__main__":
    try:
        setup()
    except subprocess.CalledProcessError as error:
        print(f"Setup stopped after a command exited with status {error.returncode}. See the error above.", file=sys.stderr)
        sys.exit(1)
