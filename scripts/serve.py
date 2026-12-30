"""Start and monitor the local API and dashboard."""
import argparse
import os
import socket
import subprocess
import sys
import time
from urllib.request import urlopen

from dotenv import load_dotenv


HOST = "127.0.0.1"


def check_port(port):
    with socket.socket() as probe:
        probe.settimeout(1)
        if probe.connect_ex((HOST, port)) == 0:
            raise SystemExit(f"Port {port} is in use. Choose another port with --api-port or --ui-port.")


def wait_ready(process, name, url):
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise SystemExit(f"{name} exited with status {process.returncode}. See its error above.")
        try:
            with urlopen(url, timeout=1) as response:
                if response.status == 200:
                    return
        except OSError:
            time.sleep(.25)
    raise SystemExit(f"{name} did not start within 45 seconds. See its log above.")


def launch(api_port=8000, ui_port=8501):
    if api_port == ui_port:
        raise SystemExit("Choose different ports for the API and dashboard.")
    check_port(api_port)
    check_port(ui_port)
    load_dotenv()
    api_url = f"http://{HOST}:{api_port}"
    ui_url = f"http://{HOST}:{ui_port}"
    api = frontend = None
    try:
        api = subprocess.Popen([sys.executable, "-m", "uvicorn", "backend.main:app", "--host", HOST,
                                "--port", str(api_port)])
        wait_ready(api, "API", f"{api_url}/health")
        frontend = subprocess.Popen([sys.executable, "-m", "streamlit", "run", "app.py", "--server.address", HOST,
                                     "--server.port", str(ui_port), "--server.headless", "true"],
                                    env={**os.environ, "API_URL": api_url})
        wait_ready(frontend, "Dashboard", f"{ui_url}/_stcore/health")
        print(f"CyberHunt AI is ready at {ui_url}. Press Ctrl+C to stop it.", flush=True)
        while api.poll() is None and frontend.poll() is None:
            time.sleep(.25)
        failed = api if api.returncode is not None else frontend
        print(f"A service exited with status {failed.returncode}. See its log above.", file=sys.stderr)
        return failed.returncode or 1
    except KeyboardInterrupt:
        return 0
    finally:
        for process in (frontend, api):
            if process is not None and process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


def port_number(value):
    port = int(value)
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("port must be between 1 and 65535")
    return port


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--api-port", type=port_number, default=8000)
    parser.add_argument("--ui-port", type=port_number, default=8501)
    args = parser.parse_args()
    sys.exit(launch(args.api_port, args.ui_port))
