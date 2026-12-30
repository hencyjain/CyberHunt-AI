"""Verify the Streamlit client against a real HTTP server."""
import socket
from threading import Thread
from time import monotonic, sleep

import requests
import uvicorn
from streamlit.testing.v1 import AppTest

from backend.main import app


def test_live_dashboard(monkeypatch):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        server = uvicorn.Server(uvicorn.Config(app, log_level="error"))
        thread = Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        address = f"http://127.0.0.1:{port}"
        limit = monotonic() + 10
        try:
            while monotonic() < limit:
                try:
                    if requests.get(address + "/health", timeout=.4).ok:
                        break
                except requests.RequestException:
                    pass
                sleep(.05)
            else:
                raise AssertionError("Live API did not become ready")
            monkeypatch.setenv("API_URL", address)
            ui = AppTest.from_file("app.py", default_timeout=60).run()
            ui.sidebar.radio[0].set_value("Registration").run()
            ui.text_input[0].set_value("live-ui@example.org")
            ui.text_input[1].set_value("Live-test-password-2026")
            ui.button[0].click().run()
            assert ui.success and not ui.exception
            ui.sidebar.radio[0].set_value("Login").run()
            ui.text_input[0].set_value("live-ui@example.org")
            ui.text_input[1].set_value("Live-test-password-2026")
            ui.button[0].click().run()
            assert ui.title[0].value == "Overview Dashboard" and not ui.exception
            ui.sidebar.radio[0].set_value("Upload Security Logs").run()
            next(button for button in ui.button if button.label == "Load Demo Dataset").click().run()
            assert not ui.error and not ui.exception
            ui.sidebar.radio[0].set_value("Overview Dashboard").run()
            metrics = {metric.label: metric.value for metric in ui.metric}
            assert metrics["Normalized Events"] == "10000"
            ui.sidebar.radio[0].set_value("Model Evaluation").run()
            next(button for button in ui.button if button.label == "Run model comparison").click().run()
            assert not ui.error and not ui.exception
            assert {tab.label for tab in ui.tabs} == {"Classification", "Clustering", "Anomaly Detection", "Correlation"}
            assert {item.label for item in ui.get("download_button")} >= {"Download PDF report", "Download metrics JSON"}
            ui.sidebar.button[0].click().run()
            assert ui.title[0].value == "Login" and not ui.exception
        finally:
            server.should_exit = True
            thread.join(timeout=5)
