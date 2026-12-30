# Testing

Run `python -m pytest -q` in the project environment. Tests isolate SQLite state in a temporary runtime directory and exercise the FastAPI middleware, workflow, ownership boundaries, reports, and Streamlit script. The larger test uses the full synthetic demo and verifies the expected record counts following a fresh lifespan.

The live startup verification uses the actual Uvicorn and Streamlit processes. Consult the final verification report for the environment, test status, measured benchmark and optional dependency coverage.
