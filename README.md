# CyberHunt AI

CyberHunt AI turns historical security logs into searchable evidence, statistical leads, investigation timelines, and shareable reports. It is a CPU-compatible final-year project for defensive analysis of authorized records.

## Run locally

Prerequisites are Python 3.11 or 3.12, internet access for the first dependency installation, and a local browser. On Windows, install the 64-bit x86-64 build from python.org and run the two batch files from an extracted copy of the project. Start from the directory containing this README.

| Platform | Setup | Start |
| --- | --- | --- |
| Linux | `./scripts/setup.sh` | `./scripts/start.sh` |
| Windows Command Prompt | `scripts\setup.bat` | `scripts\start.bat` |
| PowerShell | `.\scripts\setup.ps1` | `.\scripts\start.ps1` |

Open the dashboard at <http://127.0.0.1:8501>. Swagger is at <http://127.0.0.1:8000/docs>. Setup creates a virtual environment, copies the example configuration if needed, and initializes SQLite and a persistent local signing key. Local application data lives in `data/runtime/`.

Individual service commands, using the activated virtual environment from the project root:

```bash
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 --env-file .env
python -m streamlit run app.py --server.address 127.0.0.1 --server.port 8501
```

The combined startup script loads `.env` for both services. It prints the dashboard URL when both are ready and stops them on Ctrl+C. On Windows, if another app is using a default port, run `scripts\start.bat --api-port 8001 --ui-port 8502` and open the printed URL. If setup reports an unusable `.venv`, rename it and rerun setup. The ZIP distribution excludes the development environment and local database, so setup builds a Windows environment from the pinned requirements.

## College demonstration

1. Create an analyst account from Registration, then sign in. Use a password of at least 12 characters.
2. Open Upload Security Logs and click **Load Demo Dataset**. The dataset has 10,000 deterministic synthetic events.
3. Select the resulting dataset and click **Run Full Analysis**. Click **Refresh jobs** until the job reaches Completed. Expand the job for metrics and stage output.
4. Review a correlated group and copy one or more event IDs. Open Log Explorer to compare a normalized event with its original record. Open Explainable AI to review its evidence and find related messages.
5. Create an investigation, link the event IDs and add a note. Open Investigation Timeline to review the chronological evidence.
6. Generate a PDF, CSV or JSON report in Report Center and download it. Return to Model Evaluation to explain the held-out confusion matrix and chronological splits.

The demo's labels and incident IDs are synthetic. Real-world effectiveness requires evaluation on representative historical data. Uploaded datasets with inadequate labels may produce a Partially Completed job while the unsupervised stages finish.

## Tests and configuration

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -q
python -m scripts.generate_demo_data
```

Use the virtual environment's Python. Edit `.env` using the keys in [.env.example](.env.example). The startup scripts use loopback interfaces. For a local administrator, set `CYBERHUNT_ADMIN_EMAIL` and `CYBERHUNT_ADMIN_PASSWORD` before the first launch. An existing account is never silently promoted.

Docker Compose takes care of startup order and mounts a named volume for the database, report snapshots, key and model artifacts.

```bash
docker compose up --build
```

Install optional dependencies in separate environments when comparing stacks. Use `requirements-dl.txt` for the PyTorch notebook, `requirements-tensorflow.txt` for the Keras notebook, `requirements-nlp.txt` for a local Sentence Transformers model, and `requirements-advanced.txt` for optional XGBoost, MySQL driver and plotting tools. See [the notebooks](notebooks/README.md) and [final verification](FINAL_VERIFICATION.md).

For startup issues, check which process is listening on ports 8000 and 8501. A separate API URL for Streamlit can be set through `API_URL`. If an artifact was created under incompatible library versions, retrain it with the current environment. For backups, stop both services and copy the complete runtime directory with its signing key.

## Project documentation

- [Synopsis](docs/synopsis.md)
- [Requirements](docs/SRS.md)
- [Architecture](docs/architecture.md)
- [Database design](docs/database_design.md)
- [UML and data-flow diagrams](docs/UML_diagrams.md)
- [API documentation](docs/API_documentation.md)
- [Datasets](docs/dataset_documentation.md)
- [Model methods](docs/model_documentation.md)
- [Testing](docs/testing_documentation.md)
- [Installation](docs/installation_guide.md)
- [User manual](docs/user_manual.md)
- [Power BI](docs/power_bi.md)
- [Limitations and future work](docs/future_scope.md)


## Submission evidence

Use **Model Evaluation → Run model comparison** with the built-in labeled demo to compare classification, clustering, anomaly detection and correlation. Download the PDF and metrics from the same screen. See [the submission guide](docs/SUBMISSION_GUIDE.md) for the module map and [the recorded benchmark](docs/evaluation/CyberHunt-AI-Model-Evaluation.pdf) for the 10,000-event run.
