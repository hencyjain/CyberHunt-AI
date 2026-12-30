# CyberHunt AI final verification

## Environment and scope

The project delivers a defensive historical-log analysis application with a CPU demo, a FastAPI backend, a Streamlit dashboard, and persistent SQLite. The local test environment used Linux and Python 3.12.14. The Docker image used Python 3.11. The database has 19 tables documented in the database design. Model artifacts are stored beside SQLite under the private runtime directory. Reports are generated from persisted investigation snapshots.

### Repository structure

| Path | Contents |
| --- | --- |
| `app.py`, `frontend/`, `.streamlit/` | Dashboard entry point, application and theme |
| `backend/` | REST API, ORM, parsers, dataset adapters, models and optional experiments |
| `data/sample/`, `data/test/` | 10,000-row and 500-row reproducible synthetic datasets, incident maps and metadata |
| `docs/` | Academic and technical documentation including SRS, UML, ER diagrams and Power BI |
| `notebooks/` | Eight experiments with reusable core code and Colab instructions |
| `scripts/` | Linux and Windows setup/start, database initialization, fixtures and smoke checks |
| `tests/` | Isolated database and live HTTP integration tests |
| `requirements*.txt`, `Dockerfile`, `docker-compose.yml` | Runtime, development, optional environments and deployment |

### Core modules

| Module | Status | Evidence and scope |
| --- | --- | --- |
| 1. Log collection | Implemented and Tested | Verified upload, original filename handling, demo, duplicate hash, row validation and batch deletion |
| 2. Normalization | Implemented and Tested | Verified mapping, UTC conversion, parse errors, original evidence and supported parser examples. Public adapter coverage uses documented schemas and requires wider sample validation. |
| 3. Features | Partially Implemented | Verified numeric transformations, bounded categories, timestamp features and TF-IDF. Prior-window source features are exported. Session aggregation and selectable scalers are pending. |
| 4. Exploratory analytics | Implemented and Tested | Verified summary, histogram, temporal and data-quality endpoints, with dashboard charts and filtered event browsing |
| 5. Classification | Implemented and Tested | Validated chronological holdout, real prediction probabilities, saved artifacts and CPU XGBoost checks |
| 6. Clustering | Implemented and Tested | Verified K-Means and DBSCAN assignments. PCA, silhouette and Davies–Bouldin are available; elbow tuning is pending. |
| 7. Anomaly detection | Implemented and Tested | Verified Isolation Forest, two-fold novelty LOF, PyTorch model fitting and artifact reload |
| 8. Temporal analysis | Partially Implemented | Verified hourly and daily aggregates and rolling averages. Weekly/monthly modes and the LSTM are implemented with limited testing. Sequence mining and a temporal heatmap are pending. |
| 9. Event correlation | Partially Implemented | Verified rule-based source-and-time grouping, other shared entity options, evidence IDs and synthetic pairwise metrics. The UI includes a linked-event relationship graph. Text or feature similarity ranking within correlation groups is pending. |
| 10. Investigations and timeline | Implemented and Tested | Verified case creation and editing, evidence snapshots, notes and ordered timelines. Timeline links record related output available when evidence is attached. |
| 11. Explainability | Partially Implemented | Verified evidence-linked outputs and local logistic contributions. Tree models expose global importance. A local SHAP waterfall is available for newly trained binary logistic models. Tree models provide global importance. |
| 12. Reports | Implemented and Tested | Verified PDF page parsing, CSV/JSON downloads and report ownership. PDF has a cover, sections and page numbers. Custom embedded charts are pending. |
| 13. Dashboard | Implemented and Tested | Verified Streamlit registration, live API sign-in, demo load, database metrics and logout. The comparative evaluation panel is exercised with live HTTP. Other panels have narrower UI coverage. |
| 14. Evaluation | Implemented and Tested | Verified classifier registry, held-out measurements, stored confidence results and optional algorithm runs. Advanced experiment orchestration is separate from the default job. |

### User interface and REST API

The interface supplies Login, Registration, Overview Dashboard, Upload Security Logs, Log Explorer, Security Analytics, Threat Classification, Event Clustering, Anomaly Detection, Temporal Analysis, Event Correlation, Investigation Management, Investigation Timeline, Explainable AI, Model Evaluation, Report Center and Settings.

The service exposes health, account and administrator endpoints, batch and event views, features, analytics, classifier training and activation, predictions, clustering, anomaly scoring, temporal patterns, correlation, investigation editing and notes, case timelines, evidence explanations, NLP neighbors, report preview and download, CSV exports, dashboard counts, jobs and settings. The complete generated schemas and route list appear in Swagger at `http://127.0.0.1:8000/docs`.

### Security checks

The suite checked anonymous denial, analyst denial on an administrator endpoint, two-account data isolation on evidence and report downloads, JWT revocation on logout/password change, file-type and shape rejection, duplicate file handling and safe basename extraction. SQLite foreign keys are enabled on each connection. The intended deployment is a single local API worker with owned data and files. A broader production security or high-concurrency audit remains pending.

### Startup and demonstration

Run `./scripts/setup.sh` and `./scripts/start.sh` from the project directory on Linux. Windows equivalents are in the README. Open `http://127.0.0.1:8501`, register and sign in, then choose Upload Security Logs → Load Demo Dataset → Run Full Analysis. Refresh jobs, explore groups and individual evidence, link event IDs to an investigation, and generate a PDF or machine-readable report in Report Center. Use `python -m scripts.smoke_test` to check running services and `python -m pytest -q` after installing the development requirements.

### Deployment and optional coverage

- Docker Compose configuration validated. The image built using a trusted workspace CA via a BuildKit secret. Container launch could not complete because the Docker filesystem ran out of disk space.
- PyTorch 2.7.1 CPU trained under a separate environment. A 500-event API run persisted reconstruction scores and a 10,000-event run verified serialized weight reload and predictions. The TensorFlow dependency installation exceeded disk capacity, so the LSTM has no verified runtime or published metrics.
- TF-IDF cosine similarity works without external models. Semantic embedding mode requires a separately available cached local model and was not exercised. The six core notebook code paths executed with Plotly figure serialization. Jupyter/Colab notebook execution and the two deep learning notebook UIs were not verified.
- Windows launch scripts, MySQL, Power BI Desktop, and full real public datasets were not executed in this environment. Runtime JSON record payloads and a baseline initialization script take the place of a fully columnar schema and incremental migrations. The requested per-module source tree is consolidated into related implementation files listed above.
- The pinned core does not require XGBoost, PyTorch, TensorFlow, external datasets, or transformer downloads. Benchmark figures below pertain to the synthetic fixture.

### Executed test results and performance

- Automated suite result was **8 passed in 16.54s**. It exercised FastAPI, SQLAlchemy, model code, file handling, PDF parsing and Streamlit against live HTTP.
- Both local services returned HTTP 200 on their health endpoints. OpenAPI returned 200. Protected batch listing returned 401 anonymously.
- Linux setup and startup scripts completed their checks. Core dependency consistency passed under pip check.
- Installed versions include fastapi 0.115.12, uvicorn 0.34.2, SQLAlchemy 2.0.40, Streamlit 1.45.1, plotly 6.1.1, scikit-learn 1.6.1, numpy 2.1.3, pandas 2.2.3, scipy 1.15.3, reportlab 4.4.1, pytest 8.3.5, httpx 0.28.1, pypdf 5.6.0.

### Synthetic model evaluation

| Measurement | Observed result |
| --- | --- |
| Logistic regression holdout | 2,000 rows, 97.35% accuracy, macro F1 0.9216, ROC-AUC 0.9917, average precision 0.8938 |
| Logistic regression split and timing | 6,000 train and 2,000 validation rows. Fit 0.084 s, holdout inference 0.024 s, serialized artifact 6,862 bytes |
| K-Means | 10,000 assignments, silhouette 0.1333, Davies–Bouldin 2.2374 |
| Isolation Forest | 10,000 scores, 800 flagged, same-batch ROC-AUC 0.9885 and average precision 0.8214 |
| Correlation | 100 groups, 800 covered events, pairwise precision 1.0000, recall 1.0000, F1 1.0000 |
| XGBoost 3.0.2 | Accuracy 97.10%, macro F1 0.9087 and ROC-AUC 0.9895 in the separate CPU run |
| PyTorch autoencoder | 2,500 holdout events, ROC-AUC 0.6589 and average precision 0.3209 in the separate CPU run |

### Windows launch follow-up

Windows setup accepts 64-bit Python 3.11 or 3.12 using the Python Launcher or a supported interpreter on PATH. It reuses a working virtual environment, installs binary dependencies, checks dependency consistency and initializes SQLite without overwriting local configuration. Startup checks both services, reports port conflicts, and supports alternate ports. PowerShell wrappers delegate to the same batch scripts.

Binary requirements resolved for both Windows x86-64 Python targets in pip's cross-platform dry runs. The launch checks exercised occupied ports, simultaneous API and dashboard startup on alternate ports, a fresh runtime path containing spaces, and Ctrl+C shutdown under Linux. The available execution host is Linux, so native execution of the Windows batch scripts remains unverified.

### Submission update

The screenshot brief names fourteen functional areas. See `docs/SUBMISSION_GUIDE.md` for their in-app locations and the documented scope. The project title and technology selection can be copied from that guide.

The new evaluation runs logistic regression, decision tree, random forest, K-Means, DBSCAN, Isolation Forest, LOF and labeled pairwise correlation. The PDF and metrics under `docs/evaluation/` were produced from 10,000 synthetic events. Logistic regression obtained macro F1 of 0.922 on the chronological test partition. DBSCAN achieved silhouette 0.217 while leaving 5.35% of records as noise. Isolation Forest obtained held-out average precision of 0.772 and LOF obtained 0.048. Pairwise F1 of 1.000 describes agreement with the generated incident IDs. These results apply to the documented synthetic scenario.

The updated suite passed **9 tests in 19.01 seconds**. Coverage includes a live Streamlit-to-Uvicorn comparison, PDF parsing, dataset ownership enforcement, and verification that the linear SHAP values add up to the predicted class logit. Earlier screenshots confirm the original build launched on the user's Windows PC. These new features were tested in the Linux workspace.

The optional TensorFlow, semantic embedding and Power BI Desktop paths retain the limitations listed above. The updated core path depends on none of them.
