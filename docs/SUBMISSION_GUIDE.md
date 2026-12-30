# CyberHunt AI | Project brief and demonstration

**Academic title**  
Intelligent Cybersecurity Threat Hunting and Attack Pattern Analysis Platform

CyberHunt AI is a defensive web application for analyzing previously collected security logs. It converts differently formatted records into searchable evidence, compares learning methods, and supports case investigation and reporting. Correlated records are leads for analyst review. A flagged event does not establish who caused it.

## Brief-to-application map

| # | Brief module | Evidence in the application |
|---|---|---|
| 1 | Security Log Collection | Upload Security Logs accepts supported files and records their provenance. |
| 2 | Log Parsing and Normalization | Log Explorer links normalized fields with each source record. Adapters and mapping live in the backend. |
| 3 | Event Feature Engineering | Security Analytics generates numeric, categorical, timestamp and prior-window source features. |
| 4 | Exploratory Security Analytics | Security Analytics displays distributions, summaries and data quality. Log Explorer filters records. |
| 5 | Security Event Classification | Threat Classification trains and predicts supported labels. |
| 6 | Event Clustering | Event Clustering groups similar feature vectors using K-Means or DBSCAN. |
| 7 | Anomaly Detection | Anomaly Detection scores unusual observations using Isolation Forest or Local Outlier Factor. |
| 8 | Temporal Pattern Analysis | Temporal Analysis shows grouped activity and recent context on the event timeline. |
| 9 | Event Correlation | Event Correlation groups records by shared entity and time window, shows links, and opens source evidence. |
| 10 | Investigation Timeline Visualization | Investigation Management saves a case and links events. Investigation Timeline displays their sequence. |
| 11 | Explainable Threat Indicators | Explainable AI shows evidence, predictions, anomaly indicators and correlations. A newly trained binary logistic model provides a local SHAP waterfall. |
| 12 | Investigation Report Generation | Report Center previews and downloads investigation snapshots. |
| 13 | Threat Hunting Dashboard | Overview Dashboard displays record counts and log activity. |
| 14 | Model Evaluation and Integration | Model Evaluation runs the controlled comparison, downloads evidence and manages trained models. |

## Reproduce the evidence

1. Register and sign in. Open **Upload Security Logs** and select **Load Demo Dataset**.
2. Select the demo and click **Run Full Analysis**. Use **Refresh jobs** until the job is finished.
3. Open **Model Evaluation → Run model comparison**. The tabs show measured results. Download the PDF or the machine-readable metrics. A completed run is included under `docs/evaluation`.
4. Open **Event Correlation** and inspect a group. Copy an event ID into **Explainable AI**, then select **Inspect evidence and model outputs**. Open **Investigation Management** to associate event IDs with a case and review them in the timeline.
5. Create a report from **Report Center**. Point out which observations came from the log, which model identified an unusual pattern and which records were grouped by a rule.

The benchmark uses 10,000 synthetic events. Classifier and anomaly metrics use the same 2,000-event chronological test partition. Anomaly thresholds are set from validation scores. Clustering is descriptive and uses the full corpus. Correlation scores compare predicted pairs with synthetic incident IDs. These scenarios provide reproducible academic evidence. Production effectiveness and attack attribution have not been established.

## Technology and submission form

- Platform checks on Linux and Windows startup. The entire updated workflow is exercised in an isolated Linux test environment.
- Frontend in Python and Streamlit. The application backend is FastAPI. The default database is SQLite. Check SQLite in the form's database section.
- Structured implementation with UML documentation included. Use the project approach approved by the supervisor.
- Power BI-compatible CSV exports. Deep-learning experiments and local transformer embeddings are optional. The benchmark and the core application run on CPU with the standard requirements.
