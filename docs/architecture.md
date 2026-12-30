# System architecture

A browser connects to Streamlit. Each authenticated Streamlit session holds a short-lived bearer token used for calls to the FastAPI service. FastAPI validates requests and owns ingestion, SQLAlchemy ORM transactions, job execution, model lifecycle and report generation.

Upload handlers preserve original decoded records in the raw log table. Adapter-specific fields flow into the same UTC normalization pipeline. Normalized events are the join point for feature generation, model predictions, clustering and anomaly results. Source-based temporal correlation persists group membership. Investigation links hold evidence snapshots so cases and reports survive a later dataset deletion.

Training uses scikit-learn transformers and stores a versioned model artifact by owner and registry ID. Background jobs run in the API process. Completion snapshots and job errors live in the database. The process is designed for a single API worker, with a transactional database and persistent runtime volume.

The notebook experiments invoke the same normalization and feature code. Optional packages are imported only when their experiments run. The diagram collection describes the components, entities, actors and main data flows.
