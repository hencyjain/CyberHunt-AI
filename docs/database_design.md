# Database design and data dictionary

Each application table has an integer primary key. Owned rows reference users and have an indexed ownership column. Child tables also have an indexed parent foreign key. SQLite enables foreign-key enforcement when connections open. JSON payloads retain source-specific and model-specific details.

| Table | Parent | Payload or fields |
| --- | --- | --- |
| users | — | Unique email, Argon2 password hash, role, token version |
| upload_batches | — | Original basename, SHA-256, row and column counts, adapter, synthetic flag |
| raw_logs | upload_batches | Original record and duplicate marker |
| normalized_events | raw_logs | UTC time, endpoints, ports, protocol, category, action, status, severity, user, host, traffic, message and optional ground truth |
| event_features | normalized_events | Transformed numeric and categorical inputs |
| predictions | normalized_events | Label, probabilities, confidence, model ID |
| clusters | normalized_events | Group assignment and PCA coordinates |
| anomalies | normalized_events | Algorithm, rarity score, flag |
| threat_indicators | normalized_events | Scored lead and description |
| correlation_groups | upload_batches | Source, time range, rule and evidence IDs |
| correlation_members | correlation_groups | Evidence event ID |
| investigations | — | Title, description, status, timestamped notes |
| investigation_events | investigations | Event ID, snapshot of normalized and original evidence |
| model_registry | upload_batches | Algorithm, label field, training time, active flag |
| model_metrics | model_registry | Splits, scores, timings, confusion matrix and global feature importance |
| reports | investigations | Format and frozen case snapshot |
| audit_logs | — | Action, timestamp and optional affected record ID |
| analysis_jobs | upload_batches | Stage progress, state, results and errors |
| user_settings | — | Timezone preference and page size |

Schema baseline v1 is created idempotently with `python -m scripts.initialize_database`. For schema changes, create a new migration, back up the runtime directory, apply transformations transactionally and validate foreign keys before restarting the API. The baseline has no incremental schema migrations yet.
