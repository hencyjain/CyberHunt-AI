# Software requirements specification

| Area | Requirement |
| --- | --- |
| Access | Analysts register, authenticate, sign out, and change passwords. Only administrators can see the user directory and audit history. |
| Ingestion | Accept bounded historical records in CSV, JSON, JSONL and supported syslog forms. Track duplicates, mapping errors, and raw evidence. |
| Analytics | Show field distributions, parse quality, event activity by UTC hour, features and normalized records. |
| Modeling | Train classifiers with labeled data, score outliers, cluster events, preserve model metrics and expose evidence-based explanations. |
| Investigation | Create and update cases, preserve linked evidence, attach notes, sort timelines and export reports. |
| Processing | Persist stage progress and outcomes. Mark interrupted jobs after API restart. |
| Portability | A modern browser, Python 3.11 or 3.12, and SQLite suffice for the core. A CPU laptop with 8 GB RAM is the target. |
| Privacy | Enforce ownership at the API boundary and use a loopback interface for local development. |
| Performance | Limit upload size, row count, dimensionality and pagination. Measure speed and memory on the target machine before larger use. |
| Reproducibility | Generate the synthetic dataset under seed 42 and capture actual model scores. |

The application scope covers historical log analysis. Results include observed events, model outputs and correlation hypotheses. The analyst records a finding in the investigation when evidence supports it.
