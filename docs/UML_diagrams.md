# UML and system diagrams

Render each Mermaid block in a Mermaid-compatible Markdown viewer or paste its contents into [Mermaid Live](https://mermaid.live). Use the editor export controls for SVG or PNG.

## 1. System architecture

```mermaid
flowchart LR
  Browser --> Streamlit --> FastAPI
  FastAPI --> SQLAlchemy --> SQLite
  FastAPI --> Analysis[CPU analysis pipeline]
  FastAPI --> Artifacts[Local model artifacts]
```

## 2. Use cases

```mermaid
flowchart LR
  Analyst((Analyst)) --> Upload([Upload historical logs])
  Analyst --> Analyze([Analyze owned datasets])
  Analyst --> Case([Link case evidence])
  Analyst --> Report([Download reports])
  Admin((Administrator)) --> Audit([Inspect audit history])
  Admin --> Directory([Inspect user directory])
```

## 3. Entity relationship model

```mermaid
erDiagram
  USERS ||--o{ UPLOAD_BATCHES : owns
  USERS ||--o{ INVESTIGATIONS : owns
  UPLOAD_BATCHES ||--o{ RAW_LOGS : contains
  RAW_LOGS ||--o| NORMALIZED_EVENTS : yields
  NORMALIZED_EVENTS ||--o{ PREDICTIONS : scores
  NORMALIZED_EVENTS ||--o{ CLUSTERS : groups
  NORMALIZED_EVENTS ||--o{ ANOMALIES : scores
  INVESTIGATIONS ||--o{ INVESTIGATION_EVENTS : snapshots
  INVESTIGATIONS ||--o{ REPORTS : freezes
```

## 4. Class diagram

```mermaid
classDiagram
  class User {
    id
    email
    password
    role
    token_version
  }
  class OwnedRecord {
    id
    owner
    payload
  }
  class UploadBatches
  class NormalizedEvents
  class Investigations
  OwnedRecord <|-- UploadBatches
  OwnedRecord <|-- NormalizedEvents
  OwnedRecord <|-- Investigations
  User "1" --> "*" OwnedRecord
```

## 5. Activity diagram

```mermaid
flowchart TD
  Start([Start]) --> Authenticate --> Select[Select dataset]
  Select --> Analyze[Run full analysis]
  Analyze --> Review[Review observed evidence and leads]
  Review --> Link[Link evidence to case]
  Link --> Export[Generate report]
  Export --> End([End])
```

## 6. Sequence diagram

```mermaid
sequenceDiagram
  actor Analyst
  participant UI as Streamlit
  participant API as FastAPI
  participant DB as SQLite
  Analyst->>UI: Run Full Analysis
  UI->>API: POST analysis job
  API->>DB: Persist pending job
  API-->>UI: 202 with job ID
  API->>DB: Commit stages and terminal state
  Analyst->>UI: Refresh jobs
  UI->>API: GET job
  API->>DB: Fetch owned job
  API-->>UI: Results and progress
```

## 7. Components

```mermaid
flowchart LR
  UI[Dashboard] --> Routes
  Routes --> Storage
  Routes --> Ingest
  Routes --> Analytics
  Routes --> Reports[ReportLab renderer]
  Analytics --> SK[scikit-learn]
  Experiments[Optional notebooks] --> Analytics
```

## 8. Deployment

```mermaid
flowchart LR
  Browser --> HostPorts[Loopback 8000 and 8501]
  HostPorts --> Frontend[Streamlit service]
  HostPorts --> Backend[Uvicorn service]
  Frontend --> Backend
  Backend --> Volume[(Runtime database and artifacts)]
```

## 9. Data flow level 0

```mermaid
flowchart LR
  Analyst -->|Historical logs and review notes| Platform[CyberHunt AI]
  Platform -->|Evidence and reports| Analyst
```

## 10. Data flow level 1

```mermaid
flowchart LR
  Analyst --> Ingest --> Evidence[(Raw and normalized events)]
  Evidence --> Analyze --> Leads[(Predictions and correlations)]
  Analyst --> Investigate
  Leads --> Investigate
  Evidence --> Investigate
  Investigate --> Cases[(Evidence snapshots)]
  Cases --> Export --> Analyst
```

## 11. Data flow level 2

```mermaid
flowchart LR
  Events --> Validate --> Features
  Features --> Train --> Registry[(Model registry)]
  Registry --> Predict --> Classified[(Predictions)]
  Features --> Cluster --> ClusterRows[(Cluster results)]
  Features --> Score --> Anomalies[(Anomaly results)]
  Events --> Correlate --> Groups[(Correlation groups)]
```

## 12. Application flow

```mermaid
flowchart TD
  Login --> Upload
  Upload --> Validate{Rows accepted?}
  Validate -->|Yes| Explore
  Validate -->|No| Error[Show input error]
  Error --> Upload
  Explore --> Analyze --> Investigate --> Report
```

## 13. Machine learning pipeline

```mermaid
flowchart LR
  Normalize --> Split
  Split --> Train
  Train -->|Fit transforms and classifier| Artifact
  Split --> Validation
  Split --> Test
  Artifact --> Validation
  Artifact --> Test
  Test --> Metrics
```

## 14. Database dependencies

```mermaid
flowchart TD
  users --> upload_batches & investigations & audit_logs & user_settings
  upload_batches --> raw_logs & analysis_jobs & correlation_groups & model_registry
  raw_logs --> normalized_events
  normalized_events --> event_features & predictions & clusters & anomalies & threat_indicators
  correlation_groups --> correlation_members
  model_registry --> model_metrics
  investigations --> investigation_events & reports
```
