# Power BI exports

In Report Center select and download each required CSV, then use **Get Data → Text/CSV** in Power BI Desktop. Import matching files from one session and assign UTC Date/Time or numeric column types in Power Query.

| File | Relationship or use |
| --- | --- |
| security_events.csv | ID is the event key. Use timestamp, severity, category and source for visuals. |
| classification_results.csv | event_id joins events; model_id identifies the classifier. |
| anomaly_results.csv | event_id joins events; score gives rarity and flagged is the threshold result. |
| correlation_groups.csv | event_ids is a JSON array. Expand in Power Query before joining to event IDs. |
| investigations.csv | Use status and created_at for case totals and trends. |
| model_metrics.csv | model_id links predictions and model scores. |
| dashboard_summary.csv | Single summary row for reconciliation. |

Suggested visuals include hourly activity, severity bars, rarity histogram and open cases. Example DAX after naming the imported tables:

```dax
Event Count = COUNTROWS(security_events)
Flagged Events = CALCULATE(COUNTROWS(anomaly_results), anomaly_results[flagged] = TRUE())
```
