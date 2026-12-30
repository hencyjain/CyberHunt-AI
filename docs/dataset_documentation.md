# Data sources and adapters

| Upload preset | Accepted input |
| --- | --- |
| generic | Headered CSV, JSON object array or events envelope, JSONL, or ISO timestamp syslog lines with host and message |
| cicids2017 | Author-distributed headered flow CSV. Field aliases cover common flow columns. Use field mapping for release-specific timestamp headers. |
| unsw_nb15 | Headered train/test or flow export with named columns such as proto, sbytes, dbytes, attack_cat and optional Unix stime |
| nsl_kdd | Original 43-field headerless KDDTrain+/KDDTest+ records |
| hdfs | LogHub structured CSV with date, time, component, level and content. Block IDs are entity references. |
| bgl | LogHub structured CSV with time, node, component, level and content |

Download directly from the dataset publishers and respect their use terms. Use bounded subsets to fit the local upload limits. Keep the original file if a conversion is needed for timestamp formats. Field mapping keys are normalized field names and values are source headers. Missing fields remain null. The public adapter documentation describes intended inputs. Final verification identifies which public formats have been exercised.

The bundled sample contains 10,000 fictional records generated with seed 42. Authentication failures and high-volume connections form related synthetic groups. The incidents export maps each synthetic ID to one-based source row numbers. IPs come from RFC 5737 documentation ranges. A separate 500-row fixture exists in `data/test/`. Use **Load Demo Dataset** to preserve synthetic provenance in the model registry.
