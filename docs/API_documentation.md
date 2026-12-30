# REST API

The live [Swagger UI](http://127.0.0.1:8000/docs) and [OpenAPI definition](http://127.0.0.1:8000/openapi.json) enumerate parameters and supported endpoints. Register and sign in through `/api/auth`. Supply the resulting JWT as `Authorization: Bearer <token>` to protected endpoints.

Upload CSV or JSON using multipart field `file` at `POST /api/logs/upload`. Optionally supply the documented `adapter` query parameter. Load the reproducible demo with `POST /api/logs/demo` and run the full pipeline with `POST /api/analysis/run-full` using `{"batch_id": 1}` with your actual ID. The 202 response gives the persistent job ID; poll `GET /api/jobs/{id}`. List endpoints generally accept `limit` and `offset`. Event searches accept text, source IP, type, severity and start/end time.

Use `/api/investigations` to create and update cases and link events. Generate a report with `/api/reports/generate`, then request its download endpoint. API responses use stock FastAPI status codes for invalid payloads, missing authentication, insufficient privileges and missing records.
