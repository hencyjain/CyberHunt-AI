# Installation guide

Use the Linux or Windows setup and start commands in [the README](../README.md). Python 3.11 is the target interpreter. The Linux setup also accepts Python 3.12. The setup defaults to SQLite and creates the demo files locally. The supplied synthetic data is already available in source form.

Set `DATABASE_URL` to a SQLAlchemy URI to configure an alternate engine. The optional MySQL extra installs PyMySQL. Create the database and grant a dedicated account schema and row privileges before startup. See final verification for engine coverage. Keep the runtime directory private because it contains logs, evidence snapshots, trusted model artifacts and the local signing key.


In environments that intercept package-download TLS with a private CA, pass the trusted CA bundle during image build using a BuildKit secret. TLS verification remains enabled.

```bash
docker build --secret id=pip_ca,src=/path/to/trusted-ca-bundle.crt -t cyberhunt-ai:local .
docker compose up --no-build
```
