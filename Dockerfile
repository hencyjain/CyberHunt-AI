FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt .
RUN --mount=type=secret,id=pip_ca \
    if [ -f /run/secrets/pip_ca ]; then export PIP_CERT=/run/secrets/pip_ca; fi && \
    pip install --no-cache-dir -r requirements.txt && \
    useradd --uid 10001 --create-home cyberhunt
COPY --chown=cyberhunt:cyberhunt . .
RUN mkdir -p /app/data/runtime && chown cyberhunt:cyberhunt /app/data/runtime
USER cyberhunt
CMD ["python", "-m", "uvicorn", "backend.main:app", "--host", "0.0.0.0", "--port", "8000"]
