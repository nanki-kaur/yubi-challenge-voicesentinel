FROM ghcr.io/astral-sh/uv@sha256:d3b601f0c7b118bc1753febf7c41cc80981df678445e0254284eecf84db79a7d AS uvbin

FROM python@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

COPY --from=uvbin /uv /uvx /bin/

WORKDIR /app

ENV UV_PYTHON_DOWNLOADS=never     PYTHONDONTWRITEBYTECODE=1     PYTHONUNBUFFERED=1     PYTHONPATH=/app/src     PATH=/app/.venv/bin:$PATH

COPY pyproject.toml uv.lock .python-version README.md ./

RUN uv sync --locked --no-install-project --python /usr/local/bin/python

COPY src/ src/
COPY tests/ tests/
COPY data/ data/
COPY policies/ policies/
COPY scripts/ scripts/

COPY reports/performance.json reports/semantic-metrics.json reports/semantic-stress.json reports/

EXPOSE 8000

CMD ["python", "scripts/evaluate.py"]
