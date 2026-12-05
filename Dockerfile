FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
# pipeline/ + its committed golden fixtures: app.options imports
# pipeline.ctx (Mist base, WAN label ids) and ctx falls back to
# tests/fixtures/spr1 for reference defaults when scratch is absent.
COPY pipeline ./pipeline
COPY tests/fixtures ./tests/fixtures

RUN useradd -r -u 10001 appuser
ENV DATA_DIR=/data
RUN mkdir -p /data && chown -R appuser /data
USER appuser
EXPOSE 8100

HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8100/health').status==200 else 1)"

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8100"]
