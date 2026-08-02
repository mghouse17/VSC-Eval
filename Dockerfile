FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src \
    VOSCUS_WORKERS=1

WORKDIR /app

RUN addgroup --system app && adduser --system --ingroup app app

# Git exists only in the trusted broker image. The contained agent image below
# deliberately has no Git client or workspace mount.
RUN apt-get update \
    && apt-get install --no-install-recommends -y ca-certificates git openssh-client \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY src ./src
COPY policies ./policies
# scripts/container_smoke.py runs inside this image in CI to prove the built
# artifact can actually mint identifiers, migrate, serve /decisions and drive a
# guarded operation — the class of defect the audit found (audit P1-02).
COPY scripts ./scripts
COPY examples ./examples
COPY wsgi.py .
COPY gunicorn.conf.py .

RUN chmod 0555 /app/scripts/git_askpass.py

# /app/data must exist in the image, owned by the runtime user, BEFORE the
# named volume is first mounted there — a fresh named volume inherits the
# mountpoint's ownership, which is what keeps SQLite writable as non-root.
RUN mkdir -p /app/data /workspace/.git \
    && chown -R app:app /app/data /workspace

USER app

EXPOSE 5000

CMD ["gunicorn", "-c", "gunicorn.conf.py", "--bind", "0.0.0.0:5000", "--workers", "1", \
     "--access-logfile", "-", "--error-logfile", "-", "wsgi:app"]
