# Herramientas de cadena de suministro copiadas de sus imágenes oficiales (versiones fijas)
FROM ghcr.io/sigstore/cosign/cosign:v3.1.7 AS cosign
FROM anchore/syft:v1.58.0 AS syft
FROM gcr.io/go-containerregistry/crane:v0.22.1 AS crane

FROM python:3.12-slim
# Parches de seguridad del sistema base (el gate debe cumplir lo que exige)
RUN apt-get update && apt-get upgrade -y --no-install-recommends && rm -rf /var/lib/apt/lists/*
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 SUPPLYGUARD_HOME=/srv
COPY --from=cosign /ko-app/cosign /usr/local/bin/cosign
COPY --from=syft /syft /usr/local/bin/syft
COPY --from=crane /ko-app/crane /usr/local/bin/crane
RUN useradd --create-home --uid 10001 app \
 && mkdir -p /run/lab-secrets /run/signing /run/trust \
 && chown app:app /run/lab-secrets /run/signing /run/trust
WORKDIR /srv
COPY backend/requirements.txt backend/requirements.txt
RUN pip install --no-cache-dir -r backend/requirements.txt
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir --no-deps .
COPY backend/supplyguard_api ./supplyguard_api
COPY policy ./policy
USER app
EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=3s --retries=5 CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health')" || exit 1
CMD ["uvicorn", "supplyguard_api.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000"]
