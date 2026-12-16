# syntax=docker/dockerfile:1
# Image MediTrack (F6 corrigée) : multi-étapes, base minimale Alpine, sans root, sans secret.

# ---------- étape 1 : construction de l'environnement Python
FROM python:3.13-alpine AS build
WORKDIR /build
COPY requirements.txt .
RUN python -m venv /venv \
 && /venv/bin/pip install --no-cache-dir -r requirements.txt \
 && /venv/bin/pip uninstall -y pip
COPY meditrack/ ./meditrack/
RUN /venv/bin/python -m compileall -q ./meditrack

# ---------- étape 2 : exécution
FROM python:3.13-alpine
# Correctifs de sécurité de la base ; pip retiré (inutile à l'exécution) ; utilisateur dédié numérique.
RUN apk upgrade --no-cache \
 && python -m pip uninstall -y pip \
 && addgroup -S -g 10001 app \
 && adduser -S -D -H -u 10001 -G app app
COPY --from=build /venv /venv
COPY --from=build /build/meditrack /app/meditrack
WORKDIR /app
ENV PATH="/venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
# Les fichiers appartiennent à root et ne sont que lisibles par « app » : le code n'est pas modifiable.
USER 10001:10001
EXPOSE 8080
CMD ["uvicorn", "meditrack.main:app", "--host", "0.0.0.0", "--port", "8080", "--no-server-header", "--no-access-log"]
