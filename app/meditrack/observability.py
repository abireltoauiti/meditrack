"""Journaux structurés et événements de sécurité (cahier §4.7).

- Une ligne JSON par requête (`http.request`) : route modèle, statut, durée, utilisateur, correlation ID.
- Des événements de sécurité à nom stable (`security.*`), lus par les règles de détection Loki.
- Jamais de donnée sensible : ni mot de passe, ni jeton, ni adresse e-mail en clair, ni contenu médical,
  ni chaîne de requête. Une tentative d'injection est journalisée par NOM de paramètre et TYPE de motif,
  pas par sa valeur.
"""
import hashlib
import json
import logging
import re
import sys
import time
import uuid
from contextvars import ContextVar
from datetime import datetime, timezone
from urllib.parse import parse_qsl

# Un dictionnaire par requête, créé par le middleware. Les routes synchrones tournent dans un autre fil
# avec une COPIE du contexte : on modifie donc le dictionnaire partagé, on ne réaffecte pas la variable.
request_ctx: ContextVar[dict] = ContextVar("request_ctx", default={"correlation_id": "-", "user_id": None})


def set_user(user_id: int) -> None:
    request_ctx.get()["user_id"] = user_id

logger = logging.getLogger("meditrack")

_CORRELATION_RE = re.compile(r"^[A-Za-z0-9-]{8,64}$")

# Motifs typiques, volontairement simples : c'est un capteur de détection, pas un filtre.
# La protection réelle est ailleurs (requêtes paramétrées, échappement à l'affichage).
INJECTION_PATTERNS = {
    "sql": re.compile(
        r"(?i)(\bunion\b[\s/*]+(all[\s/*]+)?select\b|'\s*(or|and)\s+'?\w*'?\s*=|;\s*(drop|delete|update|insert)\b"
        r"|\bsleep\s*\(|\bpg_sleep\b|\binformation_schema\b|--\s*$|'\s*--)"
    ),
    "xss": re.compile(r"(?i)(<\s*script|javascript:|\bon(error|load|click)\s*=|<\s*img[^>]*src)"),
    "path_traversal": re.compile(r"(\.\./|\.\.\\|%2e%2e%2f)", re.IGNORECASE),
}


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        entry = {
            "ts": datetime.fromtimestamp(record.created, timezone.utc).isoformat(timespec="milliseconds"),
            "level": record.levelname.lower(),
            "logger": record.name,
            "msg": record.getMessage(),
            "correlation_id": request_ctx.get()["correlation_id"],
        }
        fields = getattr(record, "fields", None)
        if fields:
            entry.update(fields)
        if record.exc_info:
            # Type de l'erreur seulement : la trace complète peut contenir des données (SQL, valeurs).
            entry["error_type"] = record.exc_info[0].__name__
        return json.dumps(entry, ensure_ascii=False)


class _StdoutHandler(logging.StreamHandler):
    """Écrit toujours sur le sys.stdout courant (utile aux tests qui le remplacent)."""

    @property
    def stream(self):
        return sys.stdout

    @stream.setter
    def stream(self, _value):
        pass


def setup_logging(level: str = "INFO") -> None:
    handler = _StdoutHandler()
    handler.setFormatter(JsonFormatter())
    logger.handlers[:] = [handler]
    logger.setLevel(level)
    logger.propagate = False


def account_ref(email: str) -> str:
    """Référence stable d'un compte sans écrire l'adresse : 12 caractères d'une empreinte SHA-256."""
    return hashlib.sha256(email.strip().lower().encode()).hexdigest()[:12]


def security_event(event: str, level: int = logging.WARNING, **fields) -> None:
    payload = {"event": event, "user_id": request_ctx.get()["user_id"], **fields}
    logger.log(level, event, extra={"fields": payload})


def detect_injection(path: str, query_string: str) -> list[tuple[str, str]]:
    """Renvoie (paramètre, type de motif) pour chaque motif trouvé. Jamais la valeur elle-même."""
    hits = []
    for name, value in parse_qsl(query_string, keep_blank_values=True):
        for kind, pattern in INJECTION_PATTERNS.items():
            if pattern.search(value):
                hits.append((name[:40], kind))
    for kind, pattern in INJECTION_PATTERNS.items():
        if pattern.search(path):
            hits.append(("<path>", kind))
    return hits


async def observability_middleware(request, call_next):
    incoming = request.headers.get("x-correlation-id", "")
    cid = incoming if _CORRELATION_RE.match(incoming) else str(uuid.uuid4())
    ctx = {"correlation_id": cid, "user_id": None}
    request_ctx.set(ctx)
    start = time.perf_counter()

    for param, kind in detect_injection(request.url.path, request.url.query):
        security_event("security.injection_attempt", param=param, pattern=kind,
                       method=request.method, path=request.url.path[:120])

    status = 500
    try:
        response = await call_next(request)
        status = response.status_code
        response.headers["X-Correlation-ID"] = cid
        return response
    finally:
        route = request.scope.get("route")
        logger.info(
            "http.request",
            extra={"fields": {
                "event": "http.request",
                "method": request.method,
                "route": getattr(route, "path", "<static>"),  # modèle (/api/records/{record_id}), pas l'URL
                "status": status,
                "duration_ms": round((time.perf_counter() - start) * 1000, 1),
                "user_id": ctx["user_id"],
            }},
        )
