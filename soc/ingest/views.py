"""HTTP log receiver: POST /api/ingest/ with header "Authorization: Bearer <source token>".

Body: one JSON object, a JSON array, NDJSON (one JSON object per line) or plain text (one log line per line).
Answers 202 with the batch counters. No session, no CSRF: the token is the credential, and it only allows sending logs.
"""
import json

from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST

from soc.auth import client_ip
from soc.ingest import ingest, source_for_token

MAX_BODY = 1_000_000      # bytes per request; agents batch below this
MAX_RECORDS = 5000


def _records(body, ctype):
    text = body.decode("utf-8", "replace").strip()
    if not text:
        return []
    if "json" in ctype or text[:1] in "[{":
        try:
            data = json.loads(text)
            return data if isinstance(data, list) else [data]
        except ValueError:
            pass  # NDJSON or text lines
    return [ln for ln in text.splitlines() if ln.strip()]


@csrf_exempt
@require_POST
def receive(request):
    auth = request.headers.get("Authorization", "")
    token = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
    src = source_for_token(token)
    if src is None:
        return JsonResponse({"error": "Unknown or disabled source token"}, status=401)
    ip = client_ip(request)
    if src.allowed_ips and ip not in src.allowed_ips:
        return JsonResponse({"error": f"Source {src.name} may not send from {ip}"}, status=403)
    if len(request.body) > MAX_BODY:
        return JsonResponse({"error": f"Body larger than {MAX_BODY} bytes: send smaller batches"}, status=413)
    recs = _records(request.body, request.content_type or "")
    if len(recs) > MAX_RECORDS:
        return JsonResponse({"error": f"More than {MAX_RECORDS} records: send smaller batches"}, status=413)
    out = ingest(recs, src)
    return JsonResponse({"source": src.name, **out}, status=202)
