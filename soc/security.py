"""Browser security headers: Content-Security-Policy (with a per-request script nonce) and Permissions-Policy."""
import secrets


class SecurityHeadersMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        request.csp_nonce = secrets.token_urlsafe(16)
        response = self.get_response(request)
        if "text/html" in response.get("Content-Type", "") and "Content-Security-Policy" not in response:
            response["Content-Security-Policy"] = "; ".join([
                "default-src 'self'",
                f"script-src 'self' 'nonce-{request.csp_nonce}'",
                "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",  # inline style attributes are used widely
                "font-src 'self' https://fonts.gstatic.com",
                "img-src 'self' data:",
                "connect-src 'self'",
                "form-action 'self'",
                "frame-ancestors 'none'",
                "base-uri 'none'",
                "object-src 'none'",
            ])
        response.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
        return response


def csp_nonce(request):
    """Template context processor: {{ csp_nonce }} for the few inline <script> tags."""
    return {"csp_nonce": getattr(request, "csp_nonce", "")}


class RejectNulBytesMiddleware:
    """Refuse requests carrying a NUL byte (%00 in the URL, a raw 0x00 in a form, or \\u0000 in JSON).
    PostgreSQL cannot store NUL in text, so such input would otherwise end as a server error (500);
    it is never legitimate in this console. Found by the penetration test's fuzzing."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        from django.http import HttpResponseBadRequest
        qs = request.META.get("QUERY_STRING", "").lower()
        if "%00" in qs or "\x00" in request.path:
            return HttpResponseBadRequest("Invalid characters in the request")
        if request.method in ("POST", "PUT", "PATCH"):
            body = request.body[:2_000_000]
            if b"\x00" in body or b"\\u0000" in body.lower() or b"%00" in body.lower():
                return HttpResponseBadRequest("Invalid characters in the request")
        return self.get_response(request)
