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
