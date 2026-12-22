"""Bound API request buffering before JSON parsing or endpoint execution."""
from starlette.responses import JSONResponse

MAX_API_BODY = 256 * 1024


async def bounded_api_body(request, call_next):
    path = request.url.path
    # The raw upload endpoint has its own authenticated streaming limit.
    if not path.startswith("/api/v1/") or path.rstrip("/") == "/api/v1/ingestion/pcap":
        return await call_next(request)
    lengths = request.headers.getlist("content-length")
    if lengths:
        value = lengths[0]
        if len(lengths) != 1 or not value.isascii() or not value.isdecimal() or len(value) > 20:
            return JSONResponse({"detail": "Invalid Content-Length"}, status_code=400)
        if int(value) > MAX_API_BODY:
            return JSONResponse({"detail": "Request body too large"}, status_code=413)
    if request.headers.get("content-encoding"):
        return JSONResponse({"detail": "Compressed request bodies are not supported"}, status_code=415)
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > MAX_API_BODY:
            return JSONResponse({"detail": "Request body too large"}, status_code=413)
        body.extend(chunk)
    if lengths and len(body) != int(lengths[0]):
        return JSONResponse({"detail": "Invalid Content-Length"}, status_code=400)
    # Starlette's middleware request replays cached body to the downstream app.
    request._body = bytes(body)
    return await call_next(request)
