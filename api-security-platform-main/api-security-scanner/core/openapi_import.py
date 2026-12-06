"""Parse a user-provided OpenAPI/Swagger specification into scanner endpoints.

No AI is involved: OpenAPI is a standard JSON/YAML format, endpoints live
under ``paths``. Invalid or non-OpenAPI files are rejected with a clear
error instead of being guessed at.
"""
import json, re
from urllib.parse import urljoin, urlparse
import yaml

MAX_SPEC_BYTES = 2 * 1024 * 1024
_METHODS = {"get","post","put","patch","delete","options","head"}

class OpenAPIImportError(ValueError):
    pass

def parse_openapi_spec(raw, target_url):
    """raw: bytes/str/dict spec. Returns endpoint dicts for the scanner."""
    if isinstance(raw, (bytes, bytearray)):
        if len(raw) > MAX_SPEC_BYTES:
            raise OpenAPIImportError("Specification file is too large (max 2 MB).")
        try: raw = raw.decode("utf-8")
        except UnicodeDecodeError: raise OpenAPIImportError("Specification file is not valid UTF-8 text.")
    if isinstance(raw, str):
        if len(raw.encode("utf-8", "ignore")) > MAX_SPEC_BYTES:
            raise OpenAPIImportError("Specification is too large (max 2 MB).")
        spec = None
        try: spec = json.loads(raw)
        except Exception:
            try: spec = yaml.safe_load(raw)
            except Exception: spec = None
        if not isinstance(spec, dict):
            raise OpenAPIImportError("That file is not a valid OpenAPI specification. Choose a .json, .yaml or .yml OpenAPI file.")
    elif isinstance(raw, dict):
        spec = raw
    else:
        raise OpenAPIImportError("That file is not a valid OpenAPI specification.")
    if not (spec.get("openapi") or spec.get("swagger")):
        raise OpenAPIImportError("That file is not an OpenAPI/Swagger specification (missing openapi/swagger version).")
    paths = spec.get("paths")
    if not isinstance(paths, dict) or not paths:
        raise OpenAPIImportError("The specification contains no paths/endpoints to scan.")
    # Base path: relative server URL path, or Swagger basePath. Absolute
    # server hosts are ignored on purpose — endpoints are scanned on the
    # authorized target the user entered, never on a host from the file.
    base_path = ""
    servers = spec.get("servers") or []
    if servers and isinstance(servers[0], dict) and servers[0].get("url"):
        base_path = urlparse(str(servers[0]["url"])).path or ""
    if spec.get("basePath"):
        base_path = str(spec["basePath"])
    base = target_url.rstrip("/")
    endpoints, seen = [], set()
    for api_path, operations in paths.items():
        if not isinstance(api_path, str) or not api_path.startswith("/") or not isinstance(operations, dict):
            continue
        shared_params = operations.get("parameters") or []
        clean_path = re.sub(r"\{[^}]+\}", "1", api_path)
        full_path = (base_path.rstrip("/") + clean_path) if base_path and not clean_path.startswith(base_path.rstrip("/") + "/") else clean_path
        url = urljoin(base + "/", full_path.lstrip("/"))
        for method, operation in operations.items():
            if str(method).lower() not in _METHODS or not isinstance(operation, dict):
                continue
            ep = {"url": url, "method": str(method).upper(), "source": "openapi-import"}
            params = list(shared_params) + list(operation.get("parameters") or [])
            query = [p["name"] for p in params if isinstance(p, dict) and p.get("in") == "query" and p.get("name")]
            if query: ep["query_fields"] = query
            # Ordinary sibling values for the probe binder, mirroring
            # core/discovery.py (accuracy round, 2026-12-06): the spec
            # default when declared, a benign placeholder when the
            # parameter is required; optional parameters without a
            # default are omitted by the binder rather than blanked.
            query_defaults = {}
            for p in params:
                if not isinstance(p, dict) or p.get("in") != "query" or not p.get("name"):
                    continue
                schema = p.get("schema") or {}
                if isinstance(schema, dict) and "default" in schema:
                    query_defaults[p["name"]] = str(schema["default"])
                elif p.get("required"):
                    query_defaults[p["name"]] = (
                        "1" if str(schema.get("type", "")).lower() in ("integer", "number")
                        else "test")
            if query_defaults: ep["query_defaults"] = query_defaults
            body = operation.get("requestBody") or {}
            content = body.get("content") if isinstance(body, dict) else {}
            if isinstance(content, dict) and content:
                ep["request_content_types"] = list(content.keys())
                for media in ("application/json", "application/*+json"):
                    schema = (content.get(media) or {}).get("schema", {}) if isinstance(content.get(media), dict) else {}
                    props = schema.get("properties", {}) if isinstance(schema, dict) else {}
                    if isinstance(props, dict) and props:
                        ep["json_fields"] = list(props.keys()); break
            if operation.get("operationId"): ep["operation_id"] = operation["operationId"]
            key = (ep["url"], ep["method"])
            if key not in seen:
                seen.add(key); endpoints.append(ep)
    if not endpoints:
        raise OpenAPIImportError("The specification contains no usable endpoints to scan.")
    return endpoints
