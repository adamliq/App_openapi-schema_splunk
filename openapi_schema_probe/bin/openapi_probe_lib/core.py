"""Reachability and OpenAPI-schema probing for the Splunk Cloud API catalogue.

Pure standard library so it can run inside Splunk's bundled Python 3 and be
unit-tested outside Splunk.

Two strictly separated trust zones:

* PUBLIC  - fetched anonymously from the internet. No Splunk credential is ever
            attached. Only https:// URLs on allow-listed host suffixes may be
            fetched, and every redirect hop is re-checked.
* PRIVATE - fetched from this instance's own splunkd management port, using the
            calling user's session token. The token never leaves the instance:
            requests are built only from the splunkd URI that Splunk gives the
            handler, redirects are refused, and paths must start with
            /services or /servicesNS.
"""

import html
import json
import os
import re
import ssl
import time
from urllib import error as urlerror
from urllib import parse as urlparse
from urllib import request as urlrequest

HERE = os.path.dirname(os.path.abspath(__file__))
CATALOGUE_PATH = os.path.join(HERE, "catalogue.json")

DEFAULT_SETTINGS = {
    "timeout": 20.0,
    "max_bytes": 25 * 1024 * 1024,
    "https_proxy": "",
    "allowed_public_host_suffixes": [
        "splunk.com",
        "splunkcloud.com",
        "splunk.deploy.heretto.com",
    ],
    "verify_local_tls": False,
}

USER_AGENT = "openapi-schema-probe/1.0 (Splunk app)"
PLACEHOLDERS = ("stack", "user", "owner", "app")
_SAFE_PARAM = re.compile(r"^[A-Za-z0-9_.@\-]{1,128}$")


# --------------------------------------------------------------------------
# Catalogue
# --------------------------------------------------------------------------

def load_catalogue(path=CATALOGUE_PATH):
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def entry_by_id(catalogue, entry_id):
    for e in catalogue["entries"]:
        if str(e["id"]) == str(entry_id):
            return e
    return None


def validate_params(params):
    """Return (clean_params, missing) - placeholder values are strictly validated."""
    clean = {}
    for k in PLACEHOLDERS:
        v = (params.get(k) or "").strip()
        if v:
            if not _SAFE_PARAM.match(v):
                raise ValueError("Invalid value for {%s}: only letters, digits, '.', '_', '-', '@' allowed" % k)
            clean[k] = v
    return clean


def fill(template, params):
    """Substitute {placeholders}. Returns (url, missing_placeholder_names)."""
    missing = []

    def repl(m):
        name = m.group(1)
        if name in params:
            return urlparse.quote(params[name], safe="@")
        missing.append(name)
        return m.group(0)

    return re.sub(r"\{(\w+)\}", repl, template), missing


def resolve_entry(entry, params):
    """Resolve an entry's endpoint/schema templates for display and probing."""
    out = dict(entry)
    for key in ("endpoint", "schema"):
        spec = entry.get(key)
        if spec:
            url, missing = fill(spec["url"], params)
            out[key] = dict(spec, resolved=url, missing=missing)
    ns, _ = fill(entry.get("namespace") or "", params)
    out["namespace_resolved"] = ns
    sch = out.get("schema")
    out["schema_key"] = (sch["type"] + ":" + sch["resolved"]) if sch else None
    return out


# --------------------------------------------------------------------------
# HTTP
# --------------------------------------------------------------------------

class FetchResult(object):
    def __init__(self, url):
        self.url = url
        self.final_url = url
        self.status = None
        self.headers = {}
        self.body = b""
        self.error = None
        self.elapsed_ms = 0
        self.truncated = False

    @property
    def content_type(self):
        return (self.headers.get("content-type") or "").lower()

    def text(self):
        charset = "utf-8"
        m = re.search(r"charset=([\w\-]+)", self.content_type)
        if m:
            charset = m.group(1)
        try:
            return self.body.decode(charset, errors="replace")
        except LookupError:
            return self.body.decode("utf-8", errors="replace")


def host_allowed(url, suffixes):
    p = urlparse.urlparse(url)
    if p.scheme != "https" or not p.hostname:
        return False
    host = p.hostname.lower()
    return any(host == s or host.endswith("." + s) for s in suffixes)


class _GuardedRedirect(urlrequest.HTTPRedirectHandler):
    """Re-validate every redirect hop against a predicate."""

    def __init__(self, allow):
        self._allow = allow

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        newurl = urlparse.urljoin(req.full_url, newurl)
        if not self._allow(newurl):
            raise urlerror.HTTPError(newurl, code,
                                     "Redirect to non-allowed location refused: %s" % _redact(newurl),
                                     headers, fp)
        return urlrequest.HTTPRedirectHandler.redirect_request(self, req, fp, code, msg, headers, newurl)


def _redact(url):
    """Hide query strings (signed download links carry tokens)."""
    p = urlparse.urlparse(url)
    return urlparse.urlunparse(p._replace(query="…" if p.query else "", fragment=""))


def http_get(url, settings, headers=None, zone="public"):
    res = FetchResult(url)
    hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json, application/yaml;q=0.9, text/yaml;q=0.9, */*;q=0.5"}
    hdrs.update(headers or {})

    if zone == "public":
        suffixes = settings["allowed_public_host_suffixes"]
        ctx = ssl.create_default_context()
        proxy = settings.get("https_proxy") or ""
        handlers = [urlrequest.HTTPSHandler(context=ctx),
                    _GuardedRedirect(lambda u: host_allowed(u, suffixes))]
        if proxy:
            handlers.append(urlrequest.ProxyHandler({"https": proxy, "http": proxy}))
    else:
        ctx = ssl.create_default_context()
        if not settings.get("verify_local_tls"):
            # Loopback call to this instance's own splunkd, which commonly
            # presents its default self-signed certificate.
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        # Never follow redirects and never use a proxy with the session token.
        handlers = [urlrequest.HTTPSHandler(context=ctx), urlrequest.ProxyHandler({}),
                    _GuardedRedirect(lambda u: False)]

    opener = urlrequest.build_opener(*handlers)
    req = urlrequest.Request(url, headers=hdrs, method="GET")
    t0 = time.time()
    try:
        resp = opener.open(req, timeout=settings["timeout"])
        res.status = resp.getcode()
        res.final_url = resp.geturl()
        res.headers = {k.lower(): v for k, v in resp.headers.items()}
        res.body = resp.read(settings["max_bytes"] + 1)
    except urlerror.HTTPError as e:
        res.status = e.code
        res.headers = {k.lower(): v for k, v in (e.headers or {}).items()} if e.headers else {}
        try:
            res.body = e.read(64 * 1024) or b""
        except Exception:  # noqa: BLE001
            res.body = b""
        if "refused" in str(e.msg):
            res.error = str(e.msg)
            res.status = None
    except urlerror.URLError as e:
        res.error = describe_network_error(e.reason)
    except Exception as e:  # noqa: BLE001 - timeouts, ssl errors, etc
        res.error = describe_network_error(e)
    res.elapsed_ms = int((time.time() - t0) * 1000)
    if len(res.body) > settings["max_bytes"]:
        res.body = res.body[: settings["max_bytes"]]
        res.truncated = True
    return res


def describe_network_error(reason):
    text = str(reason)
    low = text.lower()
    if isinstance(reason, ssl.SSLError) or "certificate" in low or "ssl" in low:
        return "TLS error: %s" % text
    if "timed out" in low or "timeout" in low:
        return "Timed out: no response before the time limit. Outbound traffic may be blocked by egress or firewall rules."
    if "name or service not known" in low or "nodename nor servname" in low or "getaddrinfo" in low:
        return "DNS lookup failed: %s" % text
    if "refused" in low:
        return "Connection refused: %s" % text
    if "network is unreachable" in low or "no route" in low:
        return "No network route to the host. Outbound internet access may be blocked on this instance."
    return "Network error: %s" % text


# --------------------------------------------------------------------------
# Schema analysis
# --------------------------------------------------------------------------

def fmt_size(n):
    return "%.1f MB" % (n / 1048576.0)


_YAML_OPENAPI = re.compile(r"^(openapi|swagger)\s*:\s*['\"]?([0-9][\w.\-]*)", re.M)


def analyse_schema(fetch):
    """Decide whether a fetched body is an OpenAPI/Swagger document."""
    info = {"valid": False, "format": None, "spec_version": None, "title": None,
            "api_version": None, "paths": None, "bytes": len(fetch.body)}
    if fetch.truncated:
        info["reason"] = ("Response is larger than the max_schema_mb limit (%s), so it was cut off and not accepted"
                          % fmt_size(len(fetch.body)))
        return info
    text = fetch.text()
    stripped = text.lstrip()
    if not stripped:
        info["reason"] = "Empty response body"
        return info
    if stripped.startswith("<"):
        kind = "HTML page" if re.match(r"(?is)<!doctype html|<html", stripped) else "XML/Atom document"
        info["format"] = "html" if kind == "HTML page" else "xml"
        info["reason"] = "Response is an %s, not an OpenAPI JSON/YAML document" % kind
        return info
    if stripped[0] in "{[":
        try:
            doc = json.loads(stripped)
        except ValueError as e:
            info["reason"] = "Response looks like JSON but does not parse: %s" % e
            return info
        info["format"] = "json"
        if not isinstance(doc, dict):
            info["reason"] = "JSON response is not an object"
            return info
        # Some splunkd handlers wrap payloads; unwrap the obvious shapes.
        for wrapper in ("schema", "spec", "openapi_spec"):
            if "openapi" not in doc and "swagger" not in doc and isinstance(doc.get(wrapper), dict):
                doc = doc[wrapper]
        if "openapi" in doc or "swagger" in doc:
            info["valid"] = True
            info["spec_version"] = str(doc.get("openapi") or doc.get("swagger"))
            meta = doc.get("info") or {}
            info["title"] = meta.get("title")
            info["api_version"] = meta.get("version")
            info["paths"] = len(doc.get("paths") or {})
            info["reason"] = "Valid %s %s document" % ("OpenAPI" if "openapi" in doc else "Swagger", info["spec_version"])
        else:
            keys = ", ".join(list(doc.keys())[:6])
            info["reason"] = "JSON has no top-level 'openapi' or 'swagger' key (keys: %s)" % keys
        return info
    m = _YAML_OPENAPI.search(text)
    if m:
        info.update(valid=True, format="yaml", spec_version=m.group(2))
        t = re.search(r"^\s{2}title\s*:\s*['\"]?(.+?)['\"]?\s*$", text, re.M)
        v = re.search(r"^\s{2}version\s*:\s*['\"]?(.+?)['\"]?\s*$", text, re.M)
        info["title"] = t.group(1) if t else None
        info["api_version"] = v.group(1) if v else None
        info["reason"] = "Valid OpenAPI %s document (YAML)" % m.group(2)
        return info
    info["format"] = "text"
    info["reason"] = "Response is not a recognisable OpenAPI document (content-type: %s)" % (fetch.content_type or "none")
    return info


_HREF = re.compile(r"""href\s*=\s*["']([^"']+)["']""", re.I)
_SCHEMA_HINT = re.compile(r"""\.(json|ya?ml)(["'%&?#]|%22|$)""", re.I)


def find_schema_links(page_html, base_url, suffixes):
    """Find candidate schema download links on a documentation page, best first."""
    out = []
    for raw in _HREF.findall(page_html):
        href = html.unescape(raw)
        absolute = urlparse.urljoin(base_url, href)
        decoded = urlparse.unquote_plus(absolute)
        if not _SCHEMA_HINT.search(decoded):
            continue
        if not host_allowed(absolute, suffixes):
            continue
        score = 0
        low = decoded.lower()
        if "openapi" in low or "swagger" in low:
            score += 10
        if "attachment" in low or "download" in low:
            score += 3
        if low.split("?")[0].endswith(".css"):
            continue
        out.append((score, absolute))
    seen, ranked = set(), []
    for _, u in sorted(out, key=lambda t: -t[0]):
        if u not in seen:
            seen.add(u)
            ranked.append(u)
    return ranked


def filename_for(fetch, entry, fmt):
    cd = fetch.headers.get("content-disposition") or ""
    m = re.search(r'filename="?([^";]+)"?', cd)
    if not m:
        m = re.search(r'filename%3D%22([^%&"]+)', fetch.final_url) or re.search(r'filename="([^"]+)"', urlparse.unquote_plus(fetch.final_url))
    if m:
        name = re.sub(r"[^A-Za-z0-9_.\-]", "_", m.group(1))
        if name:
            return name
    slug = re.sub(r"[^a-z0-9]+", "-", (entry or {}).get("name", "schema").lower()).strip("-")
    return "%s-openapi.%s" % (slug or "schema", "yaml" if fmt == "yaml" else "json")


# --------------------------------------------------------------------------
# Interpretation of HTTP outcomes
# --------------------------------------------------------------------------

def interpret_endpoint(fetch, zone):
    """Return (reachable, ok, reason) for a reachability probe."""
    if fetch.error:
        return False, False, fetch.error
    s = fetch.status
    detail = _splunk_message(fetch)
    if 200 <= s < 300:
        return True, True, "HTTP %d: endpoint reachable and responded successfully" % s
    if s == 401:
        if zone == "external":
            return True, False, ("HTTP 401: endpoint reachable, but it needs credentials. No credentials are sent to "
                                 "external hosts. ACS needs an ACS (JWT) token.")
        return True, False, "HTTP 401: splunkd rejected the session token%s" % detail
    if s == 403:
        return True, False, "HTTP 403: endpoint reachable, but your role lacks the required capability%s" % detail
    if s == 404:
        hint = " Check the {stack} value." if zone == "external" else " The service or app is not available on this instance."
        return True, False, "HTTP 404: path not found.%s%s" % (hint, detail)
    if s in (400, 405):
        return True, True, "HTTP %d: endpoint exists, but this probe's GET request is not accepted (expected for some services)%s" % (s, detail)
    if s >= 500:
        return True, False, "HTTP %d: server error%s" % (s, detail)
    return True, False, "HTTP %d%s" % (s, detail)


def _splunk_message(fetch):
    try:
        doc = json.loads(fetch.text())
        msgs = doc.get("messages") or []
        if msgs and isinstance(msgs, list):
            return " (splunkd: %s)" % "; ".join(str(m.get("text")) for m in msgs if isinstance(m, dict))[:300]
    except Exception:  # noqa: BLE001
        pass
    return ""


# --------------------------------------------------------------------------
# Probes
# --------------------------------------------------------------------------

class Context(object):
    def __init__(self, settings, splunkd_uri=None, session_key=None):
        self.settings = settings
        self.splunkd_uri = (splunkd_uri or "").rstrip("/")
        self.session_key = session_key

    def local_url(self, path):
        if not (path.startswith("/services/") or path == "/services" or path.startswith("/servicesNS/")):
            raise ValueError("Private probes must target a /services or /servicesNS path")
        if ".." in path or "://" in path or "\\" in path:
            raise ValueError("Path contains disallowed characters")
        sep = "&" if "?" in path else "?"
        if "output_mode=" not in path:
            path = path + sep + "output_mode=json"
        return self.splunkd_uri + path

    def local_get(self, path):
        if not self.splunkd_uri or not self.session_key:
            r = FetchResult(path)
            r.error = "No splunkd URI or session available. Private probes run only inside Splunk."
            return r
        url = self.local_url(path)
        return http_get(url, self.settings, headers={"Authorization": "Splunk %s" % self.session_key}, zone="local")

    def local_get_raw(self, path):
        """Fetch a schema path without forcing output_mode (the contract endpoint decides)."""
        if not self.splunkd_uri or not self.session_key:
            r = FetchResult(path)
            r.error = "No splunkd URI or session available. Private probes run only inside Splunk."
            return r
        self.local_url(path)  # validation only
        return http_get(self.splunkd_uri + path, self.settings,
                        headers={"Authorization": "Splunk %s" % self.session_key}, zone="local")

    def public_get(self, url):
        if not host_allowed(url, self.settings["allowed_public_host_suffixes"]):
            r = FetchResult(url)
            r.error = ("Refused: public probes allow only https:// URLs on these host suffixes: %s"
                       % ", ".join(self.settings["allowed_public_host_suffixes"]))
            return r
        return http_get(url, self.settings, zone="public")


def _step(kind, zone, url, fetch, ok, reason, extra=None):
    d = {"kind": kind, "zone": zone, "url": _redact(url) if zone == "public" else url,
         "http_status": fetch.status if fetch else None,
         "elapsed_ms": fetch.elapsed_ms if fetch else 0, "ok": ok, "reason": reason,
         "content_type": fetch.content_type if fetch else None}
    if extra:
        d.update(extra)
    return d


def probe_public_schema(ctx, url, entry=None, follow_doc_links=True):
    """Fetch a public schema anonymously. Returns (step, body_text_or_None, filename, analysis)."""
    fetch = ctx.public_get(url)
    if fetch.error or not (200 <= (fetch.status or 0) < 300):
        _, _, reason = interpret_endpoint(fetch, "external")
        return _step("schema", "public", url, fetch, False, reason), None, None, None
    analysis = analyse_schema(fetch)
    if analysis["valid"]:
        return (_step("schema", "public", url, fetch, True, analysis["reason"], {"analysis": analysis}),
                fetch.text(), filename_for(fetch, entry, analysis["format"]), analysis)
    if analysis["format"] == "html" and follow_doc_links:
        links = find_schema_links(fetch.text(), fetch.final_url, ctx.settings["allowed_public_host_suffixes"])
        if not links:
            return (_step("schema", "public", url, fetch, False,
                          "The documentation page loaded (HTTP %d), but it has no schema download link." % fetch.status),
                    None, None, analysis)
        tried = []
        for link in links[:3]:
            sub = ctx.public_get(link)
            if sub.error or not (200 <= (sub.status or 0) < 300):
                tried.append("%s → %s" % (_redact(link), interpret_endpoint(sub, "external")[2]))
                continue
            a2 = analyse_schema(sub)
            if a2["valid"]:
                reason = "%s. Found through a download link on the documentation page." % a2["reason"]
                step = _step("schema", "public", link, sub, True, reason,
                             {"analysis": a2, "doc_page": _redact(url)})
                return step, sub.text(), filename_for(sub, entry, a2["format"]), a2
            tried.append("%s → %s" % (_redact(link), a2["reason"]))
        return (_step("schema", "public", url, fetch, False,
                      "The documentation page loaded, but none of its download links returned a valid schema: " + " | ".join(tried)),
                None, None, analysis)
    return _step("schema", "public", url, fetch, False, analysis["reason"]), None, None, analysis


def probe_local_schema(ctx, path, entry=None):
    fetch = ctx.local_get_raw(path)
    if fetch.error or not (200 <= (fetch.status or 0) < 300):
        _, _, reason = interpret_endpoint(fetch, "local")
        return _step("schema", "private", path, fetch, False, reason), None, None, None
    analysis = analyse_schema(fetch)
    if not analysis["valid"] and analysis["format"] == "xml":
        # Some splunkd handlers default to Atom; retry asking for JSON.
        retry = ctx.local_get(path)
        if not retry.error and 200 <= (retry.status or 0) < 300:
            a2 = analyse_schema(retry)
            if a2["valid"]:
                fetch, analysis = retry, a2
    if analysis["valid"]:
        return (_step("schema", "private", path, fetch, True, analysis["reason"], {"analysis": analysis}),
                fetch.text(), filename_for(fetch, entry, analysis["format"]), analysis)
    return _step("schema", "private", path, fetch, False, analysis["reason"]), None, None, analysis


def diagnose_app(ctx, app):
    """Explain a private failure by checking whether the owning app is installed."""
    f = ctx.local_get("/services/apps/local/%s" % urlparse.quote(app))
    if f.error:
        return None
    if f.status == 404:
        return "App '%s' is not installed on this instance." % app
    if 200 <= f.status < 300:
        try:
            content = json.loads(f.text())["entry"][0]["content"]
            state = "disabled" if str(content.get("disabled")).lower() in ("1", "true") else "enabled"
            return "App '%s' is installed (%s, version %s)." % (app, state, content.get("version", "?"))
        except Exception:  # noqa: BLE001
            return "App '%s' is installed." % app
    if f.status == 403:
        return "Could not check whether app '%s' is installed: your role cannot list apps." % app
    return None


def run_probe(ctx, entry, params, include_schema=True, include_body=True):
    """Probe one catalogue entry. Returns a JSON-able result dict."""
    r = resolve_entry(entry, params)
    out = {"id": entry["id"], "name": entry["name"], "category": entry["category"], "steps": [],
           "status": None, "reason": None, "schema_available": False}
    if entry["category"] in ("internal", "untestable"):
        out["status"] = "skipped"
        out["reason"] = entry.get("note") or "Not testable"
        return out

    # 1) endpoint reachability
    ep = r.get("endpoint")
    ep_ok = None
    if ep:
        if ep["missing"]:
            out["steps"].append({"kind": "endpoint", "zone": ep["type"], "url": ep["resolved"], "ok": False,
                                 "reason": "Set a value for %s before testing" % ", ".join("{%s}" % m for m in ep["missing"])})
            ep_ok = False
        elif ep["type"] == "external":
            f = ctx.public_get(ep["resolved"])
            reachable, ok, reason = interpret_endpoint(f, "external")
            # No credentials are sent to external hosts, so 401/403 are the expected
            # sign that the endpoint exists. 404 (wrong {stack}) and 5xx are failures.
            ep_ok = reachable and (ok or f.status in (401, 403))
            out["steps"].append(_step("endpoint", "public", ep["resolved"], f, ep_ok, reason, {"reachable": reachable}))
        else:
            try:
                f = ctx.local_get(ep["resolved"])
            except ValueError as e:
                out["steps"].append({"kind": "endpoint", "zone": "private", "url": ep["resolved"], "ok": False, "reason": str(e)})
                ep_ok = False
            else:
                reachable, ok, reason = interpret_endpoint(f, "local")
                ep_ok = ok
                if not ok and entry.get("diagnose_app") and not r.get("schema"):
                    diag = diagnose_app(ctx, entry["diagnose_app"])
                    if diag:
                        reason += " " + diag
                out["steps"].append(_step("endpoint", "private", ep["resolved"], f, ok, reason, {"reachable": reachable}))

    # 2) schema retrieval
    sc = r.get("schema")
    schema_ok = None
    if sc and include_schema:
        if sc["missing"]:
            out["steps"].append({"kind": "schema", "zone": "private" if sc["type"] == "local" else "public",
                                 "url": sc["resolved"], "ok": False,
                                 "reason": "Set a value for %s before testing" % ", ".join("{%s}" % m for m in sc["missing"])})
            schema_ok = False
        else:
            if sc["type"] == "public":
                step, body, fname, analysis = probe_public_schema(ctx, sc["resolved"], entry)
            else:
                try:
                    step, body, fname, analysis = probe_local_schema(ctx, sc["resolved"], entry)
                except ValueError as e:
                    step = {"kind": "schema", "zone": "private", "url": sc["resolved"], "ok": False, "reason": str(e)}
                    body = fname = analysis = None
                if not step["ok"] and entry.get("diagnose_app"):
                    diag = diagnose_app(ctx, entry["diagnose_app"])
                    if diag:
                        step["reason"] += " " + diag
            schema_ok = step["ok"]
            out["steps"].append(step)
            if step["ok"]:
                out["schema_available"] = True
                out["schema_meta"] = dict(analysis, filename=fname)
                if include_body:
                    out["schema_body"] = body

    # 3) overall verdict
    if sc and include_schema:
        if schema_ok:
            out["status"] = "success"
            out["reason"] = "Schema retrieved. " + out["steps"][-1]["reason"]
            if ep and ep_ok is False:
                out["reason"] = out["reason"].rstrip(".") + ". Endpoint check: " + out["steps"][0]["reason"]
        else:
            out["status"] = "fail"
            out["reason"] = "Schema not retrieved: " + out["steps"][-1]["reason"]
    elif sc and not include_schema:
        out["status"] = "success" if ep_ok else "fail"
        out["reason"] = out["steps"][0]["reason"] if out["steps"] else ""
    else:
        if ep_ok:
            out["status"] = "no_schema"
            out["reason"] = ("Endpoint reachable. No OpenAPI schema location is published for this service. "
                             + out["steps"][0]["reason"])
        else:
            out["status"] = "fail"
            out["reason"] = out["steps"][0]["reason"] if out["steps"] else "Nothing to probe"
    return out


def run_custom(ctx, mode, target):
    """Ad-hoc probe of a user-supplied public URL or private splunkd path."""
    target = (target or "").strip()
    out = {"id": "custom", "name": "Custom probe", "category": "public" if mode == "public" else "private",
           "steps": [], "schema_available": False}
    if mode == "public":
        step, body, fname, analysis = probe_public_schema(ctx, target, {"name": "custom"})
    elif mode == "private":
        try:
            step, body, fname, analysis = probe_local_schema(ctx, target, {"name": "custom"})
        except ValueError as e:
            out.update(status="fail", reason=str(e))
            return out
    else:
        raise ValueError("mode must be 'public' or 'private'")
    out["steps"].append(step)
    if step["ok"]:
        out.update(status="success", reason="Schema retrieved. " + step["reason"], schema_available=True,
                   schema_meta=dict(analysis, filename=fname), schema_body=body)
    else:
        reachable = step.get("http_status") is not None
        out.update(status="no_schema" if reachable and (step.get("http_status") or 0) < 300 else "fail",
                   reason=step["reason"])
    return out


def guess_stack(host_fqdn):
    """Guess the Splunk Cloud stack name from a hostname such as sh-i-123.acme.splunkcloud.com."""
    if not host_fqdn:
        return ""
    m = re.search(r"(?:^|\.)([a-z0-9\-]+)\.splunkcloud\.com$", host_fqdn.lower())
    return m.group(1) if m else ""
