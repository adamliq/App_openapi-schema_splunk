"""Persistent REST handler: /services/openapi_probe

GET actions (query parameter ``action``):
  context    - current user, instance info, guessed stack, app settings
  catalogue  - the catalogue, resolved with the supplied placeholder values
  probe      - probe one entry: id=<n>&stack=&user=&owner=&app=[&schema=0]
  custom     - ad-hoc probe: mode=public&target=<https url> | mode=private&target=</services/...>
"""

import configparser
import json
import logging
import os
import sys
from logging.handlers import RotatingFileHandler

BIN = os.path.dirname(os.path.abspath(__file__))
if BIN not in sys.path:
    sys.path.insert(0, BIN)

from openapi_probe_lib import core  # noqa: E402

try:
    from splunk.persistconn.application import PersistentServerConnectionApplication
except ImportError:  # running outside Splunk (unit tests)
    class PersistentServerConnectionApplication(object):
        def __init__(self):
            pass

APP_NAME = "openapi_schema_probe"


def _logger():
    log = logging.getLogger("openapi_probe")
    if not log.handlers:
        home = os.environ.get("SPLUNK_HOME")
        if home:
            path = os.path.join(home, "var", "log", "splunk", "openapi_probe.log")
            h = RotatingFileHandler(path, maxBytes=5 * 1024 * 1024, backupCount=2)
        else:
            h = logging.StreamHandler(sys.stderr)
        h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
        log.addHandler(h)
        log.setLevel(logging.INFO)
    return log


LOG = _logger()


def load_settings():
    settings = dict(core.DEFAULT_SETTINGS)
    app_dir = os.path.dirname(BIN)
    cp = configparser.ConfigParser(interpolation=None)
    cp.read([os.path.join(app_dir, "default", "openapi_probe.conf"),
             os.path.join(app_dir, "local", "openapi_probe.conf")])
    if cp.has_section("settings"):
        s = cp["settings"]
        settings["timeout"] = s.getfloat("timeout", fallback=settings["timeout"])
        settings["max_bytes"] = int(s.getfloat("max_schema_mb", fallback=25) * 1024 * 1024)
        settings["https_proxy"] = s.get("https_proxy", fallback="").strip()
        hosts = s.get("allowed_public_host_suffixes", fallback="")
        if hosts.strip():
            settings["allowed_public_host_suffixes"] = [h.strip().lower() for h in hosts.split(",") if h.strip()]
        settings["verify_local_tls"] = s.getboolean("verify_local_tls", fallback=False)
    return settings


def _query(req):
    q = req.get("query") or []
    if isinstance(q, dict):
        return q
    return {k: v for k, v in q}


def _resp(status, payload):
    return {"status": status, "payload": json.dumps(payload),
            "headers": {"Content-Type": "application/json", "Cache-Control": "no-store"}}


def dispatch(req, settings=None):
    settings = settings or load_settings()
    q = _query(req)
    session = req.get("session") or {}
    server = req.get("server") or {}
    user = session.get("user") or ""
    ctx = core.Context(settings, splunkd_uri=server.get("rest_uri"), session_key=session.get("authtoken"))
    action = q.get("action", "context")

    raw = {k: q.get(k, "") for k in core.PLACEHOLDERS}
    # The UI pre-fills {user} with the session user, whose name may contain characters
    # (e.g. '+', spaces) the strict check rejects. It comes from splunkd and is
    # URL-quoted on substitution, so take it as is instead of failing every request.
    if user and (raw.get("user") or "").strip() == user:
        raw["user"] = ""
    params = core.validate_params(raw)
    params.setdefault("user", user)
    params.setdefault("owner", "nobody")
    params.setdefault("app", "search")

    if action == "context":
        info = {}
        f = ctx.local_get("/services/server/info")
        if f.status == 200:
            try:
                c = json.loads(f.text())["entry"][0]["content"]
                info = {k: c.get(k) for k in ("serverName", "host_fqdn", "version", "instance_type", "product_type")}
            except Exception:  # noqa: BLE001
                pass
        return _resp(200, {
            "user": user,
            "server": info,
            "guessed_stack": core.guess_stack(info.get("host_fqdn") or info.get("serverName") or ""),
            "is_cloud": str(info.get("instance_type", "")).lower() == "cloud",
            "allowed_public_host_suffixes": settings["allowed_public_host_suffixes"],
            "proxy_configured": bool(settings.get("https_proxy")),
        })

    catalogue = core.load_catalogue()
    if action == "catalogue":
        return _resp(200, {"as_of": catalogue.get("as_of"),
                           "entries": [core.resolve_entry(e, params) for e in catalogue["entries"]]})

    if action == "probe":
        entry = core.entry_by_id(catalogue, q.get("id"))
        if not entry:
            return _resp(404, {"error": "Unknown catalogue id"})
        include_schema = q.get("schema", "1") != "0"
        result = core.run_probe(ctx, entry, params, include_schema=include_schema)
        LOG.info("probe user=%s id=%s status=%s", user, entry["id"], result["status"])
        return _resp(200, result)

    if action == "custom":
        result = core.run_custom(ctx, q.get("mode"), q.get("target"))
        LOG.info("custom user=%s mode=%s status=%s", user, q.get("mode"), result["status"])
        return _resp(200, result)

    return _resp(400, {"error": "Unknown action"})


class ProbeHandler(PersistentServerConnectionApplication):
    def __init__(self, command_line=None, command_arg=None):
        PersistentServerConnectionApplication.__init__(self)

    def handle(self, in_string):
        try:
            req = json.loads(in_string)
            return dispatch(req)
        except ValueError as e:
            return _resp(400, {"error": str(e)})
        except Exception as e:  # noqa: BLE001
            LOG.exception("openapi_probe failure")
            return _resp(500, {"error": "Internal error: %s" % e})
