"""Tests for the OpenAPI Schema Probe backend.

Run:  python3 -m unittest discover -s tests -v
Live internet checks against the real public schemas run only with OASP_LIVE=1.
"""

import json
import os
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "openapi_schema_probe", "bin"))

import openapi_probe_handler as handler  # noqa: E402
from openapi_probe_lib import core  # noqa: E402

TOKEN = "test-session-token"
DMX_SPEC = {"openapi": "3.0.1", "info": {"title": "Data Management", "version": "1"}, "paths": {"/a": {}, "/b": {}}}


class FakeSplunkd(BaseHTTPRequestHandler):
    seen_auth = []

    def log_message(self, *a):
        pass

    def _json(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        FakeSplunkd.seen_auth.append(self.headers.get("Authorization"))
        if self.headers.get("Authorization") != "Splunk " + TOKEN:
            return self._json(401, {"messages": [{"type": "WARN", "text": "call not properly authenticated"}]})
        path = self.path.split("?")[0]
        if path == "/services/server/info":
            return self._json(200, {"entry": [{"content": {"serverName": "sh-i-1", "host_fqdn": "sh-i-1.acme.splunkcloud.com",
                                                           "instance_type": "cloud", "version": "10.2"}}]})
        if path == "/servicesNS/admin/dmx/openapi/v1":
            return self._json(200, DMX_SPEC)
        if path in ("/services/apps/local/dmx_cmp", "/services/apps/local/SA-ITOA"):
            return self._json(404, {"messages": [{"type": "ERROR", "text": "Could not find object id=dmx_cmp"}]})
        if path == "/services/authentication/users":
            return self._json(403, {"messages": [{"type": "ERROR", "text": "Insufficient permissions"}]})
        if path == "/services/collector/health":
            return self._json(400, {"text": "Invalid request"})
        if path == "/services/redirect":
            self.send_response(302)
            self.send_header("Location", "https://evil.example.com/")
            self.end_headers()
            return
        if path.startswith("/services/"):
            return self._json(200, {"entry": []})
        return self._json(404, {"messages": [{"type": "ERROR", "text": "Not Found"}]})


class BackendTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = HTTPServer(("127.0.0.1", 0), FakeSplunkd)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.uri = "http://127.0.0.1:%d" % cls.srv.server_port
        cls.settings = dict(core.DEFAULT_SETTINGS, timeout=5)

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def req(self, **query):
        r = {"query": [[k, v] for k, v in query.items()],
             "session": {"authtoken": TOKEN, "user": "admin"},
             "server": {"rest_uri": self.uri}}
        resp = handler.dispatch(r, self.settings)
        return resp["status"], json.loads(resp["payload"])

    def test_catalogue_has_64_rows_and_categories(self):
        status, body = self.req(action="catalogue", stack="acme")
        self.assertEqual(status, 200)
        self.assertEqual(len(body["entries"]), 64)
        cats = {e["id"]: e["category"] for e in body["entries"]}
        self.assertEqual(cats[1], "public")
        self.assertEqual(cats[4], "private")
        self.assertEqual(cats[52], "internal")
        self.assertEqual(cats[60], "untestable")
        acs = body["entries"][0]
        self.assertEqual(acs["namespace_resolved"], "https://admin.splunk.com/acme/adminconfig/v2")
        dmx = [e for e in body["entries"] if e["id"] == 5][0]
        self.assertEqual(dmx["schema"]["resolved"], "/servicesNS/admin/dmx/openapi/v1")  # session user default

    def test_context_guesses_stack(self):
        _, body = self.req(action="context")
        self.assertEqual(body["guessed_stack"], "acme")
        self.assertTrue(body["is_cloud"])

    def test_private_dmx_schema_success_and_download_body(self):
        _, r = self.req(action="probe", id="4")
        self.assertEqual(r["status"], "success", r)
        self.assertTrue(r["schema_available"])
        self.assertEqual(json.loads(r["schema_body"])["openapi"], "3.0.1")
        self.assertEqual(r["schema_meta"]["paths"], 2)
        self.assertEqual(r["steps"][0]["zone"], "private")

    def test_enterprise_dmx_404_is_explained(self):
        _, r = self.req(action="probe", id="64")
        self.assertEqual(r["status"], "fail")
        self.assertIn("HTTP 404", r["reason"])
        self.assertIn("not installed", r["reason"])

    def test_private_forbidden_reports_capability(self):
        _, r = self.req(action="probe", id="29")
        self.assertEqual(r["status"], "fail")
        self.assertIn("403", r["reason"])
        self.assertIn("Insufficient permissions", r["reason"])

    def test_private_reachable_no_schema(self):
        _, r = self.req(action="probe", id="22")
        self.assertEqual(r["status"], "no_schema")
        _, r = self.req(action="probe", id="25")  # HEC health -> 400 counts as reachable
        self.assertEqual(r["status"], "no_schema")

    def test_internal_rows_not_probed(self):
        FakeSplunkd.seen_auth = []
        _, r = self.req(action="probe", id="57")
        self.assertEqual(r["status"], "skipped")
        self.assertEqual(FakeSplunkd.seen_auth, [])

    def test_bad_session_gives_401_reason(self):
        r = {"query": [["action", "probe"], ["id", "4"]], "session": {"authtoken": "nope", "user": "admin"},
             "server": {"rest_uri": self.uri}}
        body = json.loads(handler.dispatch(r, self.settings)["payload"])
        self.assertEqual(body["status"], "fail")
        self.assertIn("401", body["reason"])

    def test_private_redirect_refused(self):
        ctx = core.Context(self.settings, self.uri, TOKEN)
        f = ctx.local_get("/services/redirect")
        self.assertIsNone(f.status)
        self.assertIn("refused", f.error)

    def test_custom_private_path_validation(self):
        _, r = self.req(action="custom", mode="private", target="/etc/passwd")
        self.assertEqual(r["status"], "fail")
        _, r = self.req(action="custom", mode="private", target="/services/../x")
        self.assertEqual(r["status"], "fail")
        _, r = self.req(action="custom", mode="private", target="/servicesNS/admin/dmx/openapi/v1")
        self.assertEqual(r["status"], "success")

    def test_custom_public_disallowed_host_refused_without_request(self):
        _, r = self.req(action="custom", mode="public", target="https://evil.example.com/openapi.json")
        self.assertEqual(r["status"], "fail")
        self.assertIn("Refused", r["reason"])
        _, r = self.req(action="custom", mode="public", target="http://admin.splunk.com/x")
        self.assertIn("Refused", r["reason"])

    def test_public_never_sends_session_token(self):
        seen = {}
        orig = core.http_get

        def spy(url, settings, headers=None, zone="public"):
            if zone == "public":
                seen[url] = headers
            r = core.FetchResult(url)
            r.error = "offline"
            return r
        core.http_get = spy
        try:
            self.req(action="probe", id="1", stack="acme")
        finally:
            core.http_get = orig
        self.assertTrue(seen)
        for hdrs in seen.values():
            self.assertFalse(hdrs and any(TOKEN in str(v) for v in hdrs.values()))

    def test_itsi_endpoint_failure_is_diagnosed(self):
        _, r = self.req(action="probe", id="53")
        self.assertEqual(r["status"], "fail")
        self.assertIn("'SA-ITOA' is not installed", r["reason"])

    def test_session_user_with_special_chars_accepted(self):
        r = {"query": [["action", "probe"], ["id", "4"], ["user", "a+b@x.com"]],
             "session": {"authtoken": TOKEN, "user": "a+b@x.com"}, "server": {"rest_uri": self.uri}}
        resp = handler.dispatch(r, self.settings)
        self.assertEqual(resp["status"], 200)
        body = json.loads(resp["payload"])
        self.assertIn("/servicesNS/a%2Bb@x.com/dmx/openapi/v1", body["steps"][0]["url"])
        # a different, non-session value is still strictly validated
        r["query"][2] = ["user", "x y"]
        self.assertRaises(ValueError, handler.dispatch, r, self.settings)

    def test_acs_endpoint_404_fails_but_401_passes(self):
        orig = core.http_get

        def fake(status):
            def f(url, settings, headers=None, zone="public"):
                res = core.FetchResult(url)
                if "/status" in url:
                    res.status = status
                else:
                    res.status, res.body = 200, json.dumps(DMX_SPEC).encode()
                    res.headers = {"content-type": "application/json"}
                return res
            return f
        try:
            core.http_get = fake(401)
            _, r = self.req(action="probe", id="11", stack="acme")
            self.assertTrue(r["steps"][0]["ok"])
            self.assertNotIn("Endpoint check", r["reason"])
            core.http_get = fake(404)
            _, r = self.req(action="probe", id="11", stack="typo")
            self.assertFalse(r["steps"][0]["ok"])
            self.assertIn("Check the {stack} value", r["reason"])
        finally:
            core.http_get = orig

    def test_invalid_placeholder_rejected(self):
        resp = handler.ProbeHandler().handle(json.dumps({"query": [["action", "catalogue"], ["stack", "a/../b"]],
                                                         "session": {"user": "u", "authtoken": TOKEN}}))
        self.assertEqual(resp["status"], 400)


class AnalysisTests(unittest.TestCase):
    def fr(self, body, ctype="application/json", url="https://x.splunk.com/a"):
        f = core.FetchResult(url)
        f.status, f.body, f.headers = 200, body.encode(), {"content-type": ctype}
        return f

    def test_json_openapi(self):
        a = core.analyse_schema(self.fr(json.dumps(DMX_SPEC)))
        self.assertTrue(a["valid"])
        self.assertEqual(a["title"], "Data Management")

    def test_yaml_openapi(self):
        a = core.analyse_schema(self.fr("openapi: 3.1.0\ninfo:\n  title: Foo\n  version: '2'\npaths: {}\n", "text/yaml"))
        self.assertTrue(a["valid"])
        self.assertEqual(a["format"], "yaml")
        self.assertEqual(a["title"], "Foo")

    def test_html_and_non_openapi_json(self):
        self.assertFalse(core.analyse_schema(self.fr("<!DOCTYPE html><html></html>", "text/html"))["valid"])
        a = core.analyse_schema(self.fr('{"entry": []}'))
        self.assertFalse(a["valid"])
        self.assertIn("no top-level", a["reason"])

    def test_truncated_body_rejected(self):
        f = self.fr("openapi: 3.0.0\ninfo:\n  title: Big\n", "text/yaml")
        f.truncated = True
        a = core.analyse_schema(f)
        self.assertFalse(a["valid"])
        self.assertIn("max_schema_mb", a["reason"])

    def test_find_heretto_link(self):
        page = ('<a href="/css/openapi-content_default.css?v=1">x</a>'
                '<a href="https://www.splunk.com/en_us/download.html">d</a>'
                '<a href="https://splunk.deploy.heretto.com/v4/obj/1?jwt=abc&amp;response-content-disposition='
                'attachment%3B+filename%3D%22mc_openapi.json%22">dl</a>'
                '<a href="https://attacker.example/openapi.json">bad</a>')
        links = core.find_schema_links(page, "https://help.splunk.com/en/x", core.DEFAULT_SETTINGS["allowed_public_host_suffixes"])
        self.assertEqual(len(links), 1)
        self.assertTrue(links[0].startswith("https://splunk.deploy.heretto.com/"))
        self.assertIn("&response-content-disposition", links[0])
        f = core.FetchResult(links[0])
        self.assertEqual(core.filename_for(f, None, "json"), "mc_openapi.json")

    def test_guess_stack(self):
        self.assertEqual(core.guess_stack("sh-i-0abc.acme-prod.splunkcloud.com"), "acme-prod")
        self.assertEqual(core.guess_stack("splunk.local"), "")


@unittest.skipUnless(os.environ.get("OASP_LIVE") == "1", "set OASP_LIVE=1 to hit the real public schema URLs")
class LivePublicTests(unittest.TestCase):
    def setUp(self):
        self.ctx = core.Context(dict(core.DEFAULT_SETTINGS))
        self.cat = core.load_catalogue()

    def _probe(self, i):
        return core.run_probe(self.ctx, core.entry_by_id(self.cat, i), {"stack": "example-stack"})

    def test_acs(self):
        r = self._probe(1)
        self.assertEqual(r["status"], "success", r["reason"])
        self.assertEqual(r["schema_meta"]["title"], "Splunk Cloud Admin API")

    def test_config_management_via_doc_page(self):
        r = self._probe(2)
        self.assertEqual(r["status"], "success", r["reason"])
        self.assertEqual(r["schema_meta"]["filename"], "configmgmt_openapi.json")

    def test_mission_control_via_doc_page(self):
        r = self._probe(3)
        self.assertEqual(r["status"], "success", r["reason"])
        self.assertEqual(r["schema_meta"]["filename"], "mc_openapi.json")


if __name__ == "__main__":
    unittest.main()
