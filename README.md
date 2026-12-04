# OpenAPI Schema Probe: a Splunk app

The app tests whether each Splunk Cloud REST API in the catalogue can be reached, and tries to retrieve its OpenAPI schema. The catalogue has 64 rows and is dated 4 December 2026.

For each row, the app shows **SUCCESS / FAIL / REACHABLE · NO SCHEMA / NOT TESTED** with the reason. A **Schema** button downloads the retrieved JSON or YAML.

## Public and private APIs are handled differently

| Zone | Rows | How the probe runs |
|---|---|---|
| **PUBLIC** (green) | ACS and ACS-backed rows (1, 11–17), Configuration Management (2), Mission Control Automation (3) | Fetched **anonymously** from the internet. No Splunk credential is ever attached. Requests go only to `https` hosts on the allow list (`splunk.com`, `splunkcloud.com`, `splunk.deploy.heretto.com`), and each redirect hop is checked again. Rows 2 and 3 point to help.splunk.com documentation pages. The app reads the page, finds the signed download link (`configmgmt_openapi.json`, `mc_openapi.json`) and fetches it. For ACS, the app also checks `https://admin.splunk.com/{stack}/adminconfig/v2/status`. No ACS token is sent, so a 401 is the expected sign that the endpoint is reachable. |
| **PRIVATE** (purple) | DMX family (4–10, 64), classic splunkd namespaces (18–38, 40–42), ITSI (53) | Called on **this instance's own splunkd** (`server.rest_uri`) with **the logged-in user's session**, so results reflect that user's capabilities. The token never leaves the instance: no proxy is used, redirects are refused, and only `/services…` and `/servicesNS…` paths are allowed. Where the schema location is known (DMX), the app downloads it. Where it is *Unverified*, the app tests reachability only. When DMX fails, the app checks whether the `dmx` / `dmx_cmp` / `SA-ITOA` app is installed. |
| **N/A** (grey) | Service-specific and app-defined rows (39, 43–51, 54–56, 60–63) | Not probed, because no concrete path is published. Use the **Custom probe**. |
| **INTERNAL** (dark grey) | 52, 57–59 | Intentionally not probed. These are private and internal contracts. |

The reasons are specific: 401 means the session or token was rejected; 403 means your role lacks a capability (the splunkd message is quoted); 404 means the path or app is missing; DNS, TLS, timeout or egress errors are named; and the app says when an HTML page, Atom feed or non-OpenAPI JSON came back instead of a schema.

Rows that share a schema download it once per **Test all** run. That covers the 9 ACS rows and the 7 DMX rows.

The **Custom probe** panel lets you try any public https URL on the allow list, or any local `/services…` path. **Export results** saves all results as JSON.

## Install

A ready-built package is committed at [`dist/openapi_schema_probe-1.0.2.spl`](dist/openapi_schema_probe-1.0.2.spl). To rebuild it from source:

```bash
./package.sh                      # -> dist/openapi_schema_probe-1.0.2.spl (and .tar.gz)
```

* **Splunk Cloud:** upload the package as a private app (*Apps → Manage apps → Upload app*, or `acs apps install private`). It goes through AppInspect vetting.
* **Splunk Enterprise:** *Apps → Install app from file*, or extract it into `$SPLUNK_HOME/etc/apps/` and restart.

Open **OpenAPI Schema Probe** from the app bar. The dashboard and the REST endpoint (`/services/openapi_probe`) are restricted to `admin` and `sc_admin` through the `list_openapi_probe` capability. To give other roles access, grant them that capability and give them read access to the `schema_probe` view (its default permissions in `metadata/default.meta` list only `admin` and `sc_admin`).

## Configuration: `local/openapi_probe.conf`

```ini
[settings]
timeout = 20
max_schema_mb = 25
# Used for PUBLIC fetches only.
https_proxy =
allowed_public_host_suffixes = splunk.com, splunkcloud.com, splunk.deploy.heretto.com
# Loopback call to the instance's own splunkd.
verify_local_tls = false
```

Splunk .conf files do not support comments at the end of a line. Put each comment on its own line, as shown above.

**Splunk Cloud egress:** public probes make outbound HTTPS requests from the search head. If public rows fail with *Timed out* or *No network route*, the stack's outbound access is blocked. Public probes then cannot run from that stack, but private probes still work.

## Layout

```
openapi_schema_probe/
  bin/openapi_probe_handler.py       persistent REST handler (/services/openapi_probe)
  bin/openapi_probe_lib/core.py      probing, schema detection, link discovery, zone guards
  bin/openapi_probe_lib/catalogue.json   the 64 catalogue rows
  appserver/static/probe.{js,css}    dashboard UI
  default/data/ui/views/schema_probe.xml
tests/test_probe.py                  fake-splunkd tests; OASP_LIVE=1 also hits real public URLs
```

## Tests

```bash
python3 -m unittest discover -s tests -v            # offline
OASP_LIVE=1 python3 -m unittest discover -s tests   # also fetch ACS / Config Mgmt / Mission Control schemas
```
