[settings]
timeout = <number>
* Timeout for each HTTP request, in seconds. Default: 20
max_schema_mb = <number>
* Largest schema the app downloads, in MB. Default: 25
https_proxy = <string>
* Optional proxy URL used only for public fetches.
allowed_public_host_suffixes = <comma-separated list>
* Host suffixes that public (anonymous) fetches may reach over https.
verify_local_tls = <boolean>
* Verify the TLS certificate of this instance's own splunkd. Default: false
