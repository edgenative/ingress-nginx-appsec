# ingress-nginx-appsec

Move an ingress-nginx ModSecurity setup to the CrowdSec AppSec (WAF) component, keeping the
same OWASP CRS version and your own exclusion rules. Then prove that the same requests are
allowed and blocked before you switch.

The community ingress-nginx controller was retired in March 2026, with no releases or security
fixes after v1.15.1. Its replacements (Traefik, Envoy Gateway and others) don't run ModSecurity.
CrowdSec AppSec runs the same SecLang rules on Coraza and plugs into Traefik, nginx, HAProxy and
Envoy through bouncers.

## What it does

- **`convert.py`** reads the controller ConfigMap (`modsecurity-snippet`, `block-user-agents`) and
  writes two files:
  - an AppSec rule holding your SecLang, with the user-agent blocklist added as one more SecRule;
  - an AppSec config that runs it in-band, before CRS.

  Use `--detect-only` for a soak: matches raise CrowdSec alerts, but nothing is blocked.
- **`crs_rule.py` + `fetch_crs.sh`** pin a CRS release (checksum-verified, fetched at build time)
  and load its files in the same order ingress-nginx did.
- **`harness.py`** replays test requests against the AppSec HTTP endpoint and compares verdicts.
  Write two cases per exclusion:
  1. the real false-positive request, expecting `allow`;
  2. the same payload somewhere else, expecting `block`.

  The first proves the exclusion ported; the second proves it stayed narrow.

```sh
kubectl -n ingress-nginx get cm ingress-nginx-controller -o json > cm.json
./convert.py --configmap-json cm.json --name local/ingress > appsec.yaml   # split into rule + config
./crs_rule.py 4.22.0 > crs-4.22.0.yaml
./fetch_crs.sh 4.22.0 <sha256> /var/lib/crowdsec/data
./harness.py cases.json http://127.0.0.1:7422/ "$APPSEC_BOUNCER_KEY"
python3 test_convert.py
```

`examples/` holds a snippet, the generated output, and cases that pass 8/8 against CrowdSec
v1.8.1 with CRS 4.22.0.

CI (`.github/workflows/ci.yml`) runs the self-test and regenerates `examples/output.yaml`, failing
on any diff. It also checks that `crs_rule.py` renders and `fetch_crs.sh` parses. The end-to-end
replay (`harness.py` against a running CrowdSec AppSec) needs a CrowdSec container and the CRS
release, so run it by hand before a release.

## Things we learned the hard way

- **CrowdSec's hub CRS is 4.0.0.** ingress-nginx v1.15.1 ships CRS 4.22.0 (`crs-setup.conf` is
  the same line for line). Pin your own CRS rather than using `crowdsecurity/appsec-crs`, or
  detections will differ.
- **The hub's `crowdsecurity/crs` config is out-of-band.** It alerts but never blocks. To replace
  ModSecurity you need an in-band config, which is what `convert.py` writes.
- **Your exclusions must load before CRS.** List your rule first under `inband_rules`. Their
  phase-1 `ctl:` actions have to run before the CRS rules they disable.
- **`@pmFromFile` resolves against the CrowdSec data directory root,** not the `.conf` file's
  directory. Copy `rules/*.data` to the top of the data dir (`fetch_crs.sh` does this), or startup
  fails with `readfile /scanners-user-agents.data`.
- **A rule needs a non-empty `msg` to raise a CrowdSec alert.** `convert.py` adds one to deny
  rules that lack it.
- **Engine and audit directives are dropped.** CRS turns the engine and body access on itself:
  - Body size limits become the bouncer's setting (for example the Traefik plugin's max body size).
  - The JSON audit log is replaced by CrowdSec alerts.
- **The deny status changes.** AppSec answers "ban", so the bouncer's status (usually 403)
  replaces a rule's own `status:404`.
- **Debug a surprise block with `log_level: debug` in the AppSec config.** Then grep for
  `Rule matched`. A test payload that trips a *different* CRS rule looks exactly like a broken
  exclusion. Use the request that caused the false positive, not a made-up one.
- **Docker image quirks:**
  - `crowdsecurity/crowdsec` refuses to start without a volume on `/var/lib/crowdsec/data`, unless
    `CROWDSEC_BYPASS_DB_VOLUME_CHECK=true` is set.
  - Its entrypoint copies files into `/etc/crowdsec/acquis.d`, so mount individual files there,
    not a read-only directory.

## Limits

- **Only controller-wide WAF settings are read.** Per-Ingress `modsecurity-snippet` annotations
  need the same treatment, done by hand for now.
- **Coraza is not ModSecurity.** It passes the CRS v4 test suite, but run your own cases and a
  detect-only soak before enforcing.
- **Response-body rules don't apply in-band.** AppSec sees the request only. The `RESPONSE-*` CRS
  files are loaded for parity, but ingress-nginx defaults to `SecResponseBodyAccess Off` anyway.

## License

Apache-2.0, see `LICENSE`. CRS is fetched at build time and keeps its own Apache-2.0 licence.
