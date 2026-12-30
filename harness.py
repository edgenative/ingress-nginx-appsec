#!/usr/bin/env python3
# Copyright 2026 Lee Hetherington <lee@edgenative.net>
# SPDX-License-Identifier: Apache-2.0
"""Replay test requests through a CrowdSec AppSec endpoint and check verdicts.

Usage: harness.py CASES.json http://127.0.0.1:7422/ APPSEC_API_KEY

Each case: name, host, uri, expect ("allow" | "block"), and optionally method,
headers, body, ua, ip. Write one passing and one still-blocked case per
exclusion: the first proves it ported, the second that it stayed narrow.
Exit 1 on any mismatch.
"""
import json, sys, urllib.request, urllib.error

def verdict(url, key, c):
    h = {"X-Crowdsec-Appsec-Ip": c.get("ip", "198.51.100.7"),
         "X-Crowdsec-Appsec-Uri": c["uri"], "X-Crowdsec-Appsec-Host": c["host"],
         "X-Crowdsec-Appsec-Verb": c.get("method", "GET"), "X-Crowdsec-Appsec-Api-Key": key,
         "X-Crowdsec-Appsec-User-Agent": c.get("ua", "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0"),
         "User-Agent": c.get("ua", "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0"),
         "Accept": "*/*", **c.get("headers", {})}
    body = c.get("body")
    req = urllib.request.Request(url, data=body.encode() if body else None, headers=h,
                                 method="POST" if body else "GET")
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return "allow", r.status
    except urllib.error.HTTPError as e:
        return ("block" if e.code == 403 else f"http{e.code}"), e.code
    except OSError as e:  # listener not up, reset, timeout
        return f"error:{type(e).__name__}", 0

def main(cases_file, url, key):
    cases = json.load(open(cases_file))
    bad = 0
    for c in cases:
        got, code = verdict(url, key, c)
        ok = got == c["expect"]
        bad += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {c['expect']:5} got {got:5} {c['name']}")
    print(f"\n{len(cases) - bad}/{len(cases)} match")
    return 1 if bad else 0

if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:4]))
