#!/usr/bin/env python3
# Copyright 2026 Lee Hetherington <lee@edgenative.net>
# SPDX-License-Identifier: Apache-2.0
"""Emit an appsec-rule that loads a pinned OWASP CRS in ingress-nginx's order.

Usage: crs_rule.py 4.22.0 > appsec-rules/crs-4.22.0.yaml
The CRS files must sit in CrowdSec's data dir under crs-<version>/, and every
rules/*.data file must ALSO be at the top of the data dir: CrowdSec resolves
@pmFromFile against the data dir root, not the .conf file's directory.
"""
import json, sys

# ingress-nginx v1.15.1 nginx-modsecurity.conf, in order.
FILES = ["crs-setup.conf"] + [f"rules/{f}.conf" for f in (
    "REQUEST-900-EXCLUSION-RULES-BEFORE-CRS", "REQUEST-901-INITIALIZATION",
    "REQUEST-905-COMMON-EXCEPTIONS", "REQUEST-911-METHOD-ENFORCEMENT",
    "REQUEST-913-SCANNER-DETECTION", "REQUEST-920-PROTOCOL-ENFORCEMENT",
    "REQUEST-921-PROTOCOL-ATTACK", "REQUEST-922-MULTIPART-ATTACK",
    "REQUEST-930-APPLICATION-ATTACK-LFI", "REQUEST-931-APPLICATION-ATTACK-RFI",
    "REQUEST-932-APPLICATION-ATTACK-RCE", "REQUEST-933-APPLICATION-ATTACK-PHP",
    "REQUEST-934-APPLICATION-ATTACK-GENERIC", "REQUEST-941-APPLICATION-ATTACK-XSS",
    "REQUEST-942-APPLICATION-ATTACK-SQLI", "REQUEST-943-APPLICATION-ATTACK-SESSION-FIXATION",
    "REQUEST-944-APPLICATION-ATTACK-JAVA", "REQUEST-949-BLOCKING-EVALUATION",
    "RESPONSE-950-DATA-LEAKAGES", "RESPONSE-951-DATA-LEAKAGES-SQL",
    "RESPONSE-952-DATA-LEAKAGES-JAVA", "RESPONSE-953-DATA-LEAKAGES-PHP",
    "RESPONSE-954-DATA-LEAKAGES-IIS", "RESPONSE-955-WEB-SHELLS",
    "RESPONSE-959-BLOCKING-EVALUATION", "RESPONSE-980-CORRELATION",
    "RESPONSE-999-EXCLUSION-RULES-AFTER-CRS")]

# Engine on + body processors by Content-Type, as CrowdSec's own CRS rule does.
PRE = ["SecRuleEngine On", "SecRequestBodyAccess On"] + [
    f'SecRule REQUEST_HEADERS:Content-Type "@rx ^{ct}" "id:{i},phase:1,pass,nolog,noauditlog,ctl:requestBodyProcessor={p}"'
    for i, (ct, p) in enumerate([("application/x-www-form-urlencoded", "URLENCODED"),
                                 ("multipart/form-data", "MULTIPART"), ("application/xml", "XML"),
                                 ("application/json", "JSON"), ("text/xml", "XML")], start=300)]

v = sys.argv[1]
print("\n".join([f"name: local/crs-{v}",
                 f'description: "OWASP CRS {v}, same files and order as ingress-nginx"',
                 "seclang_rules:"] + [f"  - {json.dumps(p)}" for p in PRE] +
                ["seclang_files_rules:"] + [f"  - crs-{v}/{f}" for f in FILES]))
