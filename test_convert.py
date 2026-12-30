# Copyright 2026 Lee Hetherington <lee@edgenative.net>
# SPDX-License-Identifier: Apache-2.0
"""Self-check for convert.py: python3 test_convert.py"""
import convert

d = convert.directives('SecRuleEngine On\n# c\nSecRule A "x" \\\n    "id:1,phase:1,pass,chain"\n    SecRule B "y" "deny"\n')
assert d == ['SecRuleEngine On', 'SecRule A "x" "id:1,phase:1,pass,chain"', 'SecRule B "y" "deny"'], d
assert convert.DROP.match("SecAuditLog /dev/stdout") and convert.DROP.match("SecRuleEngine On")
assert not convert.DROP.match('SecRule REQUEST_URI "@rx x" "id:5,deny"')
r = convert.ua_rule("~*GPTBot, ~*CCBot", 10900)
assert '@rx (?i)(?:GPTBot|CCBot)' in r and "id:10900" in r and "deny" in r, r
assert convert.ua_rule("", 1) is None
assert "msg:'ported rule 7'" in convert.ensure_msg('SecRule X "y" "id:7,phase:1,deny,status:404"')
assert convert.ensure_msg('SecRule X "y" "id:8,phase:1,pass,nolog"').endswith('nolog"')  # pass rules untouched
print("ok")
