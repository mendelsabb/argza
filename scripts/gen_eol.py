#!/usr/bin/env python3
"""Regenerate internal/checks/eol_table.go from endoflife.date. Run before each release."""
import datetime, json, urllib.request
M = {'ubuntu': 'ubuntu', 'debian': 'debian', 'rocky': 'rocky-linux', 'almalinux': 'almalinux', 'amzn': 'amazon-linux',
     'alpine': 'alpine-linux', 'centos': 'centos', 'rhel': 'rhel', 'fedora': 'fedora'}
rows = []
for osid, p in M.items():
    for r in json.load(urllib.request.urlopen(f'https://endoflife.date/api/{p}.json', timeout=30)):
        if isinstance(r.get('eol'), str):
            rows.append(f'\t{{"{osid}", "{r["cycle"]}", "{r["eol"]}"}},')
today = datetime.date.today().isoformat()
open('internal/checks/eol_table.go', 'w').write(f'''// Code generated from https://endoflife.date/api/<product>.json on {today}. DO NOT EDIT BY HAND.
// Regenerate with scripts/gen_eol.py before each release. "eol" is the end of free security updates
// (for Ubuntu: end of standard support; Ubuntu Pro/ESM can extend it).

package checks

var eolTable = []struct{{ OS, Cycle, EOL string }}{{
''' + "\n".join(rows) + "\n}\n")
print(len(rows), "rows")
