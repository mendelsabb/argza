#!/usr/bin/env python3
"""MCP contract test: run `argza mcp` in the planted image and talk JSON-RPC to it over stdio."""
import json, subprocess, sys
bin_mount, image = sys.argv[1], sys.argv[2]
msgs = [
    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}},
    {"jsonrpc": "2.0", "method": "notifications/initialized"},
    {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
    {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "summary", "arguments": {}}},
    {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "list_findings", "arguments": {"min_severity": "critical"}}},
    {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "get_finding", "arguments": {"id": "SEC-0001"}}},
    {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "get_finding", "arguments": {"id": "../../etc/shadow"}}},
    {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "list_findings", "arguments": {"cmd": "rm -rf /"}}},
    {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "run_shell", "arguments": {"cmd": "id"}}},
    {"jsonrpc": "2.0", "id": 9, "method": "resources/list"},
]
inp = "\n".join(json.dumps(m) for m in msgs) + "\n"
out = subprocess.run(["docker", "run", "--rm", "-i", "-v", bin_mount, "--entrypoint", "argza", image, "mcp"],
                     input=inp, capture_output=True, text=True, timeout=120).stdout
r = {m["id"]: m for m in map(json.loads, out.strip().splitlines())}
def ok(c, msg):
    if not c: sys.exit("FAIL: " + msg)
ok(r[1]["result"]["protocolVersion"] == "2025-06-18", "version negotiation")
ok(2 not in r or len(r) == 9, "notification must not get a reply")
tools = r[2]["result"]["tools"]
ok(sorted(t["name"] for t in tools) == ["get_changes", "get_finding", "get_timeline", "list_findings", "self_check", "summary"], "exactly the 6 read-only tools")
ok(all(t["annotations"]["readOnlyHint"] and not t["annotations"]["openWorldHint"] for t in tools), "read-only annotations")
s = r[3]["result"]["structuredContent"]
ok(s["read_only"] and s["counts"]["fail"] >= 5, "summary sees the planted problems")
ok(all(f["severity"] == "critical" for f in r[4]["result"]["structuredContent"]["findings"]), "severity filter")
ok(r[5]["result"]["structuredContent"]["results"][0]["status"] == "fail", "get_finding")
ok(r[6]["result"].get("isError"), "path-like id rejected")
ok(r[7]["result"].get("isError"), "unknown argument rejected")
ok(r[8]["result"].get("isError"), "unknown tool rejected")
ok(r[9]["error"]["code"] == -32601, "no other methods")
ok("AKIAIOSFODNN7EXAMPLE" not in out and "hunter2" not in out, "no secrets in MCP output")
print("  ok MCP: 6 read-only tools, inputs validated, unknown tools/args refused, no secrets")
