#!/usr/bin/env python3
"""Real stdio MCP sample with GhidraMCP-style lazy catalog:
tools/list exposes only static tools incl. search_tools; full catalog
(230 names) discoverable via search_tools. Authorized sample only."""
import json, sys
CATALOG=[{"name":f"tool_{i:03d}","description":f"catalog tool {i}","group":"listing" if i<79 else "extra"} for i in range(222)]
CATALOG += [{"name":n,"description":n} for n in ["search_tools","list_tool_groups","load_tool_group","check_tools","list_instances","connect_instance","unload_tool_group","import_file"]]
STATIC=[c for c in CATALOG if c["name"] in ("search_tools","list_tool_groups","load_tool_group","check_tools","list_instances","connect_instance","unload_tool_group","import_file")]
STATIC += CATALOG[:79]
for line in sys.stdin:
    line=line.strip()
    if not line: continue
    req=json.loads(line); mid=req.get("id"); method=req.get("method","")
    if method=="initialize":
        resp={"jsonrpc":"2.0","id":mid,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{"listChanged":True}},"serverInfo":{"name":"lazy-sample","version":"7.3.0-sample"}}}
    elif method=="tools/list":
        resp={"jsonrpc":"2.0","id":mid,"result":{"tools":[{"name":t["name"],"description":t["description"],"inputSchema":{"type":"object"}} for t in STATIC]}}
    elif method=="tools/call" and req["params"]["name"]=="search_tools":
        q=(req["params"].get("arguments") or {}).get("query","")
        hits=[c for c in CATALOG if q.lower() in c["name"].lower()] or CATALOG
        resp={"jsonrpc":"2.0","id":mid,"result":{"content":[{"type":"text","text":json.dumps(hits)}],"isError":False}}
    elif mid is None:
        continue
    else:
        resp={"jsonrpc":"2.0","id":mid,"error":{"code":-32601,"message":"method not found"}}
    print(json.dumps(resp), flush=True)
