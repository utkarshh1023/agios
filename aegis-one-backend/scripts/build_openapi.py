"""Brings contracts/openapi.yaml up to date: python scripts/build_openapi.py [--check]

The part for accounts, organizations and audit is written by hand. Everything else is generated from the Java
controllers (paths, permissions, inputs and their limits) and from aegis-one-frontend/src/lib/types.ts (answers), and is
marked x-generated. A Java test compares the file with the endpoints that the running service really has.
"""
import json
import pathlib
import re
import subprocess
import sys

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
JAVA, FILE = ROOT / "backend/src/main/java/com/aegisone", ROOT / "contracts/openapi.yaml"
TAGS = {"assets": "Assets", "vulnerabilities": "Vulnerabilities", "threatmonitoring": "Threat monitoring", "incidents": "Incidents", "cloudsecurity": "Cloud", "attackgraph": "Attack paths", "aianalyst": "AI analyst",
        "compliance": "Compliance", "reports": "Reports", "dashboard": "Dashboard", "notifications": "Notifications", "search": "Search", "platform": "Service"}
# What an endpoint answers: a type from types.ts, "[X]" for a list, "Page X" for one page of a list.
ANSWERS = {
    "GET /assets": "Page Asset", "POST /assets": "Asset", "GET /assets/{id}": "AssetDetail", "PATCH /assets/{id}": "Asset", "POST /assets/{id}/links": "AssetDetail", "GET /scan-authorizations": "[Authorization]", "POST /scan-authorizations": "Authorization", "POST /scan-authorizations/{id}/verify": "Authorization", "GET /scan-quiet-hours": "QuietHours", "PUT /scan-quiet-hours": "QuietHours",
    "GET /vulnerabilities": "Page Finding", "GET /vulnerabilities/summary": "FindingSummary", "GET /vulnerabilities/{id}": "FindingDetail", "PATCH /vulnerabilities/{id}": "FindingDetail",
    "GET /alerts": "Page Alert", "GET /alerts/{id}": "AlertDetail", "PATCH /alerts/{id}": "AlertDetail", "GET /events": "Page LogEvent", "GET /detection-rules": "[DetectionRule]", "PATCH /detection-rules/{code}": "DetectionRule", "GET /detection-suppressions": "[Suppression]",
    "POST /detection-rules/{code}/suppressions": "Suppression", "GET /models": "[Model]", "GET /log-sources": "[LogSource]", "GET /incidents": "Page Incident", "POST /incidents": "IncidentDetail", "GET /cloud/accounts": "[CloudAccount]", "POST /cloud/accounts": "CloudAccount",
    "GET /cloud/checks": "[CloudCheck]", "GET /cloud/findings": "Page CloudFinding", "PATCH /cloud/findings/{id}": "CloudFinding", "GET /cloud/resources": "Page CloudResource", "GET /attack-graph": "Graph", "GET /attack-paths": "PathReport", "POST /ai/chat": "Conversation", "GET /ai/conversations": "[Conversation]",
    "GET /ai/usage": "AiUsage", "GET /compliance/frameworks": "[Framework]", "GET /compliance/controls": "[Control]", "PUT /compliance/controls/{id}/review": "Control", "POST /compliance/controls/{id}/evidence": "Control", "GET /reports": "Page Report", "POST /reports": "Report", "GET /reports/{id}/content": "ReportBody",
    "GET /dashboard/overview": "Overview", "GET /dashboard/security-score": "Score", "PUT /dashboard/security-score/weights": "Score", "GET /dashboard/threat-trends": "[TrendPoint]", "GET /notifications": "[Notice]", "GET /search": "[SearchHit]",
}
WORDS = {"q": "Search text.", "sort": "Order of the list.", "limit": None, "cursor": None}


def snake(name: str) -> str:
    return re.sub(r"(?<!^)(?=[A-Z])", "_", name).lower()


def split(text: str) -> list[str]:
    parts, depth, quoted, now = [], 0, False, ""
    for i, c in enumerate(text):
        if c == '"' and text[i - 1] != "\\":
            quoted = not quoted
        if not quoted:
            depth += c in "(<" and 1 or (c in ")>" and -1 or 0)
            if c == "," and depth == 0:
                parts.append(now)
                now = ""
                continue
        now += c
    return [p.strip() for p in [*parts, now] if p.strip()]


def constants(source: str) -> dict[str, str]:
    return dict(re.findall(r'String (\w+) = "([^"]*)";', source))


def schema(java: str, records: dict[str, str], known: dict[str, str]) -> dict:
    """A field such as '@Size(max = 200) String title' as JSON Schema."""
    notes, kind = "".join(re.findall(r"@\w+(?:\((?:[^()\"]|\"[^\"]*\")*\))?", java)), re.sub(r"@\w+(?:\((?:[^()\"]|\"[^\"]*\")*\))?\s*", "", java).strip()
    kind = kind.rsplit(" ", 1)[0].strip() if " " in kind else kind
    simple = {"String": {"type": "string"}, "UUID": {"type": "string", "format": "uuid"}, "Integer": {"type": "integer"}, "int": {"type": "integer"}, "Boolean": {"type": "boolean"}, "boolean": {"type": "boolean"}, "Object": {}}
    if m := re.fullmatch(r"List<(.*)>", kind):
        out = {"type": "array", "items": schema(m[1] + " x", records, known)}
        if s := re.search(r"@Size\((?:min = (\d+), )?max = ([\w.]+)\)", notes.split("List")[0]):
            out["maxItems"] = int(s[2]) if s[2].isdigit() else 5000
        return out
    if m := re.fullmatch(r"Map<String, (\w+)>", kind):
        return {"type": "object", "additionalProperties": simple[m[1]]}
    if kind in records:
        return record(records[kind], records, known)
    out = dict(simple[kind])
    if p := re.search(r"@Pattern\(regexp = (\"[^\"]*\"|\w+)\)", notes):
        pattern = p[1].strip('"') if p[1].startswith('"') else known[p[1]]
        out |= {"enum": pattern.split("|")} if re.fullmatch(r"[A-Za-z0-9_]+(\|[A-Za-z0-9_]+)+", pattern) else {"pattern": pattern.replace("\\\\", "\\")}
    if s := re.search(r"@Size\([^)]*max = (\d+)", notes):
        out["maxLength"] = int(s[1])
    if "@NotBlank" in notes:
        out["minLength"] = 1
    for java_name, name in (("Min", "minimum"), ("Max", "maximum")):
        if s := re.search(rf"@{java_name}\((\d+)\)", notes):
            out[name] = int(s[1])
    return out


def record(fields: str, records: dict[str, str], known: dict[str, str]) -> dict:
    properties, required = {}, []
    for f in split(fields):
        name = snake(f.split()[-1])
        properties[name] = schema(f, records, known)
        if "@Not" in f.split("List<")[0]:
            required.append(name)
    return {"type": "object", "additionalProperties": False, **({"required": required} if required else {}), "properties": properties}


def answer(kind: str | None) -> dict:
    if kind is None:
        return {"type": "object"}
    ref = {"$ref": f"#/components/schemas/{kind.strip('[]').removeprefix('Page ')}"}
    if kind.startswith("["):
        return {"type": "array", "items": ref}
    return {"type": "object", "required": ["items", "next_cursor", "total"], "properties": {"items": {"type": "array", "items": ref}, "next_cursor": {"type": ["string", "null"]}, "total": {"type": "integer"}}} if kind.startswith("Page ") else ref


def endpoints():
    for path in sorted(JAVA.rglob("*Controller.java")):
        package = path.parent.name
        if package not in TAGS:
            continue  # described by hand
        source = path.read_text()
        known, records = constants(source), {}
        for m in re.finditer(r"\n    record (\w+)\((.*?)\) \{\}", source, re.S):
            records[m[1]] = m[2]
        head = source[:source.index("class " + path.stem)]
        base = (re.findall(r'@RequestMapping\("([^"]*)"\)', head) or [""])[0]
        shared = (re.findall(r"hasAuthority\('([^']+)'\)", head) or [None])[0]
        for m in re.finditer(r'@(Get|Post|Put|Patch|Delete)Mapping(?:\("([^"]*)"\))?((?:\s*@[^\n]+)*)\s*\n\s*(?:public )?([\w<>\[\], .?]+?) (\w+)\((.*?)\)(?: throws \w+)? \{', source, re.S):
            verb, sub, notes, _, name, arguments = m.groups()
            full = (base + (sub or "")).removeprefix("/api/v1")
            yield package, verb.upper(), full, (re.findall(r"hasAuthority\('([^']+)'\)", notes) or [shared])[0], (re.findall(r"HttpStatus\.(\w+)", notes) or ["OK"])[0], name, split(arguments), records, known


def build(document: dict) -> dict:
    kept = {p: {m: o for m, o in item.items() if not (isinstance(o, dict) and o.get("x-generated"))} for p, item in document["paths"].items()}
    document["paths"] = {p: i for p, i in kept.items() if i}
    names = {o["operationId"] for i in document["paths"].values() for o in i.values() if isinstance(o, dict) and "operationId" in o}
    for package, verb, path, permission, status, name, arguments, records, known in endpoints():
        code = {"OK": "200", "CREATED": "201", "ACCEPTED": "202", "NO_CONTENT": "204"}[status]
        unique = name if name not in names else name + "".join(w.capitalize() for w in re.findall(r"\w+", path))
        names.add(unique)
        o = {"operationId": unique, "summary": re.sub(r"(?<!^)(?=[A-Z])", " ", unique).capitalize(), "tags": [TAGS[package]], "x-generated": True}
        if permission:
            o["x-permission"] = permission
        open_ = path.startswith(("/ingest", "/health"))
        if open_:
            o["security"] = [{"source": []}] if "ingest" in path else []
        parameters = []
        for a in arguments:
            java = a.split()[-1]
            if "@PathVariable" in a:
                parameters.append({"name": java, "in": "path", "required": True, "schema": schema(a.replace("@PathVariable ", ""), records, known)})
            elif "MultipartFile" in a:
                more = {"description": {"type": "string"}} if any("String description" in x for x in arguments) else {}
                o["requestBody"] = {"required": True, "content": {"multipart/form-data": {"schema": {"type": "object", "required": ["file"], "properties": {"file": {"type": "string", "format": "binary", "description": "Up to 10 MB."}, **more}}}}}
            elif "@RequestParam" in a and not any("MultipartFile" in x for x in arguments):
                kind = a.split()[-2]
                if java in ("limit", "cursor"):
                    parameters.append({"$ref": f"#/components/parameters/{java.title()}"})
                else:
                    plain = {"Integer": "integer", "int": "integer", "Boolean": "boolean", "boolean": "boolean"}.get(kind, "string")
                    parameters.append({"name": snake(java), "in": "query", "description": WORDS.get(java) or ("Several values are separated by commas." if plain == "string" else "Filter."), "schema": {"type": plain}})
            elif "@RequestBody" in a:
                kind = re.sub(r"@\w+ ", "", a).rsplit(" ", 1)[0]
                o["requestBody"] = {"required": True, "content": {"application/json": {"schema": record(records[kind], records, known) if kind in records else schema(kind + " x", records, known)}}}
        if parameters:
            o["parameters"] = parameters
        done = {"description": "Done"}
        if path.endswith("/download"):
            done["content"] = {"application/octet-stream": {"schema": {"type": "string", "format": "binary"}}}
        elif code != "204" and not (name == "switchSource"):
            kind = ANSWERS.get(f"{verb} {path}") or ("IncidentDetail" if package == "incidents" and path != "/playbooks" else "[Playbook]" if path == "/playbooks" else None)
            done["content"] = {"application/json": {"schema": answer(kind)}}
        o["responses"] = {code: done, **({"400": {"$ref": "#/components/responses/BadRequest"}} if verb != "GET" or parameters else {}), **({"401": {"$ref": "#/components/responses/Unauthorized"}} if not path.startswith("/health") else {}),
                          **({"403": {"$ref": "#/components/responses/Forbidden"}} if permission else {}), **({"404": {"$ref": "#/components/responses/NotFound"}} if "{id}" in path else {})}
        if path.startswith("/health"):
            o["responses"]["503"] = {"description": "Not ready"}
        document["paths"].setdefault(path, {})[verb.lower()] = o
    types = json.loads(subprocess.run(["npx", "--yes", "ts-json-schema-generator@3.0.0", "--path", "src/lib/types.ts", "--type", "*", "--no-type-check", "--additional-properties"], cwd=ROOT.parent / "aegis-one-frontend", capture_output=True, text=True, check=True).stdout)["definitions"]
    text = json.dumps({k: v for k, v in types.items() if "<" not in k}).replace("#/definitions/", "#/components/schemas/")
    schemas = {k: v for k, v in document["components"]["schemas"].items() if not v.get("x-generated")}
    for k, v in json.loads(text).items():
        if k not in schemas:
            schemas[k] = {**v, "x-generated": True}
    # Only what an answer uses.
    used, queue = set(), re.findall(r"#/components/schemas/([\w.]+)", json.dumps(document["paths"]) + json.dumps({k: v for k, v in document["components"].items() if k != "schemas"}))
    while queue:
        k = queue.pop()
        if k not in used:
            used.add(k)
            queue += re.findall(r"#/components/schemas/([\w.]+)", json.dumps(schemas[k]))
    document["components"]["schemas"] = {k: v for k, v in schemas.items() if k in used or not v.get("x-generated")}
    document["components"]["securitySchemes"]["source"] = {"type": "apiKey", "in": "header", "name": "X-API-Key", "description": "The key of one log source."}
    document["tags"] = [t for t in document["tags"] if t["name"] not in TAGS.values()] + [{"name": t, "description": t} for t in TAGS.values()]
    document["info"] |= {"version": "1.0.0", "summary": "Every endpoint of AEGIS ONE."}
    return document


before = FILE.read_text()
after = "# The contract. Parts marked x-generated come from scripts/build_openapi.py; a test compares all of it with the running service.\n" + yaml.safe_dump(build(yaml.safe_load(before)), sort_keys=False, allow_unicode=True, width=120)
if "--check" in sys.argv:
    sys.exit("contracts/openapi.yaml is out of date: run python scripts/build_openapi.py" if after != before else 0)
FILE.write_text(after)
print(f"{len(yaml.safe_load(after)['paths'])} paths")
