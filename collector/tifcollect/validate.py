"""Publish-time checks: JSON-schema validation plus the sanitization guarantees.

A snapshot is published only if it passes all of these. Uses `jsonschema` when
installed; otherwise a built-in validator for the subset of JSON Schema used by
schema/snapshot.schema.json.
"""
import json
import os
import re
from typing import Any, Dict, Iterable, List

DEFANG_VIOLATION = re.compile(r"(?i)^(https?|ftp)://|^(?:\d{1,3}\.){3}\d{1,3}$|^[a-z0-9-]+(\.[a-z0-9-]+)+$")


def _type_ok(value: Any, expected: Any) -> bool:
    types = expected if isinstance(expected, list) else [expected]
    for t in types:
        if t == "null" and value is None:
            return True
        if t == "string" and isinstance(value, str):
            return True
        if t == "integer" and isinstance(value, int) and not isinstance(value, bool):
            return True
        if t == "number" and isinstance(value, (int, float)) and not isinstance(value, bool):
            return True
        if t == "boolean" and isinstance(value, bool):
            return True
        if t == "array" and isinstance(value, list):
            return True
        if t == "object" and isinstance(value, dict):
            return True
    return False


class _Mini:
    def __init__(self, schema: Dict[str, Any]):
        self.root = schema
        self.errors: List[str] = []

    def resolve(self, node: Dict[str, Any]) -> Dict[str, Any]:
        while "$ref" in node:
            path = node["$ref"].lstrip("#/").split("/")
            target = self.root
            for part in path:
                target = target[part]
            node = {**target, **{k: v for k, v in node.items() if k != "$ref"}}
        return node

    def check(self, value: Any, node: Dict[str, Any], where: str) -> None:
        if len(self.errors) > 50:
            return
        node = self.resolve(node)
        if "type" in node and not _type_ok(value, node["type"]):
            self.errors.append(f"{where}: expected {node['type']}, got {type(value).__name__}")
            return
        if "enum" in node and value not in node["enum"]:
            self.errors.append(f"{where}: {value!r} not in enum")
        if isinstance(value, str):
            if "maxLength" in node and len(value) > node["maxLength"]:
                self.errors.append(f"{where}: longer than {node['maxLength']}")
            if "pattern" in node and not re.search(node["pattern"].replace("(?i)", ""), value,
                                                   re.IGNORECASE if "(?i)" in node["pattern"] else 0):
                self.errors.append(f"{where}: does not match {node['pattern']}")
            if "not" in node and "pattern" in node["not"]:
                pat = node["not"]["pattern"]
                if re.search(pat.replace("(?i)", ""), value, re.IGNORECASE if "(?i)" in pat else 0):
                    self.errors.append(f"{where}: must not match {pat}")
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            if "minimum" in node and value < node["minimum"]:
                self.errors.append(f"{where}: below {node['minimum']}")
            if "maximum" in node and value > node["maximum"]:
                self.errors.append(f"{where}: above {node['maximum']}")
        if isinstance(value, dict):
            for key in node.get("required", []):
                if key not in value:
                    self.errors.append(f"{where}: missing '{key}'")
            props = node.get("properties", {})
            if node.get("additionalProperties") is False:
                for key in value:
                    if key not in props:
                        self.errors.append(f"{where}: unexpected property '{key}'")
            for key, sub in props.items():
                if key in value:
                    self.check(value[key], sub, f"{where}.{key}")
        if isinstance(value, list) and "items" in node:
            for i, item in enumerate(value):
                self.check(item, node["items"], f"{where}[{i}]")


def schema_errors(snapshot: Dict[str, Any], schema: Dict[str, Any]) -> List[str]:
    try:
        import jsonschema  # type: ignore
        validator = jsonschema.Draft202012Validator(schema)
        return [f"{'/'.join(str(p) for p in e.absolute_path) or '<root>'}: {e.message}"
                for e in list(validator.iter_errors(snapshot))[:50]]
    except ImportError:
        mini = _Mini(schema)
        mini.check(snapshot, schema, "$")
        return mini.errors


def secret_values(env_names: Iterable[str]) -> List[str]:
    return [os.environ[n] for n in env_names if n and len(os.environ.get(n, "")) >= 8]


def safety_errors(snapshot: Dict[str, Any], secrets: Iterable[str], allow_fixture: bool = False,
                  allow_local: bool = False) -> List[str]:
    errors = []
    if snapshot.get("edition") == "local" and not allow_local:
        errors.append("local-edition snapshot (contains sources whose terms forbid publishing); it must never be published")
    if not allow_local and ((snapshot.get("ransomware") or {}).get("claims") or []):
        errors.append("leak-site victim names may not appear in a public snapshot")
    text = json.dumps(snapshot)
    for secret in secrets:
        if secret and secret in text:
            errors.append("a configured credential value appears in the snapshot")
    mode = (snapshot.get("generator") or {}).get("mode")
    if mode in ("test-fixture", "demonstration") and not allow_fixture:
        errors.append(f"snapshot mode is '{mode}'; fixture/demo data must never be published as production intelligence")
    for item in (snapshot.get("iocs") or {}).get("items") or []:
        value = item.get("value", "")
        if item.get("type") in ("url", "domain", "ipv4") and DEFANG_VIOLATION.search(value):
            errors.append(f"IOC not defanged: {value[:60]}")
            break
    if re.search(r"<\s*/?\s*(script|iframe|object|embed|img|svg|style)\b", text, re.IGNORECASE):
        errors.append("markup found in snapshot text")
    return errors
