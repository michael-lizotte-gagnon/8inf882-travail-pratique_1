import json
import sys
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

import yaml


FIELDS = (
    "name",
    "group",
    "jitter",
    "autonomous",
    "obfuscator",
    "auto_close",
    "visibility",
    "use_learning_parsers",
)
REFERENCES = {
    "adversary": ("adversary_id", "adversaries"),
    "planner": ("id", "planners"),
    "source": ("id", "sources"),
}
BASE_URL = "http://127.0.0.1:8888/api/v2/"


def api(path, key, data=None):
    headers = {"KEY": key}
    if data is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(data).encode("utf-8")
    request = Request(BASE_URL + path, data=data, headers=headers)
    with urlopen(request, timeout=5) as response:
        return json.load(response)


def validate(templates):
    if not isinstance(templates, list):
        raise ValueError("Operation templates must be a JSON array.")
    for index, template in enumerate(templates, 1):
        if not isinstance(template, dict) or not isinstance(template.get("name"), str) or not template["name"]:
            raise ValueError(f"Operation template {index} must have a name.")
        for field, (identifier, _) in REFERENCES.items():
            ref = template.get(field)
            if not isinstance(ref, dict) or not isinstance(ref.get(identifier), str) or not ref[identifier]:
                raise ValueError(f"Operation template {index} is missing {field}.{identifier}.")


def export_templates(key):
    templates = []
    for operation in api("operations", key):
        template = {field: operation[field] for field in FIELDS if field in operation}
        for field, (identifier, _) in REFERENCES.items():
            template[field] = {identifier: operation[field][identifier]}
        templates.append(template)
    validate(templates)
    json.dump(templates, sys.stdout, ensure_ascii=True, indent=2)
    sys.stdout.write("\n")


def wait_for_references(templates, key):
    required = {field: set() for field in REFERENCES}
    for template in templates:
        for field, (identifier, _) in REFERENCES.items():
            value = template[field][identifier]
            if field != "adversary" or value != "ad-hoc":
                required[field].add(value)

    deadline = time.monotonic() + 60
    missing = []
    while True:
        try:
            missing = []
            for field, (identifier, endpoint) in REFERENCES.items():
                if required[field]:
                    available = {item[identifier] for item in api(endpoint, key)}
                    missing.extend(f"{field}:{value}" for value in required[field] - available)
            if not missing:
                return
        except HTTPError as exc:
            if exc.code not in (502, 503, 504):
                raise
            missing = [f"Caldera API returned HTTP {exc.code}"]
        except (URLError, TimeoutError) as exc:
            missing = [f"Caldera API unavailable: {exc.reason if isinstance(exc, URLError) else exc}"]

        if time.monotonic() >= deadline:
            raise RuntimeError("Operation references unavailable: " + ", ".join(sorted(missing)))
        time.sleep(2)


def import_templates(templates, key):
    validate(templates)
    if not templates:
        print("No operation templates to import.")
        return
    wait_for_references(templates, key)
    created = 0
    for template in templates:
        operation = {field: template[field] for field in FIELDS if field in template}
        for field in REFERENCES:
            operation[field] = template[field]
        operation["state"] = "paused"
        try:
            result = api("operations", key, operation)
        except (HTTPError, URLError, TimeoutError, ValueError) as exc:
            raise RuntimeError(f"Operation import failed; {created} operation(s) were already created: {exc}") from exc
        created += 1
        if result.get("state") != "paused":
            raise RuntimeError(f"Operation import returned an unexpected state; {created} operation(s) were created.")
    print(f"Imported {created} paused operation(s).")


def main():
    mode = sys.argv[1]
    if mode == "validate":
        validate(json.load(sys.stdin))
        return
    config = yaml.safe_load(Path("/range/state/local.yml").read_text(encoding="utf-8"))
    key = config["api_key_red"]
    if mode == "export":
        export_templates(key)
    elif mode == "import":
        import_templates(json.load(sys.stdin), key)
    else:
        raise ValueError(f"Unknown operation-template mode: {mode}")


if __name__ == "__main__":
    try:
        main()
    except (HTTPError, URLError, TimeoutError, OSError, ValueError, KeyError, TypeError, RuntimeError, yaml.YAMLError) as exc:
        print(f"Operation template error: {exc}", file=sys.stderr)
        sys.exit(1)
