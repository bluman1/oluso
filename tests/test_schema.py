"""The JSON Schema files say what the loaders accept, so an editor or a coding agent can rely on them."""
import glob
import json
import os
import re
import unittest

from oluso import policy, rulepack, rules
from oluso.customize import new_pack
from oluso.templates import SERVER_TEMPLATES, TEMPLATES, template
from tests.helpers import ROOT

SCHEMAS = os.path.join(ROOT, "oluso", "schema")
_TYPES = {"object": dict, "array": list, "string": str, "integer": int, "number": (int, float), "boolean": bool,
          "null": type(None)}
_HANDLED = {"$schema", "$defs", "$ref", "title", "description", "type", "enum", "anyOf", "properties", "required",
            "additionalProperties", "propertyNames", "items", "minItems", "maxItems", "minimum", "maximum", "minLength",
            "pattern"}


def schema(name):
    with open(os.path.join(SCHEMAS, f"{name}.schema.json"), encoding="utf-8") as fh:
        return json.load(fh)


def problems(value, node, root, where="$"):
    """The part of JSON Schema these files use. An unhandled keyword is an error, so none is skipped silently."""
    if set(node) - _HANDLED:
        raise AssertionError(f"{where}: this checker doesn't know {set(node) - _HANDLED}")
    if "$ref" in node:
        node = root["$defs"][node["$ref"].rsplit("/", 1)[1]]
    if "anyOf" in node:
        tries = [problems(value, option, root, where) for option in node["anyOf"]]
        return [] if any(not t for t in tries) else [f"{where}: matches no option"] + min(tries, key=len)
    if "enum" in node and value not in node["enum"]:
        return [f"{where}: {value!r} isn't one of {node['enum']}"]
    if "type" in node:
        names = node["type"] if isinstance(node["type"], list) else [node["type"]]
        if not any(isinstance(value, _TYPES[n]) and (n == "boolean" or not isinstance(value, bool)) for n in names):
            return [f"{where}: {value!r} isn't {names}"]
    out = []
    if isinstance(value, dict):
        out += [f"{where}: needs {n}" for n in node.get("required", []) if n not in value]
        for name, item in value.items():
            if name in node.get("properties", {}):
                out += problems(item, node["properties"][name], root, f"{where}.{name}")
            elif node.get("additionalProperties") is False:
                out.append(f"{where}: unknown field {name}")
            elif isinstance(node.get("additionalProperties"), dict):
                out += problems(name, node.get("propertyNames", {}), root, f"{where}.{name}")
                out += problems(item, node["additionalProperties"], root, f"{where}.{name}")
    if isinstance(value, list):
        if not node.get("minItems", 0) <= len(value) <= node.get("maxItems", len(value)):
            out.append(f"{where}: has {len(value)} items")
        for i, item in enumerate(value):
            out += problems(item, node.get("items", {}), root, f"{where}[{i}]")
    if isinstance(value, str):
        if len(value) < node.get("minLength", 0) or ("pattern" in node and not re.search(node["pattern"], value)):
            out.append(f"{where}: {value!r} has the wrong form")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if not node.get("minimum", value) <= value <= node.get("maximum", value):
            out.append(f"{where}: {value} is out of range")
    return out


class SchemaTests(unittest.TestCase):
    def fields(self, node, expected):
        self.assertEqual(set(node["properties"]), set(expected))
        self.assertIs(node["additionalProperties"], False)

    def test_the_policy_schema_has_the_fields_the_loader_accepts(self):
        root = schema("policy")
        self.fields(root, policy._TOP)
        for name, expected in (("route", policy._ROUTE), ("action", policy._ACTION), ("limit", policy._LIMIT),
                               ("key", policy._KEY), ("challenge", policy._CHALLENGE),
                               ("provider", policy._PROVIDER), ("spare", policy._SPARE),
                               ("caught_elsewhere", policy._CAUGHT_ELSEWHERE), ("known_paths", policy._KNOWN_PATHS),
                               ("network_prefixes", policy._NETWORK_PREFIXES)):
            with self.subTest(name=name):
                self.fields(root["$defs"][name], expected)

    def test_the_rule_pack_schema_has_the_fields_the_loader_accepts(self):
        root = schema("rulepack")
        self.fields(root, rulepack._KNOWN)
        defs = root["$defs"]
        for node, expected in ((defs["rule"], rules._RULE), (defs["leaf"], rules._LEAF),
                               (defs["example"], rules._EXAMPLE), (defs["reviewed"], rules._REVIEWED),
                               (defs["override"], rules._OVERRIDE), (root["properties"]["upstream"], rules._UPSTREAM),
                               (defs["rule"]["properties"]["examples"], rules._EXAMPLES),
                               (defs["rule"]["properties"]["origin"], rules._ORIGIN),
                               (root["properties"]["verified_crawlers"]["items"], rulepack._CRAWLER_KEYS)):
            self.fields(node, expected)
        self.assertEqual(root["properties"]["remove"]["propertyNames"]["enum"], list(rulepack._LIST_FIELDS))
        self.assertEqual(defs["leaf"]["properties"]["op"]["enum"], list(rules.OPS))
        self.assertEqual(defs["rule"]["properties"]["mode"]["enum"], list(rules.MODES))
        field = re.compile(defs["leaf"]["properties"]["field"]["pattern"])
        for name in rules.FIELDS + tuple(f"{n}:x" for n in rules.NAMED_FIELDS):
            self.assertTrue(field.search(name), name)
        self.assertFalse(field.search("colour"))

    def test_every_template_and_example_and_shipped_pack_fits_its_schema(self):
        files = [("policy", template(name)) for name in (*TEMPLATES, *SERVER_TEMPLATES)] + [("rulepack", new_pack())]
        for kind, pattern in (("policy", "examples/policy*.json"), ("rulepack", "examples/rulepack*.json"),
                              ("rulepack", "oluso/rulepacks/**/*.json"),
                              ("policy", "scripts/proxy-check/cfg/policy.json")):
            found = glob.glob(os.path.join(ROOT, pattern), recursive=True)
            self.assertTrue(found, pattern)
            for path in found:
                with open(path, encoding="utf-8") as fh:
                    files.append((kind, json.load(fh)))
        for kind, data in files:
            with self.subTest(kind=kind, name=data.get("name") or data.get("version")):
                self.assertEqual(problems(data, schema(kind), schema(kind)), [])

    def test_the_schema_refuses_what_the_loader_refuses(self):
        root = schema("rulepack")
        good = new_pack()
        with open(os.path.join(ROOT, "oluso", "rulepacks", "community.json"), encoding="utf-8") as fh:
            rule = json.load(fh)["rules"][0]
        for change in ({"weight": 101}, {"id": "Bad"}, {"when": {"field": "nope", "op": "exists"}}, {"mode": "off"},
                       {"examples": {"stops": []}}, {"when": {"all": []}}, {"color": 1}):
            with self.subTest(change=change):
                data = {**good, "rules": [{**rule, **change}]}
                self.assertTrue(problems(data, root, root))
                with self.assertRaises(rulepack.RulepackError):
                    rulepack.load_rulepack(data)

    def test_the_policy_schema_refuses_the_action_values_the_loader_refuses(self):
        root = schema("policy")
        for action in ({"weights": {"ua_tool": -1}}, {"weights": {"ua_tool": 101}}, {"weights": {"": 10}},
                       {"disabled": "ua_tool"}, {"disabled": [""]}, {"min_trust": 9}):
            with self.subTest(action=action):
                data = {"version": "v", "actions": {"default": action}}
                self.assertTrue(problems(data, root, root))
                with self.assertRaises(policy.PolicyError):
                    policy.load_policy(data)

    def test_the_reference_names_every_field_and_operator(self):
        with open(os.path.join(ROOT, "docs", "customizing.md"), encoding="utf-8") as fh:
            text = fh.read()
        names = rules.OPS + rules.FIELDS + tuple(f"{n}:<name>" for n in rules.NAMED_FIELDS)
        for name in names + tuple(rules._RULE | rules._EXAMPLE | rules._OVERRIDE | rules._REVIEWED):
            self.assertTrue(f"`{name}`" in text or f'"{name}"' in text, name)

    def test_the_schemas_ship_in_the_package(self):
        with open(os.path.join(ROOT, "pyproject.toml"), encoding="utf-8") as fh:
            self.assertIn('"schema/*.json"', fh.read())


if __name__ == "__main__":
    unittest.main()
