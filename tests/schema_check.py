"""Check a JSON value against the part of JSON Schema that schemas/ uses.

It is not a general validator: a keyword it does not implement is an error, so
a schema cannot state a rule that nothing checks.
"""
import re

ANNOTATIONS = {"$schema", "$id", "$defs", "title", "description"}
KEYWORDS = {
    "$ref", "type", "properties", "required", "additionalProperties", "items",
    "enum", "const", "oneOf", "pattern", "minimum",
}
TYPES = {
    "object": lambda v: isinstance(v, dict),
    "array": lambda v: isinstance(v, list),
    "string": lambda v: isinstance(v, str),
    "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "boolean": lambda v: isinstance(v, bool),
    "null": lambda v: v is None,
}


class UnsupportedKeyword(Exception):
    pass


def same(a, b):
    """JSON equality: unlike Python's, true is not 1."""
    return isinstance(a, bool) == isinstance(b, bool) and a == b


def errors(schema, value, defs, path="$"):
    """The reasons `value` does not satisfy `schema`; empty when it does."""
    unknown = set(schema) - KEYWORDS - ANNOTATIONS
    if unknown:
        raise UnsupportedKeyword(", ".join(sorted(unknown)))
    found = []
    if "$ref" in schema:
        name = schema["$ref"].removeprefix("#/$defs/")
        found += errors(defs[name], value, defs, path)
    if "type" in schema:
        names = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(TYPES[name](value) for name in names):
            return found + [f"{path}: not a {' or '.join(names)}"]
    if "const" in schema and not same(schema["const"], value):
        found.append(f"{path}: not {schema['const']!r}")
    if "enum" in schema and not any(same(item, value) for item in schema["enum"]):
        found.append(f"{path}: not one of {schema['enum']}")
    if "oneOf" in schema:
        matched = sum(not errors(option, value, defs, path) for option in schema["oneOf"])
        if matched != 1:
            found.append(f"{path}: matches {matched} of the alternatives, not one")
    if "pattern" in schema and isinstance(value, str):
        # JSON Schema's `$` is the end of the string; Python's also matches
        # before a final newline.
        pattern = re.sub(r"(?<!\\)\$$", r"\\Z", schema["pattern"])
        if not re.search(pattern, value):
            found.append(f"{path}: does not match {schema['pattern']}")
    if "minimum" in schema and TYPES["integer"](value) and value < schema["minimum"]:
        found.append(f"{path}: less than {schema['minimum']}")
    if isinstance(value, dict):
        properties = schema.get("properties", {})
        found += [f"{path}: no {name}" for name in schema.get("required", []) if name not in value]
        extra = schema.get("additionalProperties", True)
        for name, item in value.items():
            if name in properties:
                found += errors(properties[name], item, defs, f"{path}.{name}")
            elif extra is False:
                found.append(f"{path}: unknown {name}")
            elif isinstance(extra, dict):
                found += errors(extra, item, defs, f"{path}.{name}")
    if isinstance(value, list) and "items" in schema:
        for index, item in enumerate(value):
            found += errors(schema["items"], item, defs, f"{path}[{index}]")
    return found
