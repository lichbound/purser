"""Versioned Bosun JSON documents; reading old state never writes it back."""

SCHEMA = 1


class NewerState(ValueError):
    pass


def document(value, kind, *, vulnerabilities=()):
    if not isinstance(value, dict):
        raise ValueError(f"{kind}: expected a JSON object")
    version = value.get("schema", 0)
    if type(version) is not int or version < 0:
        raise ValueError(f"{kind}: invalid schema")
    if version > SCHEMA and "ignore_newer_state" not in vulnerabilities:
        raise NewerState(f"{kind}: schema {version} is newer than this Bosun ({SCHEMA}); use a newer Bosun")
    if version == 0:
        # Explicit legacy conversion: all fields/IDs/keys retain their meaning.
        # Metrics started at v1; an unversioned sample is not release evidence.
        if kind in {"metrics", "metrics.json"}:
            raise ValueError("metrics: schema 1 required; regenerate the export")
        return {**value, "schema": SCHEMA}
    return dict(value)


def read(path, kind):
    import json
    return document(json.loads(path.read_text()), kind)
