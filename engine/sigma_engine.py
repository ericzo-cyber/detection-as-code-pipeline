"""
A small engine for the Sigma rule format (https://sigmahq.io).

Supports the common subset of Sigma used by most real-world rules:
  - a `detection` block with named selections (field: value or field: [values])
  - wildcards with * in string values
  - a `condition` combining selections with and / or / not

This is not a full Sigma implementation (no field modifiers like |contains,
no aggregation/correlation rules). It is built to make detections testable
and CI-friendly, the same way the detection-as-code workflow in real SIEM
pipelines works: https://sigmahq.io/docs/guide/about.html
"""
from __future__ import annotations

import fnmatch
import re
from pathlib import Path

import yaml

REQUIRED_FIELDS = ["title", "logsource", "detection"]


class RuleError(Exception):
    pass


def load_rule(path):
    """Parses one Sigma YAML file and returns its dict. Raises RuleError on
    missing required fields, so lint() can report real problems."""
    with open(path) as f:
        rule = yaml.safe_load(f)
    missing = [field for field in REQUIRED_FIELDS if field not in (rule or {})]
    if missing:
        raise RuleError(f"{path}: missing required field(s): {', '.join(missing)}")
    if "condition" not in rule["detection"]:
        raise RuleError(f"{path}: detection block has no 'condition'")
    _check_condition_references(rule, path)
    return rule


def _check_condition_references(rule, path):
    """Catches a condition that names a selection which doesn't exist —
    a rule that would otherwise silently fail (or raise) only when tested."""
    selections = set(rule["detection"]) - {"condition"}
    tokens = re.findall(r"[\w*]+", rule["detection"]["condition"])
    for tok in tokens:
        if tok in ("and", "or", "not"):
            continue
        if "*" in tok:
            if not any(fnmatch.fnmatch(name, tok) for name in selections):
                raise RuleError(f"{path}: condition pattern '{tok}' matches no selection")
        elif tok not in selections:
            raise RuleError(f"{path}: condition references unknown selection '{tok}'")


def _match_value(event_value, rule_value):
    if event_value is None:
        return False
    text = str(event_value)
    if isinstance(rule_value, list):
        return any(_match_value(event_value, v) for v in rule_value)
    pattern = str(rule_value)
    return fnmatch.fnmatch(text, pattern) if "*" in pattern else text == pattern


_NUMERIC_OPS = {
    "gte": lambda a, b: a >= b, "gt": lambda a, b: a > b,
    "lte": lambda a, b: a <= b, "lt": lambda a, b: a < b,
}
_STRING_OPS = {
    "contains": lambda a, b: b in a,
    "startswith": lambda a, b: a.startswith(b),
    "endswith": lambda a, b: a.endswith(b),
}


def _match_field(event, field_spec, rule_value):
    """field_spec is 'field' or 'field|modifier' (Sigma's modifier syntax).
    rule_value may be a single value or a list (OR'd together, as in Sigma)."""
    field, _, modifier = field_spec.partition("|")
    event_value = event.get(field)
    if not modifier:
        return _match_value(event_value, rule_value)
    if event_value is None:
        return False
    values = rule_value if isinstance(rule_value, list) else [rule_value]
    if modifier in _NUMERIC_OPS:
        try:
            return any(_NUMERIC_OPS[modifier](float(event_value), float(v)) for v in values)
        except (TypeError, ValueError):
            return False
    if modifier in _STRING_OPS:
        return any(_STRING_OPS[modifier](str(event_value), str(v)) for v in values)
    raise RuleError(f"unsupported field modifier '|{modifier}'")


def _match_selection(event, selection):
    """A selection is a dict of field(|modifier): value(s); every field must match (AND)."""
    return all(_match_field(event, field_spec, value) for field_spec, value in selection.items())


def _eval_condition(condition, selections, event):
    """Supports: 'sel', 'sel1 and sel2', 'sel1 or sel2', 'not sel',
    and 'selection* and not filter' style names via simple substitution."""
    tokens = re.findall(r"\(|\)|and|or|not|[\w*]+", condition)
    expr = []
    for tok in tokens:
        if tok in ("and", "or", "not", "(", ")"):
            expr.append(tok)
        else:
            if "*" in tok:
                matches = [name for name in selections if fnmatch.fnmatch(name, tok)]
                result = any(_match_selection(event, selections[n]) for n in matches)
            elif tok not in selections:
                raise RuleError(f"condition references unknown selection '{tok}'")
            else:
                result = _match_selection(event, selections[tok])
            expr.append(str(result))
    return eval(" ".join(expr), {"__builtins__": {}}, {})  # tokens limited to and/or/not/True/False


def matches(rule, event):
    selections = rule["detection"].copy()
    condition = selections.pop("condition")
    return _eval_condition(condition, selections, event)


def lint_file(path):
    """Returns a list of error strings (empty if the rule is valid)."""
    try:
        load_rule(path)
        return []
    except (RuleError, yaml.YAMLError) as e:
        return [str(e)]


def lint_dir(directory):
    errors = []
    for path in sorted(Path(directory).rglob("*.yml")):
        errors += lint_file(path)
    return errors
