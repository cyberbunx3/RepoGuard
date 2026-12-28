"""RepoGuard's own library of detection rules and explanations."""

from __future__ import annotations

import json
from functools import cache
from importlib.resources import files

from repoguard.engine.model import Category, Certainty, Severity

REQUIRED_FIELDS = (
    "id", "title", "file_types", "detector", "severity", "certainty",
    "explanation", "why_it_matters", "consequences", "next_step",
    "limitations", "references",
)


class KnowledgeError(Exception):
    pass


@cache
def load_rules() -> dict[str, dict]:
    rules: dict[str, dict] = {}
    for category in Category:
        raw = files(__package__).joinpath(f"{category.value}.json").read_text("utf-8")
        for rule in json.loads(raw):
            missing = [key for key in REQUIRED_FIELDS if key not in rule]
            if missing:
                raise KnowledgeError(f"Rule {rule.get('id')} is missing {missing}")
            if rule["id"] in rules or not rule["id"].startswith(f"{category.value}."):
                raise KnowledgeError(f"Invalid or duplicate rule id {rule['id']}")
            Severity(rule["severity"])
            Certainty(rule["certainty"])
            rules[rule["id"]] = {**rule, "category": category}
    return rules
