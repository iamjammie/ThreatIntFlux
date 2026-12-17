"""Deterministic (non-AI) entity extraction from report titles and summaries.

Only explicit, pattern-verifiable facts are extracted: CVE identifiers, ATT&CK
technique IDs that exist in the ATT&CK reference, and watchlist terms. A
watchlist hit means the term is *mentioned*; it never asserts targeting,
victim location, infrastructure location or attribution.
"""
import re
from typing import Dict, Iterable, List, Optional, Set

CVE_RE = re.compile(r"\bCVE-(\d{4})-(\d{4,7})\b", re.IGNORECASE)
ATTACK_RE = re.compile(r"\bT(\d{4})(?:\.(\d{3}))?\b")
ALIAS_STOPWORDS = {
    "apt", "gold", "silver", "bronze", "iron", "storm", "typhoon", "blizzard", "sandstorm", "sleet", "tempest",
    "group", "team", "spider", "panda", "bear", "kitten", "chollima", "leopard", "tiger", "the", "magic",
    "machete", "equation", "darkhotel", "moafee", "dust", "tick", "patchwork", "turbine", "ember", "inception",
    "scattered", "comment", "night", "dragon", "evilnum", "gallium", "indrik", "volt", "sidewinder", "blackenergy",
}


def cves(text: str) -> List[str]:
    found = {f"CVE-{m.group(1)}-{m.group(2)}" for m in CVE_RE.finditer(text or "")}
    return sorted(found)


def attack_ids(text: str, known: Optional[Set[str]] = None) -> List[str]:
    found = set()
    for m in ATTACK_RE.finditer(text or ""):
        tid = f"T{m.group(1)}" + (f".{m.group(2)}" if m.group(2) else "")
        if known is None or tid in known:
            found.add(tid)
    return sorted(found)


def _compile(terms: Iterable[str]) -> re.Pattern:
    escaped = sorted({re.escape(t.lower()) for t in terms if t}, key=len, reverse=True)
    return re.compile(r"(?<![\w-])(" + "|".join(escaped) + r")(?![\w-])", re.IGNORECASE)


class Matcher:
    """Pre-compiled watchlist matcher: {label: [terms]} -> labels mentioned in text."""

    def __init__(self, groups: Dict[str, List[str]]):
        self.groups = {label: _compile(terms) for label, terms in groups.items() if terms}

    def match(self, text: str) -> List[str]:
        if not text:
            return []
        return sorted(label for label, pattern in self.groups.items() if pattern.search(text))


def actor_terms(name: str, aliases: Iterable[str]) -> List[str]:
    """Names safe to match in free text: drop short or generic aliases to avoid false hits."""
    terms = []
    for term in [name, *aliases]:
        clean = (term or "").strip()
        if len(clean) < 4 or clean.lower() in ALIAS_STOPWORDS:
            continue
        if " " not in clean and clean.isalpha() and clean.lower() == clean:
            continue  # all-lowercase single words are too ambiguous
        terms.append(clean)
    return sorted(set(terms))
