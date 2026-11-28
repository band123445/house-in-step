"""Local policy: which entities may ever leave this Home Assistant.

Order of checks (all must pass):
1. the entity is enabled, visible and not a configuration/diagnostic entity;
2. its area (or "no area") is in the customer's scope;
3. security categories (T3) only when the customer explicitly opted in;
   otherwise the domain must be in scope;
4. the server protocol accepts the entity type: P1 only
   const.SERVER_SUPPORTED_ENTITY_TYPES (at most 100), ha-home-model/2 the
   domains and device classes of home_model_policy.v2.json (at most 500).

The same options hold the local write policy (ha-home-model/2.1):
``writes_enabled`` (off by default; the executor refuses every command while
it is off) and ``max_tier`` (T1 or T2; T3 is never executed). Both are part of
``policy_hash``; the server shows them and never derives permission from them.

This module never performs I/O and never calls Home Assistant services.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Iterable, Mapping

from .const import (
    ALL_AREAS,
    CONF_AREAS,
    CONF_DOMAINS,
    CONF_MAX_TIER,
    CONF_SECURITY_CATEGORIES,
    CONF_WRITES_ENABLED,
    MAX_TIERS,
    NO_AREA,
    SCOPE_DOMAINS,
    SECURITY_CATEGORIES,
    SERVER_MAX_ENTITIES,
    SERVER_SUPPORTED_ENTITY_TYPES,
)
from . import protocol_v2
from .protocol import ENTITY_RE, PROTOCOL as P1, Fault, encode, selection
from .protocol_v2 import PROTOCOL_V2 as V2


@dataclass(frozen=True)
class Candidate:
    """A local entity as seen through Home Assistant's registries and state machine."""

    entity_id: str
    domain: str
    device_class: str | None
    area_id: str | None
    name: str
    disabled: bool = False
    hidden: bool = False
    entity_category: str | None = None


@dataclass(frozen=True)
class Scope:
    areas: frozenset
    domains: frozenset
    security_categories: frozenset = frozenset()
    writes_enabled: bool = False
    max_tier: str = "T1"

    @classmethod
    def from_options(cls, options: Mapping) -> "Scope":
        areas = options.get(CONF_AREAS) or []
        domains = options.get(CONF_DOMAINS) or []
        security = options.get(CONF_SECURITY_CATEGORIES) or []
        writes = options.get(CONF_WRITES_ENABLED, False)
        max_tier = options.get(CONF_MAX_TIER, "T1")
        if type(writes) is not bool or max_tier not in MAX_TIERS:
            raise Fault("payload_invalid")
        if (not isinstance(areas, (list, tuple)) or not isinstance(domains, (list, tuple))
                or not isinstance(security, (list, tuple))):
            raise Fault("payload_invalid")
        if any(d not in SCOPE_DOMAINS for d in domains):
            raise Fault("payload_invalid")
        if any(s not in SECURITY_CATEGORIES for s in security):
            raise Fault("payload_invalid")
        if any(not isinstance(a, str) or not a for a in areas):
            raise Fault("payload_invalid")
        return cls(frozenset(areas), frozenset(domains), frozenset(security), writes, max_tier)

    def as_options(self) -> dict:
        return {CONF_AREAS: sorted(self.areas), CONF_DOMAINS: sorted(self.domains),
                CONF_SECURITY_CATEGORIES: sorted(self.security_categories),
                CONF_WRITES_ENABLED: self.writes_enabled, CONF_MAX_TIER: self.max_tier}

    @property
    def capabilities(self) -> list[str]:
        """ha-home-model/2.1 capabilities this local policy lets the connector report."""
        return ["control.t1", "inventory.read"] if self.writes_enabled else ["inventory.read"]


def security_category(domain: str, device_class: str | None) -> str | None:
    for name, (sec_domain, sec_class) in SECURITY_CATEGORIES.items():
        if domain == sec_domain and (sec_class is None or device_class == sec_class):
            return name
    return None


def in_scope(candidate: Candidate, scope: Scope) -> bool:
    if candidate.disabled or candidate.hidden or candidate.entity_category is not None:
        return False
    if not ENTITY_RE.fullmatch(candidate.entity_id):
        return False
    if ALL_AREAS not in scope.areas and (candidate.area_id or NO_AREA) not in scope.areas:
        return False
    category = security_category(candidate.domain, candidate.device_class)
    if category is not None:
        return category in scope.security_categories
    return candidate.domain in scope.domains


def server_supported(candidate: Candidate, protocol: str = V2) -> bool:
    if protocol == V2:
        return protocol_v2.server_supported(candidate.domain, candidate.device_class)
    return (candidate.domain, candidate.device_class) in SERVER_SUPPORTED_ENTITY_TYPES


def max_entities(protocol: str = V2) -> int:
    return protocol_v2.LIMITS["max_entities"] if protocol == V2 else SERVER_MAX_ENTITIES


def security_opt_in(scope: Scope) -> bool:
    return bool(scope.security_categories)


def policy_hash(scope: Scope) -> str:
    """ha-home-model/2 ``policy_hash``: the canonical local policy in force.

    The server stores it and shows the customer when it changed since pairing;
    it never derives permission from it.
    """
    policy = {"version": 1, "areas": sorted(scope.areas), "domains": sorted(scope.domains),
              "security_categories": sorted(scope.security_categories),
              "writes_enabled": scope.writes_enabled, "max_tier": scope.max_tier}
    return hashlib.sha256(encode(policy)).hexdigest()


def shareable(candidates: Iterable[Candidate], scope: Scope, protocol: str = V2) -> list[Candidate]:
    return sorted((c for c in candidates if in_scope(c, scope) and server_supported(c, protocol)),
                  key=lambda c: c.entity_id)


def build_selection(candidates: Iterable[Candidate], scope: Scope, protocol: str = V2) -> list[dict]:
    """The exact claim selection. Raises Fault for empty or oversize scope."""
    chosen = shareable(candidates, scope, protocol)
    if not chosen:
        raise Fault("empty_selection")
    if len(chosen) > max_entities(protocol):
        raise Fault("payload_too_large")
    items = [{"entity_id": c.entity_id, "domain": c.domain, "device_class": c.device_class}
             for c in chosen]
    if protocol == V2:
        return protocol_v2.selection(items, security_opt_in(scope))
    if protocol != P1:
        raise Fault("unsupported_protocol")
    return selection(items)


def compare_scope(paired: list[dict], candidates: Iterable[Candidate], scope: Scope,
                  protocol: str = V2, declined: Iterable[str] = ()) -> str:
    """How the current local scope relates to the selection the server holds.

    ``same``: nothing to do. ``widened``: new entities would need a re-pair to
    be shared, the paired ones stay allowed. ``narrowed``: at least one paired
    entity is no longer allowed locally, so uploads must stop until re-pair.
    ``declined`` are entities the customer deselected in My Home (browser
    pairing); they never count as new.
    """
    candidates = list(candidates)
    allowed = {c.entity_id for c in shareable(candidates, scope, protocol)}
    paired_ids = {item["entity_id"] for item in paired}
    # A paired entity that disappeared from Home Assistant is reported as
    # unavailable, not as a scope change; only an explicit exclusion narrows.
    known = {c.entity_id: c for c in candidates}
    excluded = {e for e in paired_ids if e in known and e not in allowed}
    if excluded:
        return "narrowed"
    if allowed - paired_ids - set(declined):
        return "widened"
    return "same"
