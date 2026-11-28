"""Metadata-only offers from the local registry. A discovery offer grants no reads."""
from __future__ import annotations

from collections import defaultdict
from itertools import chain, islice, zip_longest

from . import protocol_v2 as v2
from .pairing_b1 import display_label
from .policy import Candidate, Scope, security_category, shareable

REPORT_INTERVAL = 15.0
DOMAIN_ORDER = (
    "binary_sensor",
    "light",
    "climate",
    "cover",
    "sensor",
    "switch",
    "fan",
    "humidifier",
    "water_heater",
    "vacuum",
    "media_player",
)


def _domain_rank(domain: str) -> tuple[int, str]:
    try:
        return (DOMAIN_ORDER.index(domain), domain)
    except ValueError:
        return (len(DOMAIN_ORDER), domain)


def _item_priority(item: Candidate) -> tuple[int, str]:
    # Put helper Do-Not-Disturb configuration switches behind real switches/relays.
    is_dnd = item.domain == "switch" and (
        item.entity_id.endswith("_do_not_disturb") or "do not disturb" in item.name.lower()
    )
    return (1 if is_dnd else 0, item.entity_id)


def candidates(values: list[Candidate], scope: Scope, area_names: dict[str, str],
               selected: list[dict], declined: list[str]) -> list[dict]:
    excluded = {item["entity_id"] for item in selected}.union(declined)
    room = max(0, min(v2.DISCOVERY_MAX_CANDIDATES, v2.LIMITS["max_entities"] - len(selected)))
    by_domain: dict[str, list[Candidate]] = defaultdict(list)
    for item in shareable(values, scope):
        if item.entity_id not in excluded and security_category(item.domain, item.device_class) is None:
            by_domain[item.domain].append(item)

    ordered_groups = [
        sorted(by_domain[dom], key=_item_priority)
        for dom in sorted(by_domain.keys(), key=_domain_rank)
    ]

    # Share the offer across domains (prioritizing sensors & actuators), then restore canonical wire order.
    interleaved = chain.from_iterable(zip_longest(*ordered_groups))
    offered = sorted(islice((item for item in interleaved if item is not None), room),
                     key=lambda item: item.entity_id)
    return [{"entity_id": item.entity_id, "domain": item.domain, "device_class": item.device_class,
             "name": display_label(item.name), "area_name": display_label(area_names.get(item.area_id))}
            for item in offered]


def additions_for(approved: list[dict], offered: list[dict]) -> list[dict]:
    """Keep exactly what was approved, only if it still matches what this HA sees."""
    current = {item["entity_id"]: {key: item[key] for key in ("entity_id", "domain", "device_class")}
               for item in offered}
    chosen = v2.selection(approved, False)
    if any(current.get(item["entity_id"]) != item for item in chosen):
        return []
    return chosen
