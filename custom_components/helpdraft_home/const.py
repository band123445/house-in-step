"""Constants for the Iconic Home integration.

This module must stay importable without Home Assistant so that the protocol,
policy and runtime modules can be unit tested on their own.
"""
from __future__ import annotations

import json
from pathlib import Path

DOMAIN = "helpdraft_home"
TITLE = "Iconic Home"
INTEGRATION_VERSION = json.loads(Path(__file__).with_name("manifest.json").read_text(encoding="utf-8"))["version"]

# Config entry data / options keys.
CONF_SERVER_URL = "server_url"
CONF_PAIRING_CODE = "pairing_code"
CONF_INSTALLATION_ID = "installation_id"
CONF_STORE_KEY = "store_key"
CONF_AREAS = "areas"
CONF_DOMAINS = "domains"
CONF_INCLUDE_SECURITY = "include_security"
CONF_SECURITY_CATEGORIES = "security_categories"
CONF_CONSENT = "consent"
CONF_WRITES_ENABLED = "writes_enabled"
CONF_MAX_TIER = "max_tier"
MAX_TIERS = ("T1", "T2")  # T3 is never executed.

# Area selector value for entities that are not assigned to any area.
NO_AREA = "__no_area__"
ALL_AREAS = "__all_areas__"
CONF_DISCOVER_SKIPPED = "discover_previously_skipped"
CONF_REALTIME_PILOT = "realtime_pilot"

STORAGE_VERSION = 1
STORAGE_KEY_PREFIX = DOMAIN + "."

# ---------------------------------------------------------------------------
# P1 (ha-read-only/1) server compatibility: what Hub
# Modules/HomeAssistant/Domain/InventoryPolicy.php accepts. Used only for the
# P1 fallback and entries paired before v2. ha-home-model/2 takes its
# allow-lists from home_model_policy.v2.json instead.
# ---------------------------------------------------------------------------
SERVER_SUPPORTED_ENTITY_TYPES = frozenset({
    ("light", None),
    ("binary_sensor", "motion"),
    ("sensor", "temperature"),
    ("sensor", "illuminance"),
})
SERVER_MAX_ENTITIES = 100

# Domains the customer can put in scope (the non-security domains of the v2
# policy). The protocol's server filter still decides what is shared.
SCOPE_DOMAINS = (
    "light",
    "switch",
    "climate",
    "cover",
    "fan",
    "media_player",
    "humidifier",
    "water_heater",
    "vacuum",
    "sensor",
    "binary_sensor",
)
DEFAULT_DOMAINS = SCOPE_DOMAINS

# Security-sensitive categories (risk tier T3). They are out of scope unless
# the customer explicitly opts in, and they are never shared by default.
# Each category is (domain, device_class or None for the whole domain).
SECURITY_CATEGORIES = {
    "lock": ("lock", None),
    "alarm_control_panel": ("alarm_control_panel", None),
    "garage_door": ("cover", "garage"),
    "gate": ("cover", "gate"),
    "valve": ("valve", None),
    "siren": ("siren", None),
}

# Remote commands this version accepts (ha-home-model/2.1 slice S3.3a). A
# control.t1 command still needs the local write policy (writes_enabled) and
# passes the executor's own checks; configuration writes arrive with S3.3b.
ALLOWED_REMOTE_ACTIONS = frozenset({"inventory.read", "control.t1"})

# Runtime timing (seconds).
POLL_IDLE_INTERVAL = 10.0
POLL_ACTIVE_INTERVAL = 2.0
POLL_AWAITING_CONFIRMATION_INTERVAL = 15.0
AWAITING_CONFIRMATION_WINDOW = 15 * 60
BACKOFF_BASE = 2.0
BACKOFF_MAX = 300.0
BACKOFF_RATE_LIMITED = 60.0
# A transient outage (no answer, or a 5xx page or dependency_unavailable from the
# server) retries with full jitter within this ceiling, well inside the 30 s
# command TTL; expiry is enforced by the server at lease time.
BACKOFF_TRANSIENT_MIN = 1.0
BACKOFF_TRANSIENT_MAX = 10.0
# After this long with only transient failures the long backoff takes over (a broken
# Hub or network is not hammered forever).
BACKOFF_TRANSIENT_FOR = 300.0
# Retry-After on 429/503 is a floor for the next attempt, clamped to this range.
RETRY_AFTER_MIN = 1.0
RETRY_AFTER_MAX = 60.0
REQUEST_TIMEOUT = 15.0
DISCONNECT_TIMEOUT = 10.0
SEQUENCE_RESYNC_MAX_PROBES = 24
STATE_SAVE_DELAY = 60.0

# Repair issue identifiers.
ISSUE_PAIRING_NOT_CONFIRMED = "pairing_not_confirmed"
ISSUE_CONNECTION_REVOKED = "connection_revoked"
ISSUE_HA_VERSION_UNSUPPORTED = "ha_version_unsupported"
ISSUE_SCOPE_REQUIRES_REPAIR = "scope_requires_repair"
ISSUE_SCOPE_WIDENED = "scope_widened"
ISSUE_CONNECTION_CONFLICT = "connection_conflict"
ISSUE_CONSENT_RENEWAL = "consent_renewal_required"
ISSUE_MANAGED_AUTOMATION_REVIEW = "managed_automation_review"
