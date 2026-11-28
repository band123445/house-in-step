"""Config, reconfigure (re-pair) and options flows for Iconic Home.

Pairing with the current P1 server:
1. ``user``: the Iconic Home address and the one-time code shown in My Home
   (Connection view).
2. ``scope``: areas and domains to share; security categories stay excluded.
3. ``security`` (only if requested): explicit opt-in per security category.
4. A key pair is generated locally and the signed claim is sent.
5. ``confirm``: the account, home and entity count the server returned are
   shown; the local owner confirms. Sharing starts only after the customer also
   confirms in My Home.
"""
from __future__ import annotations

import asyncio
import time
from typing import Any

import voluptuous as vol
from homeassistant.config_entries import ConfigEntry, ConfigFlow, ConfigFlowResult, OptionsFlow
from homeassistant.core import callback
from homeassistant.data_entry_flow import UnknownFlow
from homeassistant.helpers import selector

from . import ha_bridge
from .client import ConnectorClient, TransportError, new_state
from .pairing_b1 import (
    MAX_PROPOSAL,
    BrowserPairing,
    approved_summary,
    build_proposal,
    fingerprint,
)
from .const import (
    ALL_AREAS,
    CONF_AREAS,
    CONF_CONSENT,
    CONF_DISCOVER_SKIPPED,
    CONF_REALTIME_PILOT,
    CONF_DOMAINS,
    CONF_INCLUDE_SECURITY,
    CONF_INSTALLATION_ID,
    CONF_MAX_TIER,
    CONF_PAIRING_CODE,
    CONF_SECURITY_CATEGORIES,
    CONF_SERVER_URL,
    CONF_STORE_KEY,
    CONF_WRITES_ENABLED,
    DEFAULT_DOMAINS,
    DISCONNECT_TIMEOUT,
    DOMAIN,
    MAX_TIERS,
    NO_AREA,
    REQUEST_TIMEOUT,
    SCOPE_DOMAINS,
    SECURITY_CATEGORIES,
    STORAGE_KEY_PREFIX,
    TITLE,
)
from .policy import (
    Scope,
    build_selection,
    max_entities,
    policy_hash,
    security_opt_in,
    shareable,
)
from .protocol import PROTOCOL as P1_PROTOCOL
from .protocol import Fault, pairing_code, server_origin
from .protocol_v2 import PROTOCOL_V2

# Server/transport fault code -> translated error key.
CLAIM_ERRORS = {
    "forbidden": "invalid_or_used_code",
    "expired": "code_expired",
    "rate_limited": "rate_limited",
    "conflict": "code_needs_new",
    "revoked": "code_needs_new",
    "unsupported_entity": "unsupported_entity",
    "payload_too_large": "too_many_entities",
    "empty_selection": "no_entities",
    "setup_unavailable": "endpoint_unavailable",
    "dependency_unavailable": "server_unavailable",
    "home_current_authorization_unavailable": "server_unavailable",
}


BROWSER_ERRORS = {
    "unsupported_ha_version": "ha_version_unsupported",
    "payload_too_large": "too_many_entities",
    "empty_selection": "no_entities",
    "rate_limited": "rate_limited",
    "unsupported_entity": "unsupported_entity",
}


def _error(fault: Fault) -> str:
    return CLAIM_ERRORS.get(fault.code, "unknown")


def _scope_schema(hass, defaults: dict) -> vol.Schema:
    areas = [selector.SelectOptionDict(value=area_id, label=name)
             for area_id, name in ha_bridge.area_choices(hass)]
    areas += [selector.SelectOptionDict(value=NO_AREA, label="No area"),
              selector.SelectOptionDict(value=ALL_AREAS, label="All areas")]
    return vol.Schema({
        vol.Required(CONF_AREAS, default=defaults.get(CONF_AREAS) or [ALL_AREAS]):
            selector.SelectSelector(selector.SelectSelectorConfig(
                options=areas, multiple=True, mode=selector.SelectSelectorMode.LIST,
                translation_key="areas")),
        vol.Required(CONF_DOMAINS, default=defaults.get(CONF_DOMAINS) or list(DEFAULT_DOMAINS)):
            selector.SelectSelector(selector.SelectSelectorConfig(
                options=list(SCOPE_DOMAINS), multiple=True,
                mode=selector.SelectSelectorMode.LIST, translation_key="domains")),
        vol.Required(CONF_INCLUDE_SECURITY,
                     default=bool(defaults.get(CONF_SECURITY_CATEGORIES))): selector.BooleanSelector(),
    })


def _security_schema(defaults: dict) -> vol.Schema:
    return vol.Schema({
        vol.Optional(CONF_SECURITY_CATEGORIES,
                     default=defaults.get(CONF_SECURITY_CATEGORIES) or []):
            selector.SelectSelector(selector.SelectSelectorConfig(
                options=list(SECURITY_CATEGORIES), multiple=True,
                mode=selector.SelectSelectorMode.LIST, translation_key="security_categories")),
        vol.Required(CONF_CONSENT, default=False): selector.BooleanSelector(),
    })


def _display_account_label(account_label: str) -> str:
    return f"{TITLE} · {account_label.removeprefix('HelpDraft account ')}"


DEFAULT_SERVER_URL = "https://iconichome.io"


class HelpDraftHomeConfigFlow(ConfigFlow, domain=DOMAIN):
    VERSION = 1

    def __init__(self) -> None:
        self._server_url: str | None = None
        self._code: str | None = None
        self._scope_input: dict = {}
        self._scope: Scope | None = None
        self._client: ConnectorClient | None = None
        self._claim: dict | None = None
        self._reconfigure_entry: ConfigEntry | None = None
        self._method = "code"
        self._pairing: BrowserPairing | None = None
        self._poll_task: asyncio.Task | None = None
        self._outcome: str | None = None
        self._finished = False

    @staticmethod
    @callback
    def async_get_options_flow(config_entry: ConfigEntry) -> "HelpDraftHomeOptionsFlow":
        return HelpDraftHomeOptionsFlow()

    # -- step 1: how to pair ----------------------------------------------
    async def async_step_user(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        return self.async_show_menu(step_id="user", menu_options=["browser", "code"])

    async def async_step_browser(self, user_input: dict[str, Any] | None = None
                                 ) -> ConfigFlowResult:
        """B1: approve once in My Home after signing in with the browser."""
        errors: dict[str, str] = {}
        if user_input is not None:
            try:
                self._server_url = server_origin(user_input[CONF_SERVER_URL])
            except Fault:
                errors[CONF_SERVER_URL] = "invalid_url"
            else:
                self._method = "browser"
                return await self.async_step_scope()
        return self.async_show_form(step_id="browser", errors=errors, data_schema=vol.Schema({
            vol.Required(CONF_SERVER_URL, default=self._server_url or DEFAULT_SERVER_URL): str,
        }))

    async def async_step_code(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        """Fallback: the one-time code created in My Home."""
        errors: dict[str, str] = {}
        if user_input is not None:
            try:
                self._server_url = server_origin(user_input[CONF_SERVER_URL])
            except Fault:
                errors[CONF_SERVER_URL] = "invalid_url"
            try:
                self._code = pairing_code(user_input[CONF_PAIRING_CODE])
            except Fault:
                errors[CONF_PAIRING_CODE] = "invalid_code"
            if not errors:
                self._method = "code"
                return await self.async_step_scope()
        return self.async_show_form(step_id="code", errors=errors, data_schema=vol.Schema({
            vol.Required(CONF_SERVER_URL, default=self._server_url or DEFAULT_SERVER_URL): str,
            vol.Required(CONF_PAIRING_CODE): str,
        }))

    # -- re-pair an existing entry ----------------------------------------
    async def async_step_reconfigure(self, user_input: dict[str, Any] | None = None
                                     ) -> ConfigFlowResult:
        entry = self._get_reconfigure_entry()
        self._reconfigure_entry = entry
        errors: dict[str, str] = {}
        if user_input is not None:
            try:
                self._code = pairing_code(user_input[CONF_PAIRING_CODE])
            except Fault:
                errors[CONF_PAIRING_CODE] = "invalid_code"
            else:
                self._server_url = entry.data[CONF_SERVER_URL]
                self._scope_input = dict(entry.options)
                return await self.async_step_scope()
        return self.async_show_form(step_id="reconfigure", errors=errors,
                                    data_schema=vol.Schema({vol.Required(CONF_PAIRING_CODE): str}),
                                    description_placeholders={"server": entry.data[CONF_SERVER_URL]})

    # -- step 2: scope ------------------------------------------------------
    async def async_step_scope(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        errors: dict[str, str] = {}
        if user_input is not None:
            self._scope_input = dict(user_input)
            if not user_input.get(CONF_AREAS):
                errors[CONF_AREAS] = "no_areas"
            elif user_input.get(CONF_INCLUDE_SECURITY):
                return await self.async_step_security()
            else:
                self._scope_input[CONF_SECURITY_CATEGORIES] = []
                return await self._async_scope_done("scope")
        return self.async_show_form(
            step_id="scope", errors=errors,
            data_schema=_scope_schema(self.hass, self._scope_input),
            description_placeholders={"max": str(self._max())})

    # -- step 3: explicit security opt-in ---------------------------------
    async def async_step_security(self, user_input: dict[str, Any] | None = None
                                  ) -> ConfigFlowResult:
        errors: dict[str, str] = {}
        if user_input is not None:
            if user_input.get(CONF_SECURITY_CATEGORIES) and not user_input.get(CONF_CONSENT):
                errors[CONF_CONSENT] = "security_ack_required"
            else:
                self._scope_input[CONF_SECURITY_CATEGORIES] = list(
                    user_input.get(CONF_SECURITY_CATEGORIES) or [])
                return await self._async_scope_done("security")
        return self.async_show_form(step_id="security", errors=errors,
                                    data_schema=_security_schema(self._scope_input))

    def _max(self) -> int:
        return MAX_PROPOSAL if self._method == "browser" else max_entities(PROTOCOL_V2)

    def _scope_from_input(self) -> Scope:
        return Scope.from_options({
            CONF_AREAS: self._scope_input.get(CONF_AREAS) or [],
            CONF_DOMAINS: self._scope_input.get(CONF_DOMAINS) or [],
            CONF_SECURITY_CATEGORIES: self._scope_input.get(CONF_SECURITY_CATEGORIES) or []})

    async def _async_scope_done(self, step_id: str) -> ConfigFlowResult:
        if self._method == "browser":
            return await self._async_browser_start(step_id)
        return await self._async_claim(step_id)

    def _scope_error_form(self, step_id: str, errors: dict) -> ConfigFlowResult:
        if step_id == "security":
            return self.async_show_form(step_id="security", errors=errors,
                                        data_schema=_security_schema(self._scope_input))
        return self.async_show_form(step_id="scope", errors=errors,
                                    data_schema=_scope_schema(self.hass, self._scope_input),
                                    description_placeholders={"max": str(self._max())})

    # -- browser pairing (B1, ha-pairing/2) --------------------------------
    async def _async_browser_start(self, step_id: str) -> ConfigFlowResult:
        errors: dict[str, str] = {}
        try:
            scope = self._scope_from_input()
            proposal = build_proposal(ha_bridge.collect_candidates(self.hass), scope,
                                      dict(ha_bridge.area_choices(self.hass)),
                                      getattr(self.hass.config, "location_name", None))
            self._scope = scope
            if self._pairing is None:
                self._pairing = BrowserPairing(
                    self._server_url, ha_bridge.make_transport(self.hass),
                    connector=await ha_bridge.async_connector_info(self.hass),
                    policy_hash=policy_hash(scope), proposal=proposal)
            else:
                # A retry keeps the key (and its sequence and learned clock offset);
                # the new start supersedes any session the lost reply opened.
                self._pairing.proposal = proposal
                self._pairing.policy_hash = policy_hash(scope)
            await self._pairing.start(timeout=REQUEST_TIMEOUT)
        except TransportError:
            errors["base"] = "cannot_connect"
        except Fault as fault:
            errors["base"] = BROWSER_ERRORS.get(fault.code) or (
                "browser_unavailable" if fault.code == "setup_unavailable"
                else "browser_start_failed")
        if errors:
            return self._scope_error_form(step_id, errors)
        return await self.async_step_authorize()

    async def async_step_authorize(self, user_input: dict[str, Any] | None = None
                                   ) -> ConfigFlowResult:
        assert self._pairing is not None and self._pairing.session is not None
        if user_input is not None:
            # Only advances the flow; approval itself is checked in browser_done.
            return self.async_external_step_done(next_step_id="browser_done")
        if self._poll_task is None:
            self._poll_task = self.hass.async_create_background_task(
                self._async_wait_for_decision(), f"{DOMAIN} browser pairing")
        session = self._pairing.session
        return self.async_external_step(
            step_id="authorize", url=session["verification_uri_complete"],
            description_placeholders={"code": session["user_code"], "server": self._server_url,
                                      "fingerprint": fingerprint(self._pairing.signer.key_id)})

    async def _async_wait_for_decision(self) -> None:
        try:
            await self._pairing.wait_for_decision(timeout=REQUEST_TIMEOUT)
            self._outcome = "approved"
        except Fault as fault:
            self._outcome = fault.code
        except TransportError:
            self._outcome = "cannot_connect"
        try:
            await self.hass.config_entries.flow.async_configure(flow_id=self.flow_id,
                                                                user_input={})
        except UnknownFlow:
            pass  # The flow was closed meanwhile (async_remove handles the rest).

    async def async_step_browser_done(self, user_input: dict[str, Any] | None = None
                                      ) -> ConfigFlowResult:
        pairing = self._pairing
        if pairing is None or pairing.approved is None or self._outcome != "approved":
            return self.async_abort(reason={"denied": "browser_denied",
                                            "expired": "browser_expired"}.get(
                                                self._outcome or "", "browser_failed"))
        return await self.async_step_browser_finish()

    async def async_step_browser_finish(self, user_input: dict[str, Any] | None = None
                                        ) -> ConfigFlowResult:
        """Local check before anything is stored: whose account and home approved."""
        pairing = self._pairing
        assert pairing is not None and pairing.approved is not None
        summary = approved_summary(pairing.approved)
        errors: dict[str, str] = {}
        if user_input is not None:
            if not user_input.get(CONF_CONSENT):
                errors[CONF_CONSENT] = "consent_required"
            else:
                state = pairing.connector_state(self._server_url)
                state["declined"] = sorted({e["entity_id"] for e in pairing.proposal["entities"]}
                                           - {e["entity_id"] for e in state["selection"]})
                self._finished = True
                title = summary["home"] or TITLE
                return await self._async_finish(
                    state, title, f"Paired with Iconic Home through the browser ({title}, "
                    f"{_display_account_label(summary['account'])}); {summary['count']} entities approved, read-only.")
        labels = {c.entity_id: c.name for c in ha_bridge.collect_candidates(self.hass)}
        names = [labels.get(i["entity_id"], i["entity_id"]) for i in pairing.approved["selection"]]
        return self.async_show_form(
            step_id="browser_finish", errors=errors,
            data_schema=vol.Schema({vol.Required(CONF_CONSENT, default=False):
                                    selector.BooleanSelector()}),
            description_placeholders={
                "account": _display_account_label(summary["account"]), "home": summary["home"] or "—",
                "count": str(summary["count"]),
                "preview": ", ".join(names[:8]) + (" …" if len(names) > 8 else ""),
                "fingerprint": fingerprint(pairing.signer.key_id)})

    @callback
    def async_remove(self) -> None:
        """The flow ended. Stop polling; if Iconic Home already approved but the
        local owner closed the flow, withdraw that connection (signed)."""
        if self._poll_task is not None and not self._poll_task.done():
            self._poll_task.cancel()
        if self._pairing is not None and self._pairing.approved is not None and not self._finished:
            self.hass.async_create_background_task(self._async_withdraw(),
                                                   f"{DOMAIN} withdraw unfinished pairing")

    async def _async_withdraw(self) -> None:
        try:
            client = ConnectorClient(self._pairing.connector_state(self._server_url),
                                     ha_bridge.make_transport(self.hass),
                                     policy_hash=self._pairing.policy_hash,
                                     connector=self._pairing.connector)
            client.stop()
            await client.disconnect(timeout=DISCONNECT_TIMEOUT)
        except (Fault, TransportError):
            pass  # Best effort; the customer can end it in My Home.

    # -- step 4: local key + signed claim ---------------------------------
    async def _async_claim(self, step_id: str) -> ConfigFlowResult:
        errors: dict[str, str] = {}
        try:
            scope = self._scope_from_input()
            self._claim = None
            client = self._client
            if (client is not None and scope == self._scope and client.state["pending"] is not None
                    and client.state["pending"]["route"] == "claim"):
                # B3: the previous claim's reply was lost; resend the identical request.
                self._claim = await client.retry_claim(timeout=REQUEST_TIMEOUT)
            if self._claim is None:
                self._scope = scope
                self._client, self._claim = await self._async_new_claim(scope)
        except TransportError:
            errors["base"] = "cannot_connect"  # Keep the journal: the next try resends it.
        except Fault as fault:
            self._client = None
            errors["base"] = _error(fault)
        if errors:
            return self._scope_error_form(step_id, errors)
        return await self.async_step_confirm()

    async def _async_new_claim(self, scope: Scope) -> tuple[ConnectorClient, dict]:
        """Claim on ha-home-model/2; fall back to P1 only when the server has no v2 routes."""
        candidates = ha_bridge.collect_candidates(self.hass)
        transport = ha_bridge.make_transport(self.hass)
        selected = build_selection(candidates, scope, PROTOCOL_V2)
        client = ConnectorClient(
            new_state(self._server_url, selected, protocol=PROTOCOL_V2,
                      security_opt_in=security_opt_in(scope)),
            transport, policy_hash=policy_hash(scope),
            connector=await ha_bridge.async_connector_info(self.hass))
        self._client = client
        try:
            return client, await client.claim(self._code, timeout=REQUEST_TIMEOUT)
        except Fault as fault:
            if fault.code != "setup_unavailable" or fault.http_status not in (404, 405):
                raise
        # Not routed, so the code was not used: claim it on the frozen P1 routes.
        selected = build_selection(candidates, scope, P1_PROTOCOL)
        client = ConnectorClient(new_state(self._server_url, selected, protocol=P1_PROTOCOL),
                                 transport)
        self._client = client
        return client, await client.claim(self._code, timeout=REQUEST_TIMEOUT)

    # -- step 5: local confirmation ---------------------------------------
    async def async_step_confirm(self, user_input: dict[str, Any] | None = None
                                 ) -> ConfigFlowResult:
        assert self._client is not None and self._claim is not None
        errors: dict[str, str] = {}
        if user_input is not None:
            if not user_input.get(CONF_CONSENT):
                errors[CONF_CONSENT] = "consent_required"
            else:
                try:
                    if self._client.state["pending"] is not None:
                        await self._client.reconcile(timeout=REQUEST_TIMEOUT)
                    if self._client.state["pairing_state"] == "claimed":
                        await self._client.confirm(self._claim["challenge_id"],
                                                   self._claim["challenge_nonce"],
                                                   timeout=REQUEST_TIMEOUT)
                except TransportError:
                    errors["base"] = "cannot_connect"
                except Fault as fault:
                    errors["base"] = "code_expired" if fault.code == "expired" else "code_needs_new"
                if not errors:
                    return await self._async_finish(
                        self._client.state, self._claim["home_label"],
                        f"Paired with Iconic Home ({self._claim['home_label']}); "
                        f"{len(self._client.state['selection'])} entities selected, read-only. "
                        "Waiting for the confirmation in My Home.")
        state = self._client.state
        labels = {c.entity_id: c.name for c in ha_bridge.collect_candidates(self.hass)}
        names = [labels.get(item["entity_id"], item["entity_id"]) for item in state["selection"]]
        preview = ", ".join(names[:8]) + (" …" if len(names) > 8 else "")
        return self.async_show_form(
            step_id="confirm", errors=errors,
            data_schema=vol.Schema({vol.Required(CONF_CONSENT, default=False):
                                    selector.BooleanSelector()}),
            description_placeholders={
                "server": self._server_url, "account": _display_account_label(self._claim["account_label"]),
                "brand": self._claim["brand_label"], "home": self._claim["home_label"],
                "count": str(len(state["selection"])), "preview": preview,
                "key": state["key_id"][:12]})

    async def _async_finish(self, state: dict, home_label: str, message: str) -> ConfigFlowResult:
        state["paired_at"] = int(time.time())
        installation_id = state["installation_id"]
        await self.async_set_unique_id(installation_id)
        if self._reconfigure_entry is not None:
            self._abort_if_unique_id_mismatch(reason="different_home")
        existing = self._reconfigure_entry or self.hass.config_entries.async_entry_for_domain_unique_id(
            DOMAIN, installation_id)
        old_key = existing.data[CONF_STORE_KEY] if existing is not None else None
        store_key = f"{STORAGE_KEY_PREFIX}{installation_id}.{state['generation']}"
        if existing is not None:
            # Unload flushes the previous generation's completed local configuration writes.
            await self.hass.config_entries.async_unload(existing.entry_id)
            if (old_key != store_key and existing.data[CONF_SERVER_URL] == self._server_url
                    and existing.data[CONF_INSTALLATION_ID] == installation_id):
                prior = await ha_bridge.make_store(self.hass, old_key).async_load()
                if (isinstance(prior, dict) and prior.get("server_url") == self._server_url
                        and prior.get("installation_id") == installation_id
                        and type(prior.get("generation")) is int
                        and 0 < prior["generation"] < state["generation"]
                        and isinstance(prior.get("config_objects"), dict)):
                    # Keep local ownership and versions. New credentials and consent still apply.
                    state["config_objects"] = prior["config_objects"]
        # One store per pairing generation; the previous key is deleted below.
        await ha_bridge.make_store(self.hass, store_key).async_save(ha_bridge.snapshot_of(state))
        if old_key is not None and old_key != store_key:
            await ha_bridge.make_store(self.hass, old_key).async_remove()
        ha_bridge.logbook(self.hass, message)
        data = {CONF_SERVER_URL: self._server_url, CONF_INSTALLATION_ID: installation_id,
                CONF_STORE_KEY: store_key}
        options = self._scope.as_options()
        if existing is not None:
            return self.async_update_reload_and_abort(existing, unique_id=installation_id,
                                                      title=home_label, data=data,
                                                      options=options, reason="repaired")
        return self.async_create_entry(title=home_label or TITLE, data=data, options=options)


def _control_schema(defaults: dict) -> dict:
    """Local write policy (ha-home-model/2.1): off unless the owner turns it on here."""
    return {
        vol.Required(CONF_WRITES_ENABLED, default=bool(defaults.get(CONF_WRITES_ENABLED, False))):
            selector.BooleanSelector(),
        vol.Required(CONF_MAX_TIER, default=defaults.get(CONF_MAX_TIER) or "T1"):
            selector.SelectSelector(selector.SelectSelectorConfig(
                options=list(MAX_TIERS), mode=selector.SelectSelectorMode.LIST,
                translation_key=CONF_MAX_TIER)),
    }


class HelpDraftHomeOptionsFlow(OptionsFlow):
    """Change the local scope and write policy. Narrowing pauses uploads until a re-pair."""

    def __init__(self) -> None:
        self._input: dict = {}

    async def async_step_init(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        errors: dict[str, str] = {}
        if user_input is not None:
            self._input = dict(user_input)
            if not user_input.get(CONF_AREAS):
                errors[CONF_AREAS] = "no_areas"
            elif user_input.get(CONF_INCLUDE_SECURITY):
                return await self.async_step_security()
            else:
                self._input[CONF_SECURITY_CATEGORIES] = []
                return self._save()
        defaults = self._input or dict(self.config_entry.options)
        return self.async_show_form(step_id="init", errors=errors,
                                    data_schema=_scope_schema(self.hass, defaults).extend(
                                        {**_control_schema(defaults),
                                         vol.Optional(CONF_REALTIME_PILOT,
                                                      default=defaults.get(CONF_REALTIME_PILOT, False)):
                                             selector.BooleanSelector(),
                                         vol.Optional(CONF_DISCOVER_SKIPPED,
                                                      default=defaults.get(CONF_DISCOVER_SKIPPED, False)):
                                             selector.BooleanSelector()}),
                                    description_placeholders=self._placeholders())

    async def async_step_security(self, user_input: dict[str, Any] | None = None
                                  ) -> ConfigFlowResult:
        errors: dict[str, str] = {}
        if user_input is not None:
            if user_input.get(CONF_SECURITY_CATEGORIES) and not user_input.get(CONF_CONSENT):
                errors[CONF_CONSENT] = "security_ack_required"
            else:
                self._input[CONF_SECURITY_CATEGORIES] = list(
                    user_input.get(CONF_SECURITY_CATEGORIES) or [])
                return self._save()
        return self.async_show_form(step_id="security", errors=errors,
                                    data_schema=_security_schema(
                                        self._input or dict(self.config_entry.options)))

    def _save(self) -> ConfigFlowResult:
        scope = Scope.from_options({
            CONF_AREAS: self._input.get(CONF_AREAS) or [],
            CONF_DOMAINS: self._input.get(CONF_DOMAINS) or [],
            CONF_SECURITY_CATEGORIES: self._input.get(CONF_SECURITY_CATEGORIES) or [],
            CONF_WRITES_ENABLED: bool(self._input.get(CONF_WRITES_ENABLED, False)),
            CONF_MAX_TIER: self._input.get(CONF_MAX_TIER) or "T1"})
        options = scope.as_options()
        if self._input.get(CONF_DISCOVER_SKIPPED) is True:
            options[CONF_DISCOVER_SKIPPED] = True
        if self._input.get(CONF_REALTIME_PILOT) is True:
            options[CONF_REALTIME_PILOT] = True
        return self.async_create_entry(data=options)

    def _placeholders(self) -> dict[str, str]:
        data = getattr(self.config_entry, "runtime_data", None)
        paired = len(data.client.selected) if data is not None else 0
        protocol = data.client.protocol if data is not None else PROTOCOL_V2
        try:
            current = len(shareable(ha_bridge.collect_candidates(self.hass),
                                    Scope.from_options(self.config_entry.options), protocol))
        except Fault:
            current = 0
        return {"paired": str(paired), "current": str(current),
                "max": str(max_entities(protocol))}
