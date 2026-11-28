"""Light data shared by the local command executor and the managed-config validator."""

from collections.abc import Mapping

RGB_MODES = frozenset({"hs", "xy", "rgb", "rgbw", "rgbww"})
DIMMABLE_MODES = RGB_MODES | {"brightness", "color_temp", "white"}
RGB_CAPABILITY = "light.rgb"
KELVIN_BOUNDS = (2000, 6500)


def valid_rgb(value) -> bool:
    return (isinstance(value, (list, tuple)) and len(value) == 3
            and all(type(channel) is int and 0 <= channel <= 255 for channel in value))


def matching_color(requested, observed) -> bool:
    """Compare hue and saturation. The device reports intensity separately."""
    if not valid_rgb(requested) or not valid_rgb(observed):
        return False
    wanted_peak, actual_peak = max(requested), max(observed)
    if not wanted_peak or not actual_peak:
        return wanted_peak == actual_peak
    return all(abs(a / wanted_peak - b / actual_peak) <= 0.06
               for a, b in zip(requested, observed, strict=True))


def capability_record(index: int, state: Mapping | None) -> list | None:
    """Only capability metadata from an available selected light."""
    if state is None or state.get("state") in ("unavailable", "unknown"):
        return None
    attrs = state.get("attributes") or {}
    modes = attrs.get("supported_color_modes")
    if not modes:
        return None
    flags = 3 if RGB_MODES.intersection(modes) else int(bool(DIMMABLE_MODES.intersection(modes)))
    record = [index, flags]
    min_k, max_k = attrs.get("min_color_temp_kelvin"), attrs.get("max_color_temp_kelvin")
    if "color_temp" in modes and type(min_k) is int and type(max_k) is int:
        low, high = max(min_k, KELVIN_BOUNDS[0]), min(max_k, KELVIN_BOUNDS[1])
        if low <= high:
            record.extend([low, high])
    return record


def supports(state: Mapping | None, data: Mapping) -> bool:
    """Check settings against the live entity, before changing anything."""
    if state is None or state.get("state") in ("unavailable", "unknown"):
        return False
    attrs = state.get("attributes") or {}
    modes = attrs.get("supported_color_modes")
    if "rgb_color" in data and (not modes or not RGB_MODES.intersection(modes)):
        return False
    if modes and ("brightness_pct" in data or "brightness" in data) and not DIMMABLE_MODES.intersection(modes):
        return False
    if modes and "color_temp_kelvin" in data:
        minimum, maximum = attrs.get("min_color_temp_kelvin"), attrs.get("max_color_temp_kelvin")
        if ("color_temp" not in modes or type(minimum) is not int or type(maximum) is not int
                or not minimum <= data["color_temp_kelvin"] <= maximum):
            return False
    if data.get("transition", 0) > 0 and type(features := attrs.get("supported_features")) is int:
        return bool(features & 32)  # Home Assistant LightEntityFeature.TRANSITION.
    return True
