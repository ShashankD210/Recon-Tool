"""Explicit opt-in loader for trusted third-party Recon Tool plugins.

Plugins are Python code and run with the same OS permissions as Recon Tool.
Only load entry points from distributions you have independently reviewed.
No plugin is imported or executed unless its exact name is passed with --plugin.
"""
from __future__ import annotations

import copy
import json
import re
from importlib.metadata import entry_points

PLUGIN_GROUP = "recon_tool.plugins"
PLUGIN_NAME = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$")
MAX_PLUGIN_RESULT_BYTES = 64 * 1024


class PluginError(RuntimeError):
    """Raised when an explicitly requested plugin is unavailable or invalid."""


def run_plugins(report, requested_names):
    """Run only explicitly named installed entry points and return namespaced data."""
    names = list(dict.fromkeys(requested_names or []))
    if not names:
        return {}
    selected = {}
    for name in names:
        if not PLUGIN_NAME.fullmatch(name):
            raise PluginError("Invalid plugin name: {!r}".format(name))
        matches = [ep for ep in entry_points(group=PLUGIN_GROUP) if ep.name == name]
        if len(matches) != 1:
            raise PluginError(
                "Expected exactly one installed plugin named {!r}; found {}".format(
                    name, len(matches)
                )
            )
        selected[name] = matches[0]

    results = {}
    for name, entry_point in selected.items():
        try:
            plugin = entry_point.load()
            if not callable(plugin):
                raise TypeError("plugin entry point must resolve to a callable")
            value = plugin(copy.deepcopy(report))
            if not isinstance(value, dict):
                raise TypeError("plugin must return a dictionary")
            encoded = json.dumps(value, ensure_ascii=True, default=None)
            if len(encoded.encode("utf-8")) > MAX_PLUGIN_RESULT_BYTES:
                raise ValueError("plugin result exceeds 64 KiB")
            results[name] = value
        except Exception as exc:
            raise PluginError(
                "Plugin {!r} failed: {}".format(name, type(exc).__name__)
            ) from exc
    return results
