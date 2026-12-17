"""Shared EVE-NG .unl XML helpers (defusedxml when available).

Provenance: ``sunnyvale-lab/transform_eve_identities.py`` parses labs with
``defusedxml.ElementTree`` and writes them back with ``indent(space='  ')``
plus a UTF-8 XML declaration — the same round-trip this module provides so
generated labs stay diff-friendly against the proven outputs.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any
from xml.etree.ElementTree import indent

try:  # preferred — installed in the project venv, blocks XXE/billion-laughs
    import defusedxml.ElementTree as ET
except ImportError:  # stdlib fallback: only ever parses LOCAL, trusted .unl
    # lab files we ourselves wrote; no untrusted XML crosses this boundary.
    import xml.etree.ElementTree as ET  # type: ignore[no-redef]

__all__ = ["parse_lab", "write_lab", "strip_site_prefix", "ET"]


def strip_site_prefix(name: str, site_name: str) -> str:
    """Strip a case-insensitive site name only at its original hyphen boundary."""
    if site_name:
        for index, char in enumerate(name):
            if char == "-" and name[:index].casefold() == site_name.casefold():
                return name[index + 1:]
    return name


def parse_lab(path: str | Path) -> Any:
    """Parse a .unl file into an ElementTree root (never ``None``)."""
    root = ET.parse(Path(path)).getroot()
    if root is None:  # pragma: no cover - ElementTree always returns a root
        raise ValueError(f"empty lab document: {path}")
    return root


def write_lab(tree, path: str | Path) -> None:
    """Write a parsed lab back with the proven formatting (2-space indent)."""
    indent(tree, space="  ")
    tree.write(str(path), encoding="utf-8", xml_declaration=True)
