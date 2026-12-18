"""[2026-12-12 live ALP1] edge-ha WAN label mirroring in normalize().

Live failure (build ``efba4a75``, ALP1 18:53Z): the saved site carried
``wan_labels`` identical for both boxes, so the preconfig/mac render put
one label on two interfaces and the orchestrator rejected it —
"wan label 'LOCAL_INET' would render IDENTICALLY on both appliances".
Orono's proven pair is a MIRROR (ec01 [INET, INET2] / ec02 [INET2, INET]),
so a fully derivable mistake must never fail a build.
"""
from __future__ import annotations

from typing import Any

from pipeline import manifest as manifest_mod


def _doc(**labels: Any) -> dict[str, Any]:
    return {
        "site": {"code": "ALP1", "name": "Alpharetta-Taylor"},
        "lan": {"cidr": "192.168.228.0/24", "vlan": 228,
                "gateway": "192.168.228.1", "ec01_ip": "192.168.228.2",
                "ec02_ip": "192.168.228.3"},
        "deployment_type": "edge_ha",
        "wan_labels": labels or {"ec01": ["LOCAL_INET", "LOCAL_INET2"],
                                 "ec02": ["LOCAL_INET", "LOCAL_INET2"]},
    }


def test_identical_pairs_are_mirrored() -> None:
    out = manifest_mod.normalize(_doc())
    assert out["wan_labels"] == {"ec01": ["LOCAL_INET", "LOCAL_INET2"],
                                 "ec02": ["LOCAL_INET2", "LOCAL_INET"]}
    # the caller's document is untouched (normalize returns a deep copy)
    assert _doc()["wan_labels"]["ec02"] == ["LOCAL_INET", "LOCAL_INET2"]


def test_a_deliberate_asymmetry_is_left_alone() -> None:
    """One-link ec02, or a custom pair: operator intent wins."""
    once = {"ec01": ["MPLS_PRIMARY", "INET-BACKUP_2"],
            "ec02": ["INET-BACKUP_2"]}
    assert manifest_mod.normalize(_doc(**once))["wan_labels"] == once


def test_mirroring_keeps_distinct_custom_names() -> None:
    same = {"ec01": ["WAN_A", "WAN_B"], "ec02": ["WAN_A", "WAN_B"]}
    assert manifest_mod.normalize(_doc(**same))["wan_labels"] == {
        "ec01": ["WAN_A", "WAN_B"], "ec02": ["WAN_B", "WAN_A"]}


def test_single_label_pair_is_not_churned() -> None:
    one = {"ec01": ["LOCAL_INET"], "ec02": ["LOCAL_INET"]}
    assert manifest_mod.normalize(_doc(**one))["wan_labels"] == {
        "ec01": ["LOCAL_INET"], "ec02": ["LOCAL_INET"]}


def test_standalone_manifests_are_untouched() -> None:
    doc = _doc()
    doc["deployment_type"] = "standalone"
    assert manifest_mod.normalize(doc)["wan_labels"] == (
        _doc()["wan_labels"])


def test_traditional_ha_keeps_identical_pairs() -> None:
    doc = _doc()
    doc["deployment_type"] = "traditional_ha"
    assert manifest_mod.normalize(doc)["wan_labels"] == {
        "ec01": ["LOCAL_INET", "LOCAL_INET2"],
        "ec02": ["LOCAL_INET", "LOCAL_INET2"],
    }
