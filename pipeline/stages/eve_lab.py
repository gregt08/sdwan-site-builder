"""Stage 1 — EVE-NG lab identity transform (pure XML, no network).

Parses the source lab ``.unl``, renames every node/network with the site
prefix, regenerates the lab uuid plus each qemu node's uuid/firstmac
deterministically, and writes ``out/<CODE>.unl`` + ``out/identity-map.json``.

Provenance:
- Token rename rules and the node roster — ``spr1/transform-plan.json``
  (Yoder-Taylor -> Spring-Taylor, node-by-node expected uuid/mac lineage).
- uuid/firstmac regeneration + sibling-lab collision assertion —
  ``sunnyvale-lab/transform_eve_identities.py`` (uuid4 there; uuid5 here so
  dry runs are byte-deterministic).
- HARD RULE: no bridge network is ever added and no network id is remapped
  (``spr1/plan.json`` lab.networks.remap = "NONE - keep ids 1-8 as-is";
  sunnyvale's 3-8 -> 10-15 remap proved unnecessary and is not ported).
  ``LAB-CORE`` (pnet2, id 1) is left untouched — it carries VLAN 254.
"""
from __future__ import annotations

from typing import Any

from xml.etree.ElementTree import ElementTree

from ..ctx import BuildContext
from ..eve_xml import parse_lab, write_lab
from . import StageIO, StageResult

STAGE = "eve_lab"


def run(ctx: BuildContext, io: StageIO) -> StageResult:
    """Transform the source lab into ``out/<CODE>.unl``."""
    if not ctx.source_lab.is_file():
        return StageResult(STAGE, False, [], f"source lab missing: {ctx.source_lab}")

    plan = ctx.identity_plan()
    if not plan.get("available"):
        return StageResult(STAGE, False, [], "source lab could not be parsed")

    root = parse_lab(ctx.source_lab)
    tree = ElementTree(root)  # stdlib class; elements come from defusedxml
    lab_name = root.get("name") or ctx.source_lab.stem
    tokens: list[tuple[str, str]] = [tuple(pair) for pair in plan["tokens"]]  # type: ignore[misc]
    changes: list[dict[str, Any]] = []

    # ------------------------------------------------------------- nodes
    expected = {entry["id"]: entry for entry in plan["nodes"]}
    seen_uuids: list[str] = []
    seen_macs: list[str] = []
    for node in root.iter("node"):
        node_id = node.get("id")
        entry = expected.get(node_id)
        if entry is None:
            return StageResult(
                STAGE, False, [],
                f"identity drift: unexpected node id {node_id!r} in source lab",
            )
        old_name = node.get("name") or ""
        node.set("name", entry["new_name"])
        change: dict[str, Any] = {
            "node_id": node_id,
            "old_name": old_name,
            "new_name": entry["new_name"],
        }
        if "new_uuid" in entry:
            if node.get("uuid") != entry.get("old_uuid"):
                return StageResult(
                    STAGE, False, [],
                    f"source identity drift for node {node_id}: uuid changed",
                )
            node.set("uuid", entry["new_uuid"])
            seen_uuids.append(entry["new_uuid"])
            change["old_uuid"] = entry["old_uuid"]
            change["new_uuid"] = entry["new_uuid"]
        if "new_firstmac" in entry:
            if (node.get("firstmac") or "").lower() != (entry.get("old_firstmac") or "").lower():
                return StageResult(
                    STAGE, False, [],
                    f"source identity drift for node {node_id}: firstmac changed",
                )
            node.set("firstmac", entry["new_firstmac"])
            seen_macs.append(entry["new_firstmac"])
            change["old_firstmac"] = entry["old_firstmac"]
            change["new_firstmac"] = entry["new_firstmac"]
        changes.append(change)

    # --------------------------------------------------------- lab uuid
    root.set("id", plan["lab_uuid"])
    root.set("name", ctx.name)  # lab title follows the site (transform-plan rename)

    # --------------------------------------------------------- networks
    network_ids_before = sorted(
        network.get("id") or "" for network in root.iter("network")
    )
    net_expected = {entry["id"]: entry for entry in plan["networks"]}
    for network in root.iter("network"):
        entry = net_expected.get(network.get("id"))
        if entry is None:
            return StageResult(
                STAGE, False, [],
                f"identity drift: unexpected network id {network.get('id')!r}",
            )
        old_name = network.get("name") or ""
        new_name = entry["new_name"]
        if new_name != old_name:
            network.set("name", new_name)
            changes.append({
                "network_id": network.get("id"),
                "old_name": old_name,
                "new_name": new_name,
            })

    # ------------------------------------------------------ sanity gates
    network_ids_after = sorted(network.get("id") or "" for network in root.iter("network"))
    if network_ids_after != network_ids_before:
        return StageResult(STAGE, False, [], "network ids changed — remap is forbidden")
    if len(list(root.iter("network"))) != len(plan["networks"]):
        return StageResult(STAGE, False, [], "bridge networks were added — forbidden")
    if not any("LAB-CORE" in (n.get("name") or "") for n in root.iter("network")):
        return StageResult(STAGE, False, [], "LAB-CORE network missing after transform")

    src_tokens = {old for old, _ in tokens if old}
    for element in list(root.iter("node")) + list(root.iter("network")):
        name = element.get("name") or ""
        for token in src_tokens:
            if token in name:
                return StageResult(
                    STAGE, False, [],
                    f"source token {token!r} remains in {name!r}",
                )

    if seen_uuids and len(set(seen_uuids)) != len(seen_uuids):
        return StageResult(STAGE, False, [], "regenerated uuids are not unique")
    if seen_macs and len(set(seen_macs)) != len(seen_macs):
        return StageResult(STAGE, False, [], "regenerated firstmacs are not unique")
    for sibling in sorted(ctx.source_lab.parent.glob("*.unl")):
        if sibling == ctx.source_lab or not sibling.is_file():
            continue
        text = sibling.read_text(encoding="utf-8", errors="replace").lower()
        for value in seen_uuids + seen_macs:
            if value.lower() in text:
                return StageResult(
                    STAGE, False, [],
                    f"identity collision in {sibling.name}: {value}",
                )

    # ------------------------------------------------------------ output
    lab_artifact = f"{ctx.code}.unl"
    write_lab(tree, io.out_dir / lab_artifact)
    identity_artifact = io.write_json("identity-map.json", {
        "site": ctx.name,
        "code": ctx.code,
        "lab_uuid": plan["lab_uuid"],
        "source_lab": str(ctx.source_lab),
        "source_lab_name": lab_name,
        "network_id_rule": plan["rules"]["network_id_rule"],
        "bridge_networks_added": 0,
        "changes": changes,
    })
    return StageResult(
        STAGE, True,
        [lab_artifact, identity_artifact],
        f"transformed {len(plan['nodes'])} nodes / {len(plan['networks'])} networks "
        f"-> {lab_artifact} (no bridge adds, no id remap)",
    )
