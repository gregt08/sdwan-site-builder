"""Server-side validation for SD-WAN Site Builder submissions.

Errors are returned as ``{site_index: {field: [msgs]}}``; warnings (rules that
must not block a save) use the same shape.  Reserved subnets / taken site codes
are hardcoded here as a seed list and extended at runtime from
``$DATA_DIR/seed.json`` when present (``data/seed.json`` in the repo).
"""
from __future__ import annotations

import ipaddress
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

from .schemas import (
    COUNTRIES,
    IDS_MODES,
    REGIONS,
    TIMEZONES,
    TIER_DISPLAYS,
    VrrpInstance,
    SiteInput,
    derived_vrrp_instance,
)

# ------------------------------------------------------------- seed (config)
SEED_SUBNETS: list[dict[str, str]] = [
    {"cidr": "192.168.3.0/24", "label": "Pittsgrove"},
    {"cidr": "192.168.248.0/24", "label": "Spring"},
    {"cidr": "192.168.249.0/24", "label": "Sunnyvale"},
    {"cidr": "192.168.253.0/24", "label": "Yoder"},
    {"cidr": "192.168.92.0/24", "label": "lab WAN INET segment"},
    {"cidr": "192.168.254.0/24", "label": "lab mgmt"},
    {"cidr": "169.254.0.0/16", "label": "HA links"},
]
SEED_TAKEN_CODES: list[str] = ["SPR1", "SUN1", "YOD1", "PITT1"]

#: Every accepted LAN must sit inside this supernet.
SUPERNET = ipaddress.ip_network("192.168.0.0/16")

CODE_RE = re.compile(r"^[A-Z0-9]{3,6}$")
COUNTRY_RE = re.compile(r"^[A-Z]{2}$")
#: WAN label names (issue #10): uppercase A-Z, digits, underscore, hyphen;
#: 2-32 characters each, 1-2 labels per appliance.
WAN_LABEL_RE = re.compile(r"^[A-Z0-9_-]{2,32}$")

IP_LABELS = {
    "gateway_ip": "Gateway IP",
    "ec01_ip": "EC01 IP",
    "ec02_ip": "EC02 IP",
}


def load_seed(data_dir: Path) -> dict[str, Any]:
    """Hardcoded seed, extended by ``$DATA_DIR/seed.json`` when it exists."""
    subnets: list[dict[str, str]] = [dict(s) for s in SEED_SUBNETS]
    codes: list[str] = list(SEED_TAKEN_CODES)

    path = Path(data_dir) / "seed.json"
    if path.is_file():
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            raw = {}
        if isinstance(raw, dict):
            seen = {s["cidr"] for s in subnets}
            for entry in raw.get("subnets", []) or []:
                cidr = str(entry.get("cidr", "")).strip()
                if cidr and cidr not in seen:
                    seen.add(cidr)
                    subnets.append(
                        {"cidr": cidr, "label": str(entry.get("label", ""))}
                    )
            seen_codes = set(codes)
            for code in raw.get("taken_codes", []) or []:
                code = str(code).strip()
                if code and code not in seen_codes:
                    seen_codes.add(code)
                    codes.append(code)

    return {"subnets": subnets, "taken_codes": codes}


def load_saved_index(data_dir: Path) -> list[dict[str, Any]]:
    """Index of persisted sites: ``[{code, cidr, vlan}, ...]``."""
    out: list[dict[str, Any]] = []
    sites_dir = Path(data_dir) / "sites"
    if not sites_dir.is_dir():
        return out
    for path in sorted(sites_dir.glob("*.json")):
        try:
            manifest = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):  # incl. JSONDecodeError, UnicodeDecodeError
            continue
        if not isinstance(manifest, dict):
            continue  # corrupt/foreign file must never break validation
        site = manifest.get("site") or {}
        lan = manifest.get("lan") or {}
        if not isinstance(site, dict) or not isinstance(lan, dict):
            continue
        code = site.get("code")
        if not code:
            continue
        out.append({"code": code, "cidr": lan.get("cidr"), "vlan": lan.get("vlan")})
    return out


def parse_lan(value: Any) -> tuple[ipaddress.IPv4Network | None, str | None]:
    """Return ``(network, None)`` or ``(None, error message)`` for a LAN spec."""
    text = "" if value is None else str(value).strip()
    if not text:
        return None, "LAN subnet is required"
    try:
        net = ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None, f"'{text}' is not a valid IPv4 network in CIDR notation"
    if net.version != 4:
        return None, "LAN subnet must be IPv4"
    if net.prefixlen != 24:
        return None, "LAN subnet must be a /24 (e.g. 192.168.10.0/24)"
    if not net.subnet_of(SUPERNET):
        return None, "LAN subnet must be inside 192.168.0.0/16"
    return net, None


def _resolve_ip(
    raw: str | None,
    net: ipaddress.IPv4Network,
    index: int,
) -> tuple[str | None, str | None]:
    """Validate one appliance IP; ``None`` input means 'derive host #index'."""
    if raw is None or not str(raw).strip():
        return str(net.network_address + index), None
    text = str(raw).strip()
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return None, f"'{text}' is not a valid IPv4 address"
    if ip.version != 4 or ip not in net:
        return None, f"{text} is outside {net}"
    if ip in (net.network_address, net.broadcast_address):
        return None, f"{text} is not a usable host address inside {net}"
    return str(ip), None


def validate_submission(
    sites: list[SiteInput], data_dir: Path
) -> tuple[dict[str, dict[str, list[str]]], dict[str, dict[str, list[str]]]]:
    """Validate a whole batch.

    Returns ``(errors, warnings)`` both shaped ``{site_index: {field: [msgs]}}``.
    """
    seed = load_seed(data_dir)
    saved = load_saved_index(data_dir)
    seed_codes = set(seed["taken_codes"])
    saved_codes = {entry["code"] for entry in saved}
    seed_nets = [
        (ipaddress.ip_network(entry["cidr"], strict=False), entry)
        for entry in seed["subnets"]
    ]

    errors: dict[str, dict[str, list[str]]] = {}
    warnings: dict[str, dict[str, list[str]]] = {}

    # Cross-site checks first so every duplicate is flagged on every side.
    parsed_lans: list[ipaddress.IPv4Network | None] = []
    lan_msgs: list[str | None] = []
    for site in sites:
        net, msg = parse_lan(site.lan_cidr)
        parsed_lans.append(net)
        lan_msgs.append(msg)

    code_counts = Counter(s.code for s in sites if s.code)
    vlan_counts = Counter(s.vlan for s in sites if s.vlan is not None)
    lan_counts = Counter(str(n) for n in parsed_lans if n is not None)

    for i, site in enumerate(sites):
        errs: dict[str, list[str]] = {}
        warns: dict[str, list[str]] = {}

        # ---------------------------------------------------------- identity
        if not site.name.strip():
            errs["name"] = ["Site name is required"]
        if not site.address.strip():
            errs["address"] = ["Full address is required"]

        code = site.code or ""
        if not code:
            errs["code"] = ["Site code is required"]
        elif not CODE_RE.fullmatch(code):
            errs["code"] = [
                "Site code must be 3-6 characters, uppercase alphanumeric (A-Z 0-9)"
            ]
        else:
            code_msgs: list[str] = []
            if code in seed_codes:
                code_msgs.append(f"site code '{code}' is already taken (reserved)")
            if code in saved_codes:
                code_msgs.append(f"site code '{code}' is already saved")
            if code_counts[code] > 1:
                code_msgs.append(
                    f"site code '{code}' is used more than once in this submission"
                )
            if code_msgs:
                errs["code"] = code_msgs

        if not COUNTRY_RE.fullmatch(site.country_code or ""):
            errs["country_code"] = ["Country code must be 2 uppercase letters (ISO-3166)"]
        if site.timezone not in TIMEZONES:
            errs["timezone"] = [
                f"timezone must be one of: {', '.join(TIMEZONES)}"
            ]
        if site.region not in REGIONS:
            errs["region"] = [f"region must be one of: {', '.join(REGIONS)}"]
        if site.base_license_tier not in TIER_DISPLAYS:
            errs["base_license_tier"] = [
                f"base license tier must be one of: {', '.join(TIER_DISPLAYS)}"
            ]

        # ---------------------------------------------------------- WAN labels
        # Issue #10: labels are names (LOCAL_INET, ...), 1-2 per appliance.
        wan_msgs: list[str] = []
        for appliance in ("ec01", "ec02"):
            labels = list(getattr(site.wan_labels, appliance, None) or [])
            if not 1 <= len(labels) <= 2:
                wan_msgs.append(
                    f"WAN {appliance}: provide 1-2 labels (got {len(labels)})"
                )
            for label in labels:
                if not WAN_LABEL_RE.fullmatch(label):
                    wan_msgs.append(
                        f"WAN {appliance}: '{label}' is invalid — labels are "
                        "2-32 characters of A-Z, 0-9, _ or -"
                    )
        if wan_msgs:
            errs["wan_labels"] = wan_msgs

        if site.lat is not None and not -90.0 <= site.lat <= 90.0:
            errs["lat"] = ["latitude must be between -90 and 90"]
        if site.lng is not None and not -180.0 <= site.lng <= 180.0:
            errs["lng"] = ["longitude must be between -180 and 180"]

        # ---------------------------------------------------------------- LAN
        net = parsed_lans[i]
        if net is None:
            errs["lan_cidr"] = [lan_msgs[i] or "invalid LAN subnet"]
        else:
            lan_msgs_out: list[str] = []
            cidr = str(net)
            for seed_net, meta in seed_nets:
                if net.overlaps(seed_net):
                    label = f" ({meta['label']})" if meta.get("label") else ""
                    lan_msgs_out.append(
                        f"LAN {cidr} overlaps reserved subnet {meta['cidr']}{label}"
                    )
            if lan_counts[cidr] > 1:
                lan_msgs_out.append(
                    f"LAN {cidr} is used by more than one site in this submission"
                )
            for entry in saved:
                if not entry.get("cidr"):
                    continue
                try:
                    saved_net = ipaddress.ip_network(entry["cidr"], strict=False)
                except ValueError:
                    continue
                if net.overlaps(saved_net):
                    lan_msgs_out.append(
                        f"LAN {cidr} overlaps saved site {entry['code']}"
                    )
            if lan_msgs_out:
                errs["lan_cidr"] = lan_msgs_out

        # --------------------------------------------------------------- VLAN
        vlan = site.vlan
        if vlan is None:
            errs["vlan"] = ["VLAN id is required"]
        elif not 1 <= vlan <= 4094:
            errs["vlan"] = ["VLAN id must be between 1 and 4094"]
        elif vlan_counts[vlan] > 1:
            errs["vlan"] = [
                f"VLAN {vlan} is used by more than one site in this submission"
            ]
        else:
            for entry in saved:
                if entry.get("vlan") == vlan:
                    errs["vlan"] = [
                        f"VLAN {vlan} already used by saved site {entry['code']}"
                    ]

        # --------------------------------------------------------- appliance IPs
        if net is not None:
            wanted: list[tuple[str, str, str | None, int]] = [
                ("gateway_ip", "Gateway IP", site.gateway_ip, 1),
                ("ec01_ip", "EC01 IP", site.ec01_ip, 2),
            ]
            if site.deployment_type != "standalone":
                wanted.append(("ec02_ip", "EC02 IP", site.ec02_ip, 3))
            resolved: dict[str, str] = {}
            for field, label, raw, index in wanted:
                ip, msg = _resolve_ip(raw, net, index)
                if msg:
                    errs[field] = [f"{label}: {msg}"]
                elif ip is not None:
                    resolved[field] = ip
            for (fa, ia), (fb, ib) in _pairs(resolved):
                if ia == ib:
                    errs.setdefault(fa, []).append(
                        f"{IP_LABELS[fa]} conflicts with {IP_LABELS[fb]} ({ia})"
                    )
                    errs.setdefault(fb, []).append(
                        f"{IP_LABELS[fb]} conflicts with {IP_LABELS[fa]} ({ia})"
                    )

        # ------------------------------------------ deployment type / VRRP
        # Issue #9: edge_ha and traditional_ha both need >= 1 VRRP instance
        # with a valid IPv4 VIP; standalone drops vrrp + ec02 entirely.
        if site.deployment_type in ("edge_ha", "traditional_ha"):
            vrrp_in = site.vrrp
            instances = list(vrrp_in.instances) if vrrp_in is not None else []
            vrrp_errs: list[str] = []
            if not instances:
                # v1-style HA payload without vrrp.instances: derive the
                # default LAN instance (UI parity) instead of rejecting —
                # bare {"edge_ha": true, "vrrp_group": N} keeps saving.
                try:
                    instances = [VrrpInstance(**derived_vrrp_instance(site))]
                except ValueError:
                    # unusable LAN CIDR (reported in its own field) — no
                    # default instance can be derived.
                    vrrp_errs.append(
                        f"{site.deployment_type} requires at least one "
                        "VRRP instance"
                    )
            for n, inst in enumerate(instances, start=1):
                where = f"VRRP instance {n} ({inst.side})"
                if inst.vlan is None:
                    vrrp_errs.append(f"{where}: VLAN is required")
                elif not 1 <= inst.vlan <= 4094:
                    vrrp_errs.append(f"{where}: VLAN must be between 1 and 4094")
                vip = str(inst.vip or "").strip()
                if not vip:
                    vrrp_errs.append(f"{where}: VIP is required (IPv4 address)")
                else:
                    try:
                        addr: ipaddress.IPv4Address | ipaddress.IPv6Address | None = (
                            ipaddress.ip_address(vip)
                        )
                    except ValueError:
                        addr = None
                    if addr is None or addr.version != 4:
                        vrrp_errs.append(
                            f"{where}: '{vip}' is not a valid IPv4 address"
                        )
                    elif inst.side == "lan":
                        # A LAN-side VIP must live inside the site's LAN
                        # subnet, exactly like gateway/ec01/ec02 (a VIP on
                        # another subnet would build a broken VRRP config).
                        # An unusable CIDR is reported in its own field.
                        try:
                            lan_net = ipaddress.ip_network(
                                str(site.lan_cidr).strip(), strict=False
                            )
                        except ValueError:
                            lan_net = None
                        if lan_net is not None and addr not in lan_net:
                            vrrp_errs.append(
                                f"{where}: lan-side VIP '{vip}' must be inside "
                                f"the LAN subnet {lan_net}"
                            )
                # group defaults to the instance VLAN
                group = inst.group if inst.group is not None else inst.vlan
                if group is not None and not 1 <= group <= 65535:
                    vrrp_errs.append(
                        f"{where}: VRRP group id must be between 1 and 65535"
                    )
            if vrrp_errs:
                errs["vrrp"] = vrrp_errs

            # priorities: vrrp block wins, legacy fields still accepted
            legacy = {
                "ec01_priority": site.ec01_priority,
                "ec02_priority": site.ec02_priority,
            }
            for field, default in (
                ("ec01_priority", 200),
                ("ec02_priority", 128),
            ):
                value = legacy[field]
                if vrrp_in is not None:
                    block_value = getattr(vrrp_in, field)
                    if block_value is not None:
                        value = block_value
                if value is None:
                    value = default
                if not 1 <= value <= 255:
                    errs[field] = [
                        f"{field.replace('_', ' ')} must be between 1 and 255"
                    ]
        # standalone: vrrp instances and legacy vrrp_group/priority junk are
        # dropped without validation (single-appliance semantics).

        # ----------------------------------------------------------- IDS / IPS
        if site.ids_mode not in IDS_MODES:
            errs["ids_mode"] = [
                f"IDS/IPS mode must be one of: {', '.join(IDS_MODES)}"
            ]
        elif site.ids_mode != "off" and not site.advanced_security_license:
            warns["ids_mode"] = ["IPS/IDS modes require the Advanced Security license"]

        if errs:
            errors[str(i)] = errs
        if warns:
            warnings[str(i)] = warns

    return errors, warnings


def _pairs(mapping: dict[str, str]):
    items = list(mapping.items())
    for a in range(len(items)):
        for b in range(a + 1, len(items)):
            yield items[a], items[b]
