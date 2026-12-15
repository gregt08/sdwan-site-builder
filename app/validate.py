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
    HA_INTERFACE_NAMES,
    IDS_MODES,
    REGIONS,
    TIMEZONES,
    TIER_DISPLAYS,
    InterfaceInput,
    VrrpInstance,
    SiteInput,
    derived_interface_vrrp_instances,
    derived_vrrp_instance,
    effective_interface_names,
    interface_addresses,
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

#: Built-in reserved ranges (issue #18) — the lab segments no site LAN may
#: ever overlap.  Defined ONCE here (``$DATA_DIR/seed.json`` extends it at
#: runtime) and merged by :func:`reserved_entries`, which both the submission
#: validator and the live occupied-union (``app.options``) read, so the two
#: can never disagree about what "reserved" means.
#: - LAB-CORE 192.168.254.0/24 (mgmt + DNS + nexthop .1)
#: - WAN uplinks 192.168.92.0/24 (LOCAL_INET) and .93.0/24 (LOCAL_INET2)
#: - HA cross-connects 169.254.0.0/16 (proven /30s at .1.0 and .1.4)
RESERVED_SUBNETS: list[dict[str, str]] = [
    {"cidr": "192.168.254.0/24", "label": "LAB-CORE mgmt"},
    {"cidr": "192.168.2.0/24", "label": "UniFi Teleport"},
    {"cidr": "192.168.92.0/24", "label": "lab WAN uplink INET"},
    {"cidr": "192.168.93.0/24", "label": "lab WAN uplink INET2"},
    {"cidr": "169.254.0.0/16", "label": "HA links"},
]

#: Every accepted LAN must sit inside this supernet.
SUPERNET = ipaddress.ip_network("192.168.0.0/16")

CODE_RE = re.compile(r"^[A-Z0-9]{3,6}$")
COUNTRY_RE = re.compile(r"^[A-Z]{2}$")
#: WAN label names (issue #10): uppercase A-Z, digits, underscore, hyphen;
#: 2-32 characters each, 1-2 labels per appliance.
WAN_LABEL_RE = re.compile(r"^[A-Z0-9_-]{2,32}$")
#: EdgeConnect interface name (issue #30): the ``lan*``/``wan*`` + digits
#: form the picker offers (``lan0``…``wan3``) and the lab payloads use.
IFACE_NAME_RE = re.compile(r"^(lan|wan)\d+$")

IP_LABELS = {
    "gateway_ip": "Gateway IP",
    "ec01_ip": "EC01 IP",
    "ec02_ip": "EC02 IP",
}


def load_seed(
    data_dir: Path, *, diagnostics: list[str] | None = None,
) -> dict[str, Any]:
    """Extend the built-in seed with valid entries from the optional seed file."""
    if diagnostics is None:
        diagnostics = []
    subnets = [dict(s) for s in SEED_SUBNETS]
    codes = list(SEED_TAKEN_CODES)
    seed = {"subnets": subnets, "taken_codes": codes}

    path = Path(data_dir) / "seed.json"
    try:
        path.lstat()
    except FileNotFoundError:
        return seed
    except OSError:
        diagnostics.append("seed.json is unreadable")
        return seed
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        diagnostics.append("seed.json is unreadable or invalid JSON")
        return seed
    if not isinstance(raw, dict):
        diagnostics.append("seed.json is not an object")
        return seed

    rows = raw.get("subnets", [])
    if not isinstance(rows, list):
        diagnostics.append("seed.json has a malformed subnets list")
        rows = []
    seen = {s["cidr"] for s in subnets}
    for index, entry in enumerate(rows):
        cidr = entry.get("cidr") if isinstance(entry, dict) else None
        normalized, invalid = _normalize_claim_cidr(cidr)
        if normalized is None or invalid:
            diagnostics.append(f"seed.json subnet at index {index} has no valid IPv4 CIDR")
            continue
        cidr = cidr.strip()
        if cidr not in seen:
            seen.add(cidr)
            subnets.append({"cidr": cidr, "label": str(entry.get("label", ""))})
    taken_codes = raw.get("taken_codes", [])
    if not isinstance(taken_codes, list):
        diagnostics.append("seed.json has a malformed taken_codes list")
        taken_codes = []
    for value in taken_codes:
        code = str(value).strip()
        if code and code not in codes:
            codes.append(code)

    return seed


def _normalize_claim_cidr(raw: Any) -> tuple[str | None, bool]:
    """Normalize one IPv4 subnet claim.

    Returns ``(cidr, invalid)`` where *cidr* is the canonical network string
    (gateway-form input such as ``192.168.40.1/24`` becomes
    ``192.168.40.0/24``) and *invalid* marks non-empty text that does not
    specify an IPv4 network with an explicit prefix or netmask. Blank input
    is simply an absent claim.
    """
    text = "" if raw is None else str(raw).strip()
    if not text:
        return None, False
    if "/" not in text:
        return text, True
    try:
        net = ipaddress.ip_network(text, strict=False)
    except ValueError:
        return text, True
    if net.version != 4:
        return text, True
    return str(net), False


def load_saved_index(
    data_dir: Path, *, diagnostics: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Index every persisted LAN claim: ``[{code, cidr, vlan, provenance}]``.

    Both the primary legacy ``manifest.lan`` block and every LAN row in
    ``manifest.interfaces[]`` (``role == "lan"``) are returned.  Duplicate
    rows for the same site + normalized CIDR are collapsed into one logical
    claim while preserving every contributing field/interface in
    ``provenance``.  Gateway-form CIDRs are normalized with ``strict=False``;
    invalid non-empty CIDRs are carried with ``invalid: True`` so the
    availability evaluator can fail closed rather than silently dropping a
    corrupted saved claim. Structural and read errors are appended to
    *diagnostics* when supplied.
    """
    out: list[dict[str, Any]] = []
    by_key: dict[tuple[str, str, bool], dict[str, Any]] = {}
    sites_dir = Path(data_dir) / "sites"
    if diagnostics is None:
        diagnostics = []
    try:
        paths = sorted(sites_dir.iterdir())
    except FileNotFoundError:
        return out
    except OSError:
        diagnostics.append("saved manifest directory is unreadable")
        return out
    for path in paths:
        if path.suffix != ".json":
            continue
        try:
            manifest = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError, RecursionError):
            diagnostics.append(f"saved manifest {path.name} is unreadable or invalid JSON")
            continue
        if not isinstance(manifest, dict):
            diagnostics.append(f"saved manifest {path.name} is not an object")
            continue
        site = manifest.get("site")
        code = site.get("code") if isinstance(site, dict) else None
        identified = code == path.stem and CODE_RE.fullmatch(path.stem) is not None
        if not identified:
            diagnostics.append(f"saved manifest {path.name} has an invalid site code or a code that does not match its filename")
            code = path.stem
        lan = manifest.get("lan", {})
        if not isinstance(lan, dict):
            diagnostics.append(f"saved manifest {path.name} has a malformed lan block")
            lan = {}
        rows: list[tuple[Any, Any, dict[str, Any]]] = [
            (
                lan.get("cidr"),
                lan.get("vlan"),
                {"field": "lan", "vlan": lan.get("vlan")},
            )
        ]
        interfaces = manifest.get("interfaces", [])
        if not isinstance(interfaces, list):
            diagnostics.append(f"saved manifest {path.name} has a malformed interfaces list")
        if isinstance(interfaces, list):
            for index, iface in enumerate(interfaces):
                if not isinstance(iface, dict):
                    diagnostics.append(f"saved manifest {path.name} has a malformed interface at index {index}")
                    continue
                role = iface.get("role")
                if role == "wan":
                    continue
                if role != "lan":
                    diagnostics.append(f"saved manifest {path.name} has an unknown interface role at index {index}")
                name = str(iface.get("name") or "").strip()
                prov: dict[str, Any] = {
                    "field": "interfaces",
                    "interface": name or f"lan{index}",
                    "vlan": iface.get("vlan"),
                }
                rows.append((iface.get("cidr"), iface.get("vlan"), prov))

        for raw_cidr, vlan, provenance in rows:
            cidr, invalid = _normalize_claim_cidr(raw_cidr)
            if cidr is None and provenance["field"] == "lan" and len(rows) > 1:
                continue
            key = (code, cidr or "", identified)
            existing = by_key.get(key)
            if existing is not None:
                existing["provenance"].append(dict(provenance))
                if existing.get("vlan") is None and vlan is not None:
                    existing["vlan"] = vlan
                continue
            entry: dict[str, Any] = {
                "code": code,
                "cidr": cidr,
                "vlan": vlan,
                "provenance": [dict(provenance)],
            }
            if not identified:
                entry["unidentified"] = True
            if invalid:
                entry["invalid"] = True
            by_key[key] = entry
            out.append(entry)
    return out


def reserved_entries(
    data_dir: Path | None, *, diagnostics: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Every reserved/seeded subnet as an occupied entry.

    ``$DATA_DIR/seed.json`` labels win over the built-in
    :data:`RESERVED_SUBNETS` constants; both are merged here (one source of
    truth) so the submission validator and the live occupied union used by
    ``GET /api/validate/lan`` can never disagree.  Entries are shaped
    ``{"cidr", "label", "source": "reserved"}`` with a normalized CIDR.
    """
    seed_subnets = (
        SEED_SUBNETS if data_dir is None else load_seed(data_dir, diagnostics=diagnostics)["subnets"]
    )
    return _reserved_entries(seed_subnets)


def _reserved_entries(seed_subnets: list[dict[str, Any]]) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    seen: set[str] = set()
    for group in (seed_subnets, RESERVED_SUBNETS):
        for item in group:
            raw = str((item or {}).get("cidr") or "").strip()
            if not raw:
                continue
            try:
                net = ipaddress.ip_network(raw, strict=False)
            except ValueError:
                continue  # a foreign/bad seed.json entry must never break validation
            if net.version != 4:
                continue
            key = str(net)
            if key in seen:
                continue
            seen.add(key)
            entries.append(
                {"cidr": key, "label": str(item.get("label") or ""), "source": "reserved"}
            )
    return entries


def disk_evidence(
    data_dir: Path, excluded: set[str], *, diagnostics: list[str] | None = None,
) -> tuple[list[dict[str, Any]], list[str], list[dict[str, Any]]]:
    """Read each disk source once for subnet, VLAN and code checks."""
    seed = load_seed(data_dir, diagnostics=diagnostics)
    saved = [
        entry for entry in load_saved_index(data_dir, diagnostics=diagnostics)
        if entry.get("unidentified") or str(entry.get("code") or "").upper() not in excluded
    ]
    return _reserved_entries(seed["subnets"]), seed["taken_codes"], saved


def conflict_message(entry: dict[str, Any], cidr: str) -> str:
    """Human-readable overlap message that names the owning source."""
    source = str(entry.get("source") or "reserved")
    label = str(entry.get("label") or "")
    where = str(entry.get("cidr") or "")
    if source == "saved":
        return f"LAN {cidr} overlaps saved site {label}"
    if source == "unifi":
        return f"LAN {cidr} overlaps UniFi network {label} ({where})"
    if source == "orchestrator":
        return f"LAN {cidr} overlaps Orchestrator LAN {label} ({where})"
    suffix = f" ({label})" if label else ""
    return f"LAN {cidr} overlaps reserved subnet {where}{suffix}"


def live_list(options: dict[str, Any] | None, key: str, fallback: list[str]) -> list[str]:
    """Live option list for *key* when the source is up, else the static list.

    ``app.options`` only passes a key once its authoritative source answered,
    so an offline/unconfigured Orchestrator keeps the historic static lists
    (issues #16/#17: statics are the fallback, never the first choice).
    """
    values = (options or {}).get(key)
    if isinstance(values, (list, tuple)) and values:
        return [str(v) for v in values]
    return list(fallback)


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


def parse_wan(value: Any) -> tuple[ipaddress.IPv4Network | None, str | None]:
    """WAN interface subnet (issue #15): any IPv4 /24, NO supernet/reserved
    gate — lab WANs legitimately live inside the reserved ranges."""
    text = "" if value is None else str(value).strip()
    if not text:
        return None, "WAN subnet is required"
    try:
        net = ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None, f"'{text}' is not a valid IPv4 network in CIDR notation"
    if net.version != 4:
        return None, "WAN subnet must be IPv4"
    if net.prefixlen != 24:
        return None, "WAN subnet must be a /24 (e.g. 192.168.92.0/24)"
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


def _vrrp_lan_cidr(site: SiteInput) -> str:
    """The LAN subnet a lan-side VIP must sit inside (issue #15).

    First LAN interface in interface mode (the legacy ``lan_cidr`` field may
    be blank there), the legacy field otherwise — so the historic check keeps
    its exact wording and behaviour.
    """
    if site.interfaces is not None:
        for iface in site.interfaces:
            if iface.role == "lan":
                return str(iface.cidr)
        return ""
    return str(site.lan_cidr)


def availability_unknown_message(
    cidr: Any, availability: dict[str, Any] | None
) -> str:
    """Clear fail-closed reason used when evidence cannot prove a LAN free."""
    reasons = []
    if isinstance(availability, dict):
        reasons = [str(r) for r in (availability.get("reasons") or []) if r]
    detail = "; ".join(reasons) if reasons else "availability evidence is incomplete"
    return (
        f"LAN {cidr} availability is UNKNOWN — cannot confirm it is free "
        f"({detail})"
    )


def find_conflicts(
    net: ipaddress.IPv4Network, occupied: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    conflicts = []
    for entry in occupied:
        cidr, invalid = _normalize_claim_cidr(entry.get("cidr"))
        if cidr and not invalid and net.overlaps(ipaddress.IPv4Network(cidr)):
            conflicts.append({
                "source": entry.get("source") or "reserved",
                "cidr": cidr,
                "label": str(entry.get("label") or ""),
            })
    return conflicts


def classify_lan(
    net: ipaddress.IPv4Network,
    occupied: list[dict[str, Any]],
    availability: dict[str, Any] | None,
) -> tuple[list[dict[str, Any]], list[str]]:
    conflicts = find_conflicts(net, occupied)
    messages = [conflict_message(conflict, str(net)) for conflict in conflicts]
    if not conflicts and availability is not None and not availability["complete"]:
        messages.append(availability_unknown_message(net, availability))
    return conflicts, messages


def _validate_interfaces(
    site: SiteInput,
    rows: list[tuple[InterfaceInput, ipaddress.IPv4Network | None, str | None]],
    *,
    lan_claims: list[dict[str, Any]],
    wan_claims: list[dict[str, Any]],
    saved: list[dict[str, Any]],
    occupied: list[dict[str, Any]],
    lan_counts: dict[str, int],
    vlan_sites: dict[int, set[int]],
    options: dict[str, Any] | None,
    standalone: bool,
    availability: dict[str, Any] | None = None,
) -> dict[str, list[str]]:
    """Interface-mode rules (issue #15) — replaces the legacy LAN/VLAN/IP blocks.

    Returns ``{"interfaces": [msgs]}`` (``{}`` when clean); every message is
    prefixed with ``interface N (role)``.  LAN rows get the full
    reserved/saved/occupied treatment inside ``192.168.0.0/16``; WAN rows
    accept any /24 and skip ONLY the reserved list (lab WANs live there).
    DHCP + VRRP, duplicate addresses, duplicate VLANs and the WAN label gate
    apply to every row.
    """
    if not rows:
        return {"interfaces": ["at least one interface is required"]}

    msgs: list[str] = []

    # ------------------------------------------------ interface names (#30)
    # Pre-pass over the RESOLVED names (:func:`app.schemas.effective_interface_names`
    # — the very function the manifest build runs, so a saved manifest and a
    # rejected submission can never disagree).  Blank rows already resolved to
    # the first free ``lan{N}``/``wan{N}`` of their role, so only what the
    # user actually picked can fail: format, role prefix, then per-site
    # duplicates (every row sharing a name is flagged, like duplicate VLANs).
    resolved_names = effective_interface_names(
        [iface for iface, _n, _e in rows], site.deployment_type
    )
    reserved_names = HA_INTERFACE_NAMES.get(site.deployment_type, set())
    name_counts = Counter(resolved_names)
    for number, ((iface, _net, _err), name) in enumerate(
        zip(rows, resolved_names), start=1
    ):
        where = f"interface {number} ({iface.role})"
        if not IFACE_NAME_RE.fullmatch(name):
            msgs.append(
                f"{where}: interface name '{name}' must look like lan0 or wan1"
            )
        elif not name.startswith(iface.role):
            # role prefix only makes sense once the format check passed
            # (``foobar`` has no lan/wan prefix to compare against).
            msgs.append(
                f"{where}: interface name '{name}' does not match role "
                f"'{iface.role}'"
            )
        # The two checks below are INDEPENDENT of the role-prefix verdict
        # above: a duplicated or HA-reserved name is reported on its own,
        # even when the role prefix is wrong (or the format is off), so one
        # bad row never hides another problem behind an elif chain.
        if name_counts[name] > 1:
            msgs.append(
                f"{where}: interface name '{name}' is used by more than one "
                "interface of this site"
            )
        if name in reserved_names:
            msgs.append(
                f"{where}: interface name '{name}' is reserved for the "
                f"{site.deployment_type} HA link"
            )

    vlan_in_site = Counter(
        iface.vlan for iface, _net, _err in rows if iface.vlan is not None
    )
    #: [Greg 2026-12-09] WAN rows deliberately ride shared house VLANs
    #: (e.g. the UniFi LAB-DMZ transit) — VLAN uniqueness is a LAN rule.
    vlan_lan_in_site = Counter(
        iface.vlan for iface, _net, _err in rows
        if iface.role == "lan" and iface.vlan is not None
    )
    label_authority = live_list(options, "wan_labels", [])
    #: ip -> [(row number, role, field)] for the per-site duplicate check
    owners: dict[str, list[tuple[int, str, str]]] = {}
    first_lan_seen = False
    has_lan = False

    for number, (iface, net, parse_err) in enumerate(rows, start=1):
        where = f"interface {number} ({iface.role})"
        if iface.role == "lan":
            has_lan = True
        if parse_err:
            msgs.append(f"{where}: {parse_err}")
            continue  # unusable subnet — every check below needs it
        # [Greg 2026-12-09] a DHCP WAN row may carry NO subnet (row
        # building yields net=None with no parse error): all addressing
        # checks are skipped for it — label and VLAN checks still run.
        if net is None:
            assert iface.dhcp, (
                "non-DHCP row without a subnet must never parse clean"
            )

        # -------------------------------------------------- addressing rules
        if iface.dhcp and iface.vrrp:
            msgs.append(
                f"{where}: DHCP and VRRP cannot be combined on one interface"
            )
        if iface.role == "lan" and not first_lan_seen:
            first_lan_seen = True
            if iface.dhcp:
                msgs.append(f"{where}: the first LAN interface must be static")

        # ------------------------------------------------------ WAN labels
        # Issue #10/#17 rules, gated on the LIVE list exactly like the
        # wan_labels pair above (offline Orchestrator -> format check only).
        if iface.role == "wan":
            label = str(iface.label or "").strip()
            if not label:
                msgs.append(f"{where}: WAN label is required")
            elif not WAN_LABEL_RE.fullmatch(label):
                msgs.append(
                    f"{where}: '{label}' is invalid — labels are "
                    "2-32 characters of A-Z, 0-9, _ or -"
                )
            elif label_authority and label not in label_authority:
                msgs.append(
                    f"{where}: label '{label}' is not defined in the Orchestrator"
                )

        # -------------------------------------------------- subnet conflicts
        if net is not None:
            # (a DHCP WAN with no subnet has nothing to conflict with)
            cidr = str(net)
            is_lan = iface.role == "lan"
            _, messages = classify_lan(
                net, lan_claims if is_lan else wan_claims,
                availability if is_lan else None,
            )
            msgs.extend(f"{where}: {message}" for message in messages)
            if is_lan and lan_counts.get(cidr, 0) > 1:
                msgs.append(
                    f"{where}: LAN {cidr} is used by more than one site "
                    "in this submission"
                )

        # ------------------------------------------------------------- VLAN
        vlan = iface.vlan
        if vlan is None:
            msgs.append(f"{where}: VLAN id is required")
        elif not 1 <= vlan <= 4094:
            msgs.append(f"{where}: VLAN id must be between 1 and 4094")
        else:
            # [Greg 2026-12-09] WANs may deliberately ride shared house
            # VLANs (UniFi transit like LAB-DMZ); uniqueness is a LAN rule.
            # A WAN sharing a VLAN with this site's OWN LAN is still broken.
            if vlan_in_site[vlan] > 1 and vlan_lan_in_site[vlan] >= 1:
                msgs.append(
                    f"{where}: VLAN {vlan} is used by more than one interface "
                    "of this site"
                )
            if iface.role != "lan":
                pass  # WAN rows may share house VLANs by design
            else:
                if len(vlan_sites.get(vlan, ())) > 1:
                    msgs.append(
                        f"{where}: VLAN {vlan} is used by more than one site in "
                        "this submission"
                    )
                else:
                    saved_owner = next(
                        (entry for entry in saved if entry.get("vlan") == vlan),
                        None,
                    )
                    if saved_owner is not None:
                        msgs.append(
                            f"{where}: VLAN {vlan} already used by saved site "
                            f"{saved_owner['code']}"
                        )
                    else:
                        unifi_owner = next(
                            (
                                entry
                                for entry in occupied
                                if entry.get("source") == "unifi"
                                and entry.get("vlan") == vlan
                            ),
                            None,
                        )
                        if unifi_owner is not None:
                            unifi_label = unifi_owner.get("label") or "unnamed"
                            msgs.append(
                                f"{where}: VLAN {vlan} already used by UniFi "
                                f"network {unifi_label}"
                            )

        # --------------------------------------------------------- addresses
        # Appliance IPs are derived (:func:`interface_addresses`); only a LAN
        # gateway override is user input, and it must stay a usable host.
        if net is not None:
            # (a DHCP WAN with no subnet has no derived addresses)
            addrs = dict(interface_addresses(iface))
            if iface.role == "lan":
                gateway, gw_err = _resolve_ip(iface.gateway, net, 1)
                if gw_err:
                    msgs.append(f"{where}: Gateway: {gw_err}")
                elif gateway is not None:
                    addrs["gateway"] = gateway
            if standalone:
                addrs.pop("ec02_ip", None)  # no second appliance
            for field, ip in addrs.items():
                owners.setdefault(ip, []).append(
                    (number, iface.role, field)
                )

    if not has_lan:
        msgs.append("at least one LAN interface is required")

    # [ALP1 2026-12-09, run 5a51fd91] the orchestrator refuses an
    # inline-router deployment with no WAN side ("Must provide both LAN
    # side and WAN side interfaces for inline router mode") — a spec the
    # orch will certainly reject must fail HERE, before any live call.
    # The legacy field path can't hit this (wan_labels derive the WAN
    # side); only interface mode can, and its rows are the truth.
    if rows and not any(iface.role == "wan"
                       for iface, _net, _err in rows):
        msgs.append(
            "at least one WAN interface is required — the orchestrator "
            "refuses a LAN-only inline-router deployment"
        )

    # --------------------------------------- per-site duplicate addresses
    # Two rows on one subnet (or a gateway override landing on a derived
    # host) collide here — every derived address of the site is checked.
    for ip, who in owners.items():
        for other in who[1:]:
            msgs.append(
                f"duplicate address {ip} — interface {who[0][0]} "
                f"({who[0][1]}) {who[0][2]} and interface {other[0]} "
                f"({other[1]}) {other[2]}"
            )

    return {"interfaces": msgs} if msgs else {}


def validate_submission(
    sites: list[SiteInput],
    data_dir: Path,
    *,
    options: dict[str, Any] | None = None,
    occupied: list[dict[str, Any]] | None = None,
    exclude_codes: set[str] | frozenset[str] = frozenset(),
    availability: dict[str, Any] | None = None,
) -> tuple[dict[str, dict[str, list[str]]], dict[str, dict[str, list[str]]]]:
    """Validate a whole batch.

    Returns ``(errors, warnings)`` both shaped ``{site_index: {field: [msgs]}}``.

    When supplied, availability already includes the edit exclusions and
    all disk evidence. Reuse it for every check, including codes and VLANs.
    Legacy callers passing only occupied get disk evidence here.

    ``exclude_codes`` (issue #35) removes saved sites from the saved-site
    union AND from the Mist code collision check — the edit endpoint passes
    the code being edited so re-saving a site is never reported as a
    conflict with itself (own LAN/VLAN/code all stay legal).  Every other
    saved site, reserved range and live network still is.
    """
    excluded = {str(code).upper() for code in exclude_codes}
    if availability is None:
        reserved, seed_codes, saved = disk_evidence(data_dir, excluded)
        lan_claims = [
            *reserved,
            *(dict(row, source="saved", label=row["code"]) for row in saved),
            *(row for row in (occupied or []) if row.get("source") not in ("reserved", "saved")),
        ]
    else:
        seed_codes = availability["seed_codes"]
        saved = availability["saved"]
        lan_claims = availability["occupied"]
    saved_codes = {entry["code"] for entry in saved}
    wan_claims = [row for row in lan_claims if row.get("source") != "reserved"]
    # Issue #35: a site being edited already carries its own code in Mist —
    # excluding it from the collision set keeps the edit savable (the code
    # itself cannot change, so the site still owns that Mist entry).
    mist_codes = {
        code for code in live_list(options, "mist_codes", [])
        if str(code).upper() not in excluded
    }
    mist_names = set(live_list(options, "mist_names", []))

    errors: dict[str, dict[str, list[str]]] = {}
    warnings: dict[str, dict[str, list[str]]] = {}

    # Cross-site checks first so every duplicate is flagged on every side.
    parsed_lans: list[ipaddress.IPv4Network | None] = []
    lan_msgs: list[str | None] = []
    for site in sites:
        net, msg = parse_lan(site.lan_cidr)
        parsed_lans.append(net)
        lan_msgs.append(msg)

    # Interface mode (issue #15): parse every interface row up front too, so
    # the counters below see BOTH modes at once — a legacy site and an
    # interface site must still collide with each other.
    parsed_ifaces: list[
        list[tuple[InterfaceInput, ipaddress.IPv4Network | None, str | None]]
    ] = []
    for site in sites:
        rows: list[tuple[InterfaceInput, ipaddress.IPv4Network | None, str | None]] = []
        if site.interfaces is not None:
            for iface in site.interfaces:
                if iface.role == "lan":
                    iface_net, iface_msg = parse_lan(iface.cidr)
                else:
                    if iface.dhcp and not str(iface.cidr or "").strip():
                        # [Greg 2026-12-09] a DHCP WAN needs NO subnet —
                        # the lease learns its addressing; a PROVIDED
                        # cidr is still validated.
                        iface_net, iface_msg = None, None
                    else:
                        iface_net, iface_msg = parse_wan(iface.cidr)
                rows.append((iface, iface_net, iface_msg))
        parsed_ifaces.append(rows)

    code_counts = Counter(s.code for s in sites if s.code)
    # Effective VLANs: the interface rows in interface mode, the legacy field
    # otherwise (interface mode replaces the legacy VLAN block entirely).
    # LAN-only variants drive the uniqueness checks: WANs may share a house
    # VLAN (UniFi transit) across sites and across the HA pair.
    effective_lan_vlans: list[list[int]] = [
        [iface.vlan for iface, _net, _err in rows
         if iface.role == "lan" and iface.vlan is not None]
        if site.interfaces is not None
        else ([site.vlan] if site.vlan is not None else [])
        for site, rows in zip(sites, parsed_ifaces)
    ]
    vlan_counts = Counter(v for vlans in effective_lan_vlans for v in vlans)
    vlan_sites: dict[int, set[int]] = {}
    for site_index, vlans in enumerate(effective_lan_vlans):
        for vlan_id in vlans:
            vlan_sites.setdefault(vlan_id, set()).add(site_index)
    # LAN subnets owned per site: interface LAN rows + legacy single LANs.
    lan_owners: dict[str, set[int]] = {}
    for site_index, site in enumerate(sites):
        if site.interfaces is not None:
            cidrs = {
                str(net)
                for iface, net, _err in parsed_ifaces[site_index]
                if net is not None and iface.role == "lan"
            }
        else:
            cidrs = (
                {str(parsed_lans[site_index])}
                if parsed_lans[site_index] is not None
                else set()
            )
        for cidr in cidrs:
            lan_owners.setdefault(cidr, set()).add(site_index)
    lan_counts = {cidr: len(owners) for cidr, owners in lan_owners.items()}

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
            # Issue #16: live Mist org inventory (collision feedback) — only
            # enforced when the Mist source actually answered.
            if code in mist_codes:
                errs.setdefault("code", []).append(
                    f"site code '{code}' already exists in Mist"
                )
        if site.name.strip() and site.name.strip() in mist_names:
            warns.setdefault("name", []).append(
                f"site name '{site.name.strip()}' already exists in Mist"
            )

        if not COUNTRY_RE.fullmatch(site.country_code or ""):
            errs["country_code"] = ["Country code must be 2 uppercase letters (ISO-3166)"]
        if site.timezone not in TIMEZONES:
            errs["timezone"] = [
                f"timezone must be one of: {', '.join(TIMEZONES)}"
            ]
        regions = live_list(options, "regions", REGIONS)
        if site.region not in regions:
            errs["region"] = [f"region must be one of: {', '.join(regions)}"]
        tiers = live_list(options, "license_tiers", TIER_DISPLAYS)
        if site.base_license_tier not in tiers:
            errs["base_license_tier"] = [
                f"base license tier must be one of: {', '.join(tiers)}"
            ]

        # ------------------------------------------- live pick-lists (#16/#17)
        # Template groups and WAN labels are only gated when their live
        # source supplied a list — offline keeps the historic free-form
        # rules (format check below) instead of inventing an authority.
        templates = live_list(options, "template_groups", [])
        if templates:
            unknown = [
                str(g).strip()
                for g in site.template_groups
                if str(g).strip() and str(g).strip() not in templates
            ]
            if unknown:
                errs["template_groups"] = [
                    "template group(s) not defined in the Orchestrator: "
                    + ", ".join(unknown)
                ]

        # ---------------------------------------------------------- WAN labels
        # Issue #10: labels are names (LOCAL_INET, ...), 1-2 per appliance.
        wan_msgs: list[str] = []
        label_authority = live_list(options, "wan_labels", [])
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
                elif label_authority and label not in label_authority:
                    # issue #17: the live label list replaces free text
                    wan_msgs.append(
                        f"WAN {appliance}: label '{label}' is not defined in "
                        "the Orchestrator"
                    )
        if wan_msgs:
            errs["wan_labels"] = wan_msgs

        if site.lat is not None and not -90.0 <= site.lat <= 90.0:
            errs["lat"] = ["latitude must be between -90 and 90"]
        if site.lng is not None and not -180.0 <= site.lng <= 180.0:
            errs["lng"] = ["longitude must be between -180 and 180"]

        # ------------------------------------- interface mode (issue #15)
        # Interface rows replace ONLY the legacy LAN / VLAN / appliance-IP
        # blocks below; identity, labels, deployment, IDS etc. stay shared.
        if site.interfaces is not None:
            for field, messages in _validate_interfaces(
                site,
                parsed_ifaces[i],
                lan_claims=lan_claims, wan_claims=wan_claims,
                saved=saved,
                occupied=occupied or [],
                lan_counts=lan_counts,
                vlan_sites=vlan_sites,
                options=options,
                standalone=site.deployment_type == "standalone",
                availability=availability,
            ).items():
                errs.setdefault(field, []).extend(messages)
        else:
            # ---------------------------------------------------------------- LAN
            net = parsed_lans[i]
            if net is None:
                errs["lan_cidr"] = [lan_msgs[i] or "invalid LAN subnet"]
            else:
                _, lan_msgs_out = classify_lan(net, lan_claims, availability)
                cidr = str(net)
                if lan_counts[cidr] > 1:
                    lan_msgs_out.append(
                        f"LAN {cidr} is used by more than one site in this submission"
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
                        break
                else:
                    # PR #21 review: UniFi networks own VLAN ids too — the
                    # occupied union carries vlan on unifi entries.
                    unifi_owner = next(
                        (
                            entry
                            for entry in (occupied or [])
                            if entry.get("source") == "unifi"
                            and entry.get("vlan") == vlan
                        ),
                        None,
                    )
                    if unifi_owner is not None:
                        label = unifi_owner.get("label") or "unnamed"
                        errs["vlan"] = [
                            f"VLAN {vlan} already used by UniFi network {label}"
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
            if not instances and site.interfaces is not None:
                # Issue #15: with no explicit instances, derive them from the
                # per-interface VRRP toggles (LAN VIP = gateway, WAN VIP =
                # the row's explicit vip — both validated by then).
                instances = [
                    VrrpInstance(**row)
                    for row in derived_interface_vrrp_instances(site)
                ]
                if not instances:
                    vrrp_errs.append(
                        f"{site.deployment_type} requires at least one "
                        "VRRP-enabled interface (or explicit vrrp.instances)"
                    )
            if not instances and site.interfaces is None:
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
                        # Interface mode (issue #15): the first LAN interface
                        # is that subnet (the legacy field may be blank there).
                        try:
                            lan_net = ipaddress.ip_network(
                                str(_vrrp_lan_cidr(site)).strip(), strict=False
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
                # Interface mode hides the legacy VRRP rows in the UI, so its
                # instance errors surface under the visible `interfaces`
                # section instead (legacy keeps the historic `vrrp` field).
                vrrp_field = "vrrp" if site.interfaces is None else "interfaces"
                errs.setdefault(vrrp_field, []).extend(vrrp_errs)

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
        # PR #21 review: validate against the LIVE ids_modes list when the
        # Orchestrator supplied one — the card dropdown feeds from the same
        # list, so validating against the static constant made the field
        # unsavable whenever the two diverged.
        ids_modes = live_list(options, "ids_modes", IDS_MODES)
        if site.ids_mode not in ids_modes:
            errs["ids_mode"] = [
                f"IDS/IPS mode must be one of: {', '.join(ids_modes)}"
            ]
        elif site.ids_mode != "off" and not site.advanced_security_license:
            warns["ids_mode"] = ["IPS/IDS modes require the Advanced Security license"]

        # ----------------------------------------------------------- address
        # A site must carry a complete postal address: the orchestrator
        # geocodes it, and an incomplete one leaves the appliance at 0,0.
        for problem in address_problems(site):
            errs.setdefault("address", []).append(problem)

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


# ---------------------------------------------------------------- address
#: A SITE MUST HAVE A REAL, COMPLETE ADDRESS.  The orchestrator geocodes it
#: into the appliance location; an incomplete address ("Elmer, NJ") geocodes
#: to nothing and the appliance lands at 0,0 — which is what TST1 did on
#: 2026-12-13 and what an operator then has to repair by hand.
def address_problems(site: Any) -> list[str]:
    """Reasons this site's address cannot be geocoded into a location.

    The orchestrator geocodes the address itself, so what it needs is a
    REAL street address — one line with a number — not a city name.  TST1
    (2026-12-13) carried "Elmer, NJ", geocoded to nothing and the
    appliance landed at 0,0, which an operator then had to repair.  City /
    state / zip stay optional and are used when supplied.
    """
    street = str(getattr(site, "address", "") or "").strip()
    if not street:
        return ["address is required — the orchestrator geocodes it into "
                "the appliance location"]
    country = str(getattr(site, "country_code", "") or "US").upper()
    if country == "US" and not any(ch.isdigit() for ch in street):
        return [f"address must start with a street number so it geocodes "
                f"uniquely (got '{street}')"]
    return []


def address_query(site: Any) -> str:
    """The geocoder query for a site: street, city, state zip, country."""
    parts = [
        str(getattr(site, "address", "") or "").strip(),
        str(getattr(site, "city", "") or "").strip(),
        " ".join(part for part in (
            str(getattr(site, "state", "") or "").strip(),
            str(getattr(site, "zip", "") or "").strip(),
        ) if part),
        str(getattr(site, "country_code", "") or "").strip(),
    ]
    return ", ".join(part for part in parts if part)
