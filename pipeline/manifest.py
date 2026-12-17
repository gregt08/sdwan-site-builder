"""Load and validate schema-v2 site manifests.

The app (``GET /api/sites/{code}/manifest``) already exports a well-formed
document; this module accepts that export directly and enforces the contract
documented in ``docs/manifest-schema.md`` (key order, derived ``edge_ha``,
per-instance ``vrrp`` sides, name-based ``wan_labels``).  Validation here
covers the STRUCTURAL schema; a manifest the app accepted structurally is
never rejected for a different reason, and vice versa.  Business
constraints (taken site codes, occupied seed subnets) live at the app
boundary (``app/validate.py`` + ``data/seed.json``) and are enforced for
CLI builds by ``build_site.py --seed`` — the library deliberately stays
permissive so historical manifests (e.g. the golden Spring replay) can
be re-rendered.  Bad input fails loudly with ``{field: [messages]}``
instead of a downstream KeyError.

Provenance: schema and field semantics ported from
``docs/manifest-schema.md`` + ``app/schemas.py::build_manifest`` +
``app/validate.py`` (issue #9 deployment types, issue #10 WAN label names).
"""
from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path
from typing import Any

SCHEMA_VERSION: int = 2

DEPLOYMENT_TYPES: tuple[str, ...] = ("edge_ha", "traditional_ha", "standalone")
IDS_MODES: tuple[str, ...] = ("off", "ids", "ips_lookaside", "ips_inline")
REGIONS: tuple[str, ...] = (
    "Default", "NorthAmerica", "EMEA", "APAC", "LatAm", "SouthAmerica",
)
TIER_DISPLAYS: tuple[str, ...] = ("Unlimited", "1 Gbps", "200 Mbps", "50 Mbps")
VRRP_SIDES: tuple[str, ...] = ("lan", "wan")

#: Deployment lanes (issue #19): how the site gets configured.
#: ``wizard`` = the proven wizard-payload path (default, unchanged);
#: ``preconfig_ztp`` = the declarative path (EC preconfig YAML staged before
#: approval + Mist switch template instead of the hand-driven console).
LANES: tuple[str, ...] = ("wizard", "preconfig_ztp")

CODE_RE = re.compile(r"^[A-Z0-9]{3,6}$")
COUNTRY_RE = re.compile(r"^[A-Z]{2}$")
#: WAN label names (issue #10): 2-32 chars of A-Z 0-9 _ -.
WAN_LABEL_RE = re.compile(r"^[A-Z0-9_-]{2,32}$")

#: Top-level keys the contract requires on every exported manifest.
REQUIRED_KEYS: tuple[str, ...] = (
    "schema_version",
    "generated_utc",
    "site",
    "lan",
    "edge_ha",
    "deployment_type",
    "vrrp",
    "wan_labels",
    "region",
    "template_groups",
    "base_license_tier",
    "advanced_security_license",
    "ids_mode",
    "hpe_sse",
    "mist_onboarding",
)

_REQUIRED_SITE_KEYS: tuple[str, ...] = (
    "name", "code", "address", "country_code", "timezone", "notes",
)
_REQUIRED_LAN_KEYS: tuple[str, ...] = ("cidr", "vlan", "gateway", "ec01_ip", "ec02_ip")


class ManifestError(ValueError):
    """Raised when a manifest fails validation; ``errors`` is field -> msgs."""

    def __init__(self, errors: dict[str, list[str]]) -> None:
        self.errors: dict[str, list[str]] = errors
        detail = "; ".join(
            f"{field}: {', '.join(msgs)}" for field, msgs in sorted(errors.items())
        )
        super().__init__(f"manifest validation failed — {detail}")


def _err(errors: dict[str, list[str]], field: str, message: str) -> None:
    errors.setdefault(field, []).append(message)


def _ipv4(value: Any) -> ipaddress.IPv4Address | None:
    try:
        addr = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return None
    return addr if addr.version == 4 else None  # type: ignore[return-value]


def validate_manifest(data: Any) -> tuple[dict[str, list[str]], dict[str, list[str]]]:
    """Validate a schema-v2 manifest.

    Returns ``(errors, warnings)`` shaped ``{field: [messages]}``.  On no
    errors the first element is empty; warnings never block a build (e.g.
    IDS mode without the Advanced Security license — same rule as
    ``app/validate.py``).
    """
    errors: dict[str, list[str]] = {}
    warnings: dict[str, list[str]] = {}
    if not isinstance(data, dict):
        return ({"manifest": ["manifest must be a JSON object"]}, {})

    for key in REQUIRED_KEYS:
        if key not in data:
            _err(errors, key, "required key is missing")

    if data.get("schema_version") != SCHEMA_VERSION:
        _err(
            errors,
            "schema_version",
            f"expected {SCHEMA_VERSION}, got {data.get('schema_version')!r}",
        )

    # ------------------------------------------------------------- site
    site = data.get("site")
    if not isinstance(site, dict):
        _err(errors, "site", "site must be an object")
        site = {}
    for key in _REQUIRED_SITE_KEYS:
        if not str(site.get(key, "") or "").strip() and key != "notes":
            _err(errors, f"site.{key}", "is required")
    code = str(site.get("code") or "")
    if code and not CODE_RE.fullmatch(code):
        _err(errors, "site.code", "must be 3-6 uppercase alphanumeric characters")
    country = str(site.get("country_code") or "")
    if country and not COUNTRY_RE.fullmatch(country):
        _err(errors, "site.country_code", "must be 2 uppercase ISO-3166 letters")
    for coord, limit in (("lat", 90.0), ("lng", 180.0)):
        raw = site.get(coord)
        if raw is not None:
            try:
                value = float(raw)
            except (TypeError, ValueError):
                _err(errors, f"site.{coord}", "must be a number")
                continue
            if not -limit <= value <= limit:
                _err(errors, f"site.{coord}", f"must be between {-limit} and {limit}")

    # --------------------------------------------------------- deployment
    deployment = data.get("deployment_type")
    if deployment is not None and deployment not in DEPLOYMENT_TYPES:
        _err(
            errors,
            "deployment_type",
            f"must be one of: {', '.join(DEPLOYMENT_TYPES)}",
        )
    if deployment is None:
        # v1-tolerant: a bare edge_ha boolean is the legacy input shape.
        deployment = "edge_ha" if data.get("edge_ha") else "standalone"
    derived_edge_ha = deployment == "edge_ha"
    if "edge_ha" in data and data.get("edge_ha") is not None:
        if bool(data.get("edge_ha")) != derived_edge_ha:
            _err(
                errors,
                "edge_ha",
                f"is derived: must be {str(derived_edge_ha).lower()} for "
                f"deployment_type '{deployment}'",
            )

    # --------------------------------------------------------------- LAN
    lan = data.get("lan")
    if not isinstance(lan, dict):
        _err(errors, "lan", "lan must be an object")
        lan = {}
    for key in _REQUIRED_LAN_KEYS:
        if key not in lan:
            _err(errors, f"lan.{key}", "required key is missing")
    net: ipaddress.IPv4Network | None = None
    cidr = str(lan.get("cidr") or "")
    if cidr:
        try:
            parsed = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            parsed = None  # type: ignore[assignment]
        if parsed is None or parsed.version != 4:
            _err(errors, "lan.cidr", f"'{cidr}' is not a valid IPv4 network")
        elif parsed.prefixlen != 24:
            _err(errors, "lan.cidr", "LAN subnet must be a /24")
        else:
            net = parsed  # type: ignore[assignment]
    vlan = lan.get("vlan")
    if vlan is None or isinstance(vlan, bool) or not isinstance(vlan, int):
        _err(errors, "lan.vlan", "VLAN id is required and must be an integer")
    elif not 1 <= vlan <= 4094:
        _err(errors, "lan.vlan", "VLAN id must be between 1 and 4094")

    resolved: dict[str, str] = {}
    if net is not None:
        want = [("gateway", 1), ("ec01_ip", 2)]
        if deployment != "standalone":
            want.append(("ec02_ip", 3))
        for field, index in want:
            raw = lan.get(field)
            if field == "ec02_ip" and deployment == "standalone":
                continue
            if raw is None or not str(raw).strip():
                if field != "ec02_ip" or deployment != "standalone":
                    _err(errors, f"lan.{field}", "is required")
                continue
            addr = _ipv4(raw)
            if addr is None:
                _err(errors, f"lan.{field}", f"'{raw}' is not a valid IPv4 address")
            elif addr not in net or addr in (net.network_address, net.broadcast_address):
                _err(errors, f"lan.{field}", f"{addr} is not a usable host in {net}")
            else:
                resolved[field] = str(addr)
        seen: dict[str, str] = {}  # value -> owning field
        for field, value in resolved.items():
            if value in seen and not (
                deployment == "standalone"
                and field == "ec01_ip" and seen[value] == "gateway"
            ):
                _err(
                    errors,
                    f"lan.{field}",
                    f"conflicts with lan.{seen[value]} ({value})",
                )
            seen[value] = field
    if deployment == "standalone" and lan.get("ec02_ip") not in (None, ""):
        _err(errors, "lan.ec02_ip", "must be null for deployment_type 'standalone'")

    # -------------------------------------------------------------- VRRP
    vrrp = data.get("vrrp")
    if deployment == "standalone":
        if vrrp is not None:
            _err(errors, "vrrp", "must be null for deployment_type 'standalone'")
    elif not isinstance(vrrp, dict):
        _err(errors, "vrrp", "HA deployments require a vrrp object with instances")
        vrrp = {}
    if deployment in ("edge_ha", "traditional_ha") and isinstance(vrrp, dict):
        instances = vrrp.get("instances")
        if not isinstance(instances, list) or not instances:
            _err(errors, "vrrp.instances", "HA deployments require >= 1 instance")
            instances = []
        for position, inst in enumerate(instances):  # 0-based keys
            where = f"vrrp.instances[{position}]"
            if not isinstance(inst, dict):
                _err(errors, where, "must be an object")
                continue
            if inst.get("side") not in VRRP_SIDES:
                _err(errors, f"{where}.side", f"must be one of: {', '.join(VRRP_SIDES)}")
            inst_vlan = inst.get("vlan")
            if not isinstance(inst_vlan, int) or isinstance(inst_vlan, bool):
                _err(errors, f"{where}.vlan", "VLAN is required and must be an integer")
            elif not 1 <= inst_vlan <= 4094:
                _err(errors, f"{where}.vlan", "VLAN must be between 1 and 4094")
            vip = _ipv4(inst.get("vip"))
            if vip is None:
                _err(errors, f"{where}.vip", "must be a valid IPv4 address")
            elif inst.get("side") == "lan" and net is not None and vip not in net:
                _err(errors, f"{where}.vip", f"lan-side VIP {vip} must be inside {net}")
            group = inst.get("group")
            if group is not None and (
                isinstance(group, bool)
                or not isinstance(group, int)
                or not 1 <= group <= 65535
            ):
                _err(errors, f"{where}.group", "group id must be between 1 and 65535")
        for field in ("ec01_priority", "ec02_priority"):
            value = vrrp.get(field)
            if value is not None and (
                isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 255
            ):
                _err(errors, f"vrrp.{field}", "must be between 1 and 255")

    # --------------------------------------------------------- WAN labels
    wan_labels = data.get("wan_labels")
    if not isinstance(wan_labels, dict):
        _err(errors, "wan_labels", "wan_labels must be an object with ec01/ec02")
        wan_labels = {}
    for appliance in ("ec01", "ec02"):
        labels = wan_labels.get(appliance)
        if appliance == "ec02" and deployment == "standalone":
            continue
        if not isinstance(labels, list) or not labels:
            _err(errors, f"wan_labels.{appliance}", "must be a list of 1-2 label names")
            continue
        if not 1 <= len(labels) <= 2:
            _err(
                errors,
                f"wan_labels.{appliance}",
                f"provide 1-2 labels (got {len(labels)})",
            )
        for label in labels:
            if not WAN_LABEL_RE.fullmatch(str(label)):
                _err(
                    errors,
                    f"wan_labels.{appliance}",
                    f"'{label}' must be 2-32 characters of A-Z 0-9 _ -",
                )

    # ------------------------------------------------------- misc scalars
    region = data.get("region")
    if region is not None and region not in REGIONS:
        _err(errors, "region", f"must be one of: {', '.join(REGIONS)}")
    tiers = data.get("base_license_tier")
    if not isinstance(tiers, dict):
        _err(errors, "base_license_tier", "must be an object with display/bandwidth")
    else:
        if tiers.get("display") not in TIER_DISPLAYS:
            _err(
                errors,
                "base_license_tier.display",
                f"must be one of: {', '.join(TIER_DISPLAYS)}",
            )
        bandwidth = tiers.get("bandwidth")
        if not isinstance(bandwidth, int) or isinstance(bandwidth, bool) or bandwidth <= 0:
            _err(errors, "base_license_tier.bandwidth", "must be a positive integer")
    groups = data.get("template_groups")
    if not isinstance(groups, list) or not groups:
        _err(errors, "template_groups", "must be a non-empty list of group names")
    else:
        for name in groups:
            if not str(name).strip():
                _err(errors, "template_groups", "group names must not be blank")
    ids_mode = data.get("ids_mode")
    if ids_mode is not None and ids_mode not in IDS_MODES:
        _err(errors, "ids_mode", f"must be one of: {', '.join(IDS_MODES)}")
    lane = data.get("deployment_lane")
    if lane is not None and lane not in LANES:
        _err(
            errors,
            "deployment_lane",
            f"must be one of: {', '.join(LANES)}",
        )
    if (
        isinstance(ids_mode, str)
        and ids_mode not in ("off",)
        and data.get("advanced_security_license") is not True
    ):
        _err(
            warnings,
            "ids_mode",
            "IDS/IPS modes require advanced_security_license=true",
        )
    return errors, warnings


def normalize(data: dict[str, Any]) -> dict[str, Any]:
    """Return a copy with derived fields filled exactly as the app exports.

    ``deployment_lane`` (issue #19) is optional on input and defaults to
    ``wizard`` — the proven path — so historical manifests (and the app's own
    export, which never emits the field) build exactly as before.  It is not
    part of ``REQUIRED_KEYS``: validation only rejects an INVALID value.
    """
    out = json.loads(json.dumps(data))  # deep copy, JSON-safe
    out.setdefault("deployment_lane", "preconfig_ztp")
    deployment = out.get("deployment_type")
    if deployment not in DEPLOYMENT_TYPES:
        deployment = "edge_ha" if out.get("edge_ha") else "standalone"
        out["deployment_type"] = deployment
    out["edge_ha"] = deployment == "edge_ha"
    # [2026-12-13, Greg: "still no appexpress"] the wizard lane applied these
    # org-level groups through orch_extras; the preconfig lane can only render
    # them, so every site gets the canonical four unless it overrides them.
    if not out.get("app_express_groups"):
        out["app_express_groups"] = [
            "common", "criticalapps", "videoconferencing", "email"]
    if deployment == "standalone":
        out["vrrp"] = None
        lan = out.setdefault("lan", {})
        if lan.get("gateway"):
            lan["ec01_ip"] = str(lan["gateway"])
        lan["ec02_ip"] = None
        for row in out.get("interfaces") or []:
            if isinstance(row, dict) and row.get("role") == "lan":
                if row.get("gateway"):
                    row["ec01_ip"] = str(row["gateway"])
                row["ec02_ip"] = None
    else:
        vrrp = out.get("vrrp")
        if not isinstance(vrrp, dict):
            vrrp = {"instances": [], "ec01_priority": 200, "ec02_priority": 128}
        vrrp.setdefault("ec01_priority", 200)
        vrrp.setdefault("ec02_priority", 128)
        # [2026-12-13, Greg: "the edge connects are missing vrrp config"] an
        # edge_ha site ALWAYS needs a shared VIP; derive it from the lan block
        # instead of rendering an empty vrrpEntries and shipping a pair with
        # no common gateway.
        if not vrrp.get("instances"):
            lan_block = out.get("lan") or {}
            if lan_block.get("vlan") and lan_block.get("gateway"):
                vrrp["instances"] = [{
                    "side": "lan",
                    "vlan": int(lan_block["vlan"]),
                    "vip": str(lan_block["gateway"]),
                    "group": int(lan_block["vlan"]),
                }]
        for inst in vrrp.get("instances") or []:
            if isinstance(inst, dict) and inst.get("group") is None:
                inst["group"] = inst.get("vlan")
        out["vrrp"] = vrrp
        # [2026-12-12 live ALP1] edge-ha renders the SAME wan_labels list on
        # both boxes, so an identical pair gives two interfaces one label and
        # the orchestrator rejects the preconfig/mac render outright
        # ("wan label 'LOCAL_INET' would render IDENTICALLY on both
        # appliances").  The proven convention is a MIRROR — Orono:
        # ec01 [LOCAL_INET, LOCAL_INET2] / ec02 [LOCAL_INET2, LOCAL_INET] —
        # so derive it whenever the pair arrives identical instead of
        # failing a build for something that is fully derivable.
        labels = out.get("wan_labels")
        if isinstance(labels, dict):
            ec01, ec02 = labels.get("ec01"), labels.get("ec02")
            if (isinstance(ec01, list) and isinstance(ec02, list)
                    and ec01 and ec01 == ec02):
                labels["ec02"] = list(reversed(ec01))
    return out


def load_manifest(path: str | Path) -> dict[str, Any]:
    """Read, validate and normalize a manifest file.

    Raises ``ManifestError`` (with ``.errors``) when the document violates the
    schema-v2 contract — the app's own export always passes.
    """
    manifest_path = Path(path)
    try:
        raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ManifestError({"manifest": [f"file not found: {manifest_path}"]}) from None
    except (OSError, json.JSONDecodeError) as exc:
        raise ManifestError({"manifest": [f"unreadable JSON: {exc}"]}) from None
    errors, _warnings = validate_manifest(raw)
    if errors:
        raise ManifestError(errors)
    return normalize(raw)
