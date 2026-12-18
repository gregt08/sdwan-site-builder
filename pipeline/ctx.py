"""Build context: every parameter the pipeline derives from a manifest.

``BuildContext`` is the single source of truth for site parameters (code,
name, LAN net/VLAN, WAN subnets, HA-link /30s, mgmt addresses, interface-label
IDs, nePk allocation) and the derived EVE identity plan.  It serializes to
``out/plan.json`` so a dry run is fully inspectable before anything executes.

Provenance (all values are the ones proven in the real builds):
- WAN link 192.168.92.0/24 vlan 92 nexthop .1, ec01 .30 / ec02 .31 —
  ``spr1/plan.json::address_plan.wan0`` (``approved_by: Greg 2026-12-05``).
- HA links 169.254.1.0/30 vlan 100 (ec01 .1 / ec02 .2) and 169.254.1.4/30
  vlan 101 (ec01 .6 / ec02 .5), cross-connected wan1 —
  ``spr1/plan.json::address_plan.wan1_ha_links`` ("copy_verbatim: true";
  identical to Yoder and Sunnyvale, each HA link its own lab-local L2).
- Label IDs 18=LOCAL_INET, 19=LOCAL_INET2 (+ VPLS1/LTE/VPLS2/INET1/INET2)
  — ``spr1/payload-ec01.json::sysConfig.ifLabels``.
- mgmt0 dhcp + nexthop 192.168.254.1, DNS 192.168.254.2/.1 —
  ``src-deployment-yoder-ec01.json::mgmtIfData`` / dhcpd.server.dns.
- Appliance image 9.7.2.1_110353 / 6aee508868d8ae1e48530bc9 —
  ``sunnyvale-lab/build_wizard_payloads.py::IMAGE``.
- nePk allocation starts at 19.NE — SPR1 took 19.NE/20.NE
  (``spr1/appexpress-body.json``).
- Deterministic identity regeneration: uuid5 over ``<code>:node:<id>:uuid``
  and firstmac ``52:01:<site-hi>:NN:<site-lo>:00`` — port of
  ``sunnyvale-lab/transform_eve_identities.py`` (random uuid4 there; made
  deterministic here so repeated dry runs are byte-identical).
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
import unicodedata
import uuid
from app.storage import Snapshot
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, cast

Appliance = Literal["ec01", "ec02"]

#: Reference material shipped with the proven builds. Scratch (the live
#: build output, read-only) takes precedence when readable; otherwise the
#: committed fixture copies under tests/fixtures/spr1 keep the pipeline —
#: and CI — working on machines without the volatile scratch dir.
SCRATCH_SPR1 = Path("/root/.hermes/cache/scratch/spr1")
FIXTURE_SPR1 = Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "spr1"
LAB_TEMPLATES_DIR = Path(__file__).resolve().parent / "lab_templates"
LAB_TEMPLATES: dict[str, Path] = {
    "edge_ha": LAB_TEMPLATES_DIR / "EdgeHA Site.unl",
    "standalone": LAB_TEMPLATES_DIR / "Single Appliance Site.unl",
    "traditional_ha": LAB_TEMPLATES_DIR / "Traditional HA Site.unl",
}


def validate_lab_name(name: str) -> str:
    """Single rule for a site name used as an EVE ``<name>.unl`` filename."""
    if isinstance(name, str):
        name = name.strip()
    if (not isinstance(name, str) or not name or name in (".", "..")
            or any(c in "/\\" or unicodedata.category(c) == "Cc" for c in name)
            or len((name + ".unl").encode("utf-8", errors="surrogatepass")) > 255
            or any(unicodedata.category(c) == "Cs" for c in name)):
        raise ValueError(
            f"unsafe site name {name!r} for an EVE lab filename: "
            "no path separators or control characters; maximum 255 filename bytes")
    return name


def _ref(name: str) -> Path:
    """Freshest readable reference: scratch if present, else fixture."""
    try:
        if (SCRATCH_SPR1 / name).is_file():
            return SCRATCH_SPR1 / name
    except OSError:  # EACCES etc. on foreign-user paths (CI runners)
        pass
    return FIXTURE_SPR1 / name


DEFAULT_SRC_DEPLOYMENT_EC01 = _ref("src-deployment-yoder-ec01.json")
DEFAULT_SRC_DEPLOYMENT_EC02 = _ref("src-deployment-yoder-ec02.json")
DEFAULT_IDS_BASELINE = _ref("ids-state-body.json")
DEFAULT_APPEXPRESS_BASELINE = _ref("appexpress-body.json")

#: Interface label IDs from ``payload-ec01.json::sysConfig.ifLabels``.
WAN_LABEL_IDS: dict[str, str] = {
    "VPLS1": "1",
    "LTE": "3",
    "VPLS2": "7",
    "INET1": "14",
    "INET2": "15",
    "LOCAL_INET": "18",
    "LOCAL_INET2": "19",
}
LAN_LABEL_ID: str = "8"  # "Cluster" — the LAN-side label in every payload
LAN_CLUSTER_LABEL: str = "Cluster"
TRADITIONAL_HA_CLUSTER_PROFILE: str = "Traditional-HA"

#: Mgmt / DNS addresses shared by every lab appliance.
MGMT_NEXTHOP: str = "192.168.254.1"
MGMT_MASK: int = 24
LAN_DNS: list[str] = ["192.168.254.2", "192.168.254.1"]

#: Mist API surface (org id is not a secret; the token never lands in files).
MIST_BASE: str = "https://api.mistsys.com/api/v1"

_UUID_NAMESPACE = uuid.uuid5(uuid.NAMESPACE_DNS, "sdwan-site-builder.eve-identity")


@dataclass(frozen=True)
class WanLink:
    """One WAN segment an appliance address is built from.

    ``dhcp`` [live calibration 2026-12-08, Greg directive] the lab WAN
    bridge is SHARED across site labs (Spring and Orono both sit on
    vlan 92 with the same static .30/.31) — the WAN side must DHCP, so
    a ``dhcp`` row renders an interface that REQUESTS an address
    instead of pinning one.
    """

    name: str          # WAN label name this link serves
    vlan: int
    subnet: str        # IPv4 /24
    ec01_ip: str
    ec02_ip: str
    nexthop: str
    dhcp: bool = False

    @property
    def network(self) -> ipaddress.IPv4Network:
        # subnet strings are validated as IPv4 by the manifest contract.
        return cast(ipaddress.IPv4Network,
                    ipaddress.ip_network(self.subnet, strict=False))

    def ip(self, appliance: Appliance) -> str:
        return self.ec01_ip if appliance == "ec01" else self.ec02_ip


@dataclass(frozen=True)
class HaLink:
    """One wan1 cross-connect /30 (edge_ha only).

    ``ec01_wan_side`` records which peer owns the wan-side address: the
    cross-connect alternates so each appliance's rtr3 is wan-side on one link
    and rtr4 lan-side on the other — exactly the pairing in
    ``spr1/payload-ec01.json`` / ``payload-ec02.json``.
    """

    subnet: str
    vlan: int
    ec01_ip: str
    ec02_ip: str
    ec01_wan_side: bool

    @property
    def network(self) -> ipaddress.IPv4Network:
        return cast(ipaddress.IPv4Network,
                    ipaddress.ip_network(self.subnet, strict=False))

    def ip(self, appliance: Appliance) -> str:
        return self.ec01_ip if appliance == "ec01" else self.ec02_ip

    def wan_side_for(self, appliance: Appliance) -> bool:
        return self.ec01_wan_side if appliance == "ec01" else not self.ec01_wan_side


#: Proven edge_ha cross-connects (spr1/plan.json wan1_ha_links, copy_verbatim).
DEFAULT_HA_LINKS: tuple[HaLink, ...] = (
    HaLink(subnet="169.254.1.0/30", vlan=100, ec01_ip="169.254.1.1",
           ec02_ip="169.254.1.2", ec01_wan_side=True),
    HaLink(subnet="169.254.1.4/30", vlan=101, ec01_ip="169.254.1.6",
           ec02_ip="169.254.1.5", ec01_wan_side=False),
)

def _wan_links_from_interfaces(data: dict[str, Any]
                              ) -> tuple[WanLink, ...] | None:
    """WanLinks derived from the manifest's ``interfaces`` WAN rows.

    None when the manifest carries no interfaces key (legacy shape —
    the DEFAULT_WAN_LINKS apply).  Rows keep their derived addresses
    (ips unused under DHCP but harmless to carry, same as the
    deployment path's proven dhcpv4 source shape).
    """
    rows = [row for row in (data.get("interfaces") or [])
            if isinstance(row, dict) and str(row.get("role")) == "wan"]
    if not rows and not (data.get("interfaces") or []):
        return None
    if not rows:
        return None
    import ipaddress as _ipa
    links: list[WanLink] = []
    for row in rows:
        cidr = str(row.get("cidr") or "").strip()
        if not cidr:
            # [Live 2026-12-10, ALP1] a BLANK WAN cidr is legal and now
            # the norm: WAN = DHCP on the shared bridge (the save gate
            # accepts blank and rejects the canonical segment text as a
            # live-UniFi overlap).  Fall back to the canonical segment
            # for the row's label (or vlan) from DEFAULT_WAN_LINKS —
            # the addresses are unused under DHCP but the shape must
            # stay complete.
            label = str(row.get("label") or "")
            vlan = int(row.get("vlan") or 0)
            fallback = next((link for link in DEFAULT_WAN_LINKS
                             if link.name == label or link.vlan == vlan),
                            None)
            if fallback is not None:
                cidr = fallback.subnet
        net = _ipa.ip_network(cidr, strict=False)
        links.append(WanLink(
            name=str(row.get("label") or ""),
            vlan=int(row.get("vlan") or 0),
            subnet=cidr,
            ec01_ip=str(row.get("ec01_ip") or (net.network_address + 30)),
            ec02_ip=str(row.get("ec02_ip") or (net.network_address + 31)),
            nexthop=str(row.get("nexthop") or (net.network_address + 1)),
            dhcp=bool(row.get("dhcp")),
        ))
    return tuple(links)


#: Proven WAN plan: link 1 is the lab INET segment used by every edge payload;
#: link 2 serves a second label for traditional_ha (each box its own WAN).
#: [Greg directive, re-confirmed 2026-12-13] the lab WAN bridge is SHARED
#: across site labs, so WAN addresses DHCP and NEVER pins a static.  These
#: defaults apply to every manifest that carries no ``interfaces`` rows —
#: a site created through the Site Builder UI has none — so the DHCP flag
#: is the default, not an opt-in: TST1 (2026-12-13) was born with static
#: WANs precisely because this tuple did not say so.  The derived
#: addresses remain for shape completeness (unused under DHCP).
DEFAULT_WAN_LINKS: tuple[WanLink, ...] = (
    WanLink(name="LOCAL_INET", vlan=92, subnet="192.168.92.0/24",
            ec01_ip="192.168.92.30", ec02_ip="192.168.92.31",
            nexthop="192.168.92.1", dhcp=True),
    WanLink(name="LOCAL_INET2", vlan=93, subnet="192.168.93.0/24",
            ec01_ip="192.168.93.30", ec02_ip="192.168.93.31",
            nexthop="192.168.93.1", dhcp=True),
)

#: BuildContext defaults that tests and the CLI may override.
@dataclass
class BuildContext:
    """Derived site parameters shared by every pipeline stage."""

    manifest: dict[str, Any]
    code: str
    name: str
    slug: str
    title: str
    lan_net: ipaddress.IPv4Network
    lan_vlan: int
    gateway: str
    ec01_ip: str
    ec02_ip: str | None
    deployment_type: str
    source_lab: Path = field(default=None)  # type: ignore[assignment]
    wan_links: tuple[WanLink, ...] = DEFAULT_WAN_LINKS
    ha_links: tuple[HaLink, ...] = DEFAULT_HA_LINKS
    label_ids: dict[str, str] = field(
        default_factory=lambda: dict(WAN_LABEL_IDS)
    )
    src_deployment_ec01: Path = DEFAULT_SRC_DEPLOYMENT_EC01
    src_deployment_ec02: Path = DEFAULT_SRC_DEPLOYMENT_EC02
    ids_baseline: Path | None = DEFAULT_IDS_BASELINE
    appexpress_baseline: Path | None = DEFAULT_APPEXPRESS_BASELINE
    ne_pk_start: int = 19
    image: dict[str, str] = field(
        default_factory=lambda: {
            "version": "9.7.2.1_110353",
            "imageId": "6aee508868d8ae1e48530bc9",
        }
    )
    mist_org_id: str = field(
        default_factory=lambda: _env_or("MIST_ORG_ID", "<MIST_ORG_ID>")
    )
    mist_base: str = MIST_BASE

    #: [2026-12-12, Greg's ordering rule] tags whose ECOS MACs THIS RUN wrote
    #: on the console and then rebooted.  A factory box phones home on its
    #: first boot BEFORE the MAC write, so it registers under its pre-assignment
    #: serial (tag already set); the write + reboot re-registers it under a NEW
    #: serial.  The old discovery row can never be approved — the orch answers
    #: ``Unable to Connect to the appliance null`` / 500 because that serial is
    #: gone.  ``ecv_register`` uses this set to select stale-row candidates;
    #: it must establish ownership separately before retiring them.
    mac_assigned_tags: set[str] = field(default_factory=set)
    mac_assignment_unverified_tags: dict[str, str] = field(default_factory=dict)
    mac_assignment_pending: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    mac_assignment_intended: dict[str, dict[str, str]] = field(default_factory=dict)
    mac_assignment_durable: dict[str, dict[str, str]] = field(default_factory=dict)

    #: Current-build pre-assignment row evidence captured by mac_assign and
    #: consumed only by ecv_register stale cleanup, not general ownership proof.
    mac_assigned_identities: dict[str, list[dict[str, Any]]] = field(
        default_factory=dict)

    #: [2026-12-12, zero-touch MAC write-back] the SAVED site manifest this
    #: run was loaded from (None for CLI/fixture runs).  A stage that
    #: reconciles an operator-entered value against live truth (mist_site's
    #: appliance deviceIds) persists the correction here, so the site record
    #: stops lying and the next run needs no rescue.
    manifest_path: Path | None = None
    writeback_snapshot: Snapshot | None = None
    site_instance_id: str | None = None
    admitted_mist_site_id: str | None = None
    owned_mist_site_ids: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.source_lab is None:
            self.source_lab = LAB_TEMPLATES[self.deployment_type]

    # ---------------------------------------------------------- derived
    @property
    def appliances(self) -> list[Appliance]:
        """Appliances present for this deployment type (standalone: ec01)."""
        return ["ec01", "ec02"] if self.deployment_type != "standalone" else ["ec01"]

    @property
    def is_edge_ha(self) -> bool:
        return self.deployment_type == "edge_ha"

    @property
    def is_traditional_ha(self) -> bool:
        return self.deployment_type == "traditional_ha"

    @property
    def is_standalone(self) -> bool:
        return self.deployment_type == "standalone"

    @property
    def lab_filename(self) -> str:
        """EVE lab artifact name (site name, not the site-code identifier)."""
        return f"{validate_lab_name(self.name)}.unl"

    @property
    def lane(self) -> str:
        """Deployment lane (issue #19): ``wizard`` or ``preconfig_ztp``.

        Read from the manifest's optional ``deployment_lane`` (normalized to
        ``wizard`` by :func:`pipeline.manifest.normalize`).  An absent or
        unknown value falls back to ``wizard`` — the same rule
        :func:`pipeline.stages.stages_for_lane` applies — so historical
        manifests and hand-built contexts keep the proven path.
        """
        from .manifest import LANES  # local: keep ctx import-light at load

        # [Greg 2026-12-10] "All should use the same lane" — the
        # zero-touch ZTP lane is THE lane; an explicit wizard value
        # still honors a deliberate opt-in, but the default is ztp.
        lane = str(self.manifest.get("deployment_lane") or "preconfig_ztp")
        return lane if lane in LANES else "preconfig_ztp"

    @property
    def lan_mask(self) -> int:
        return self.lan_net.prefixlen

    def ne_pk(self, appliance: Appliance) -> str:
        """nePk for an appliance: ec01 gets the start index, ec02 the next."""
        offset = 0 if appliance == "ec01" else 1
        return f"{self.ne_pk_start + offset}.NE"

    @property
    def ne_pks(self) -> list[str]:
        return [self.ne_pk(app) for app in self.appliances]

    @property
    def hostnames(self) -> dict[Appliance, str]:
        return {
            "ec01": f"{self.name}-EC01",
            "ec02": f"{self.name}-EC02",
        }

    @property
    def vex_hostname(self) -> str:
        return f"{self.name}-vEX"

    @property
    def expected_tags(self) -> dict[str, str]:
        """Per-appliance expected Cloud Portal tag (shared, one source).

        Moved here (2026-12-07, issue #33 ecv_register) from the two
        identical stage-local copies (``orch_group._expected_tags`` /
        ``preconfig_ztp._expected_tags``) so the approval matcher
        (orch_group), the preconfig stager (preconfig_ztp) and the
        console registrator (ecv_register) can never drift.

        An explicit ``appliance_tags`` manifest value overrides; a
        missing/blank value DEFAULTS to the site-code convention
        ``<CODE>-EC0n`` — exactly the tag the scripted EC-V registration
        assigns (Greg 2026-12-07: no manual tag entry).  Matching stays
        TAG-based, never serial: a fresh EC-V reports ``000000000000``
        until the Cloud Portal registers it.
        """
        raw = self.manifest.get("appliance_tags") or {}
        tags = {app: str(raw.get(app) or "").strip()
                for app in self.appliances}
        for app in self.appliances:
            if not tags[app] and self.code:
                tags[app] = f"{self.code}-{app.upper()}"
        return tags

    @property
    def site_notes(self) -> str:
        """Mist site notes — the exact format used by the proven creates."""
        return f"Site code: {self.code}\nLab LAN: {self.lan_net}"

    def wan_labels(self, appliance: Appliance) -> list[str]:
        labels = (self.manifest.get("wan_labels") or {}).get(appliance) or []
        return [str(label) for label in labels]

    def label_id(self, name: str) -> str:
        """Map a WAN label NAME to its Orchestrator ID (18/19 rule)."""
        if name not in self.label_ids:
            raise KeyError(f"unknown WAN label name: {name!r}")
        return self.label_ids[name]

    def wan_link_for(self, label_name: str) -> WanLink:
        """Link serving a label name; falls back to the primary INET segment."""
        for link in self.wan_links:
            if link.name == label_name:
                return link
        return self.wan_links[0]

    def ha_link(self, appliance: Appliance, side: Literal["wan", "lan"]) -> HaLink:
        """The cross-connect where *appliance* owns the requested side."""
        for link in self.ha_links:
            if link.wan_side_for(appliance) == (side == "wan"):
                return link
        raise LookupError(f"no HA link with {side} side for {appliance}")

    # -------------------------------------------------- identity planning
    @staticmethod
    def token_map(lab_name: str, site_name: str) -> list[tuple[str, str]]:
        """Rename tokens: source lab name/title -> site name/title.

        Port of ``spr1/transform-plan.json::rename`` (Yoder-Taylor ->
        Spring-Taylor, yoder-taylor -> spring-taylor) generalized to any
        source lab / site pair.
        """
        src_title = lab_name.split("-")[0]
        dst_title = site_name.split("-")[0]
        replacements = {
            lab_name: site_name,
            lab_name.lower(): site_name.lower(),
            src_title: dst_title,
            src_title.lower(): dst_title.lower(),
        }
        # The literal template token is an explicit placeholder, not a
        # generated case variant; it must retain the exact site spelling.
        replacements["sitename"] = site_name
        # Longest first so 'Yoder-Taylor' wins over 'Yoder'.
        return sorted(replacements.items(),
                      key=lambda pair: (-len(pair[0]), pair[0]))

    @staticmethod
    def apply_tokens(text: str, tokens: list[tuple[str, str]]) -> str:
        replacements: dict[str, str] = {}
        for old, new in sorted(tokens, key=lambda pair: (pair[0], pair[1])):
            if old and old not in replacements:
                replacements[old] = new
        if not replacements:
            return text
        pattern = re.compile("|".join(
            re.escape(old) for old in sorted(
                replacements, key=lambda old: (-len(old), old))))
        return pattern.sub(lambda match: replacements[match.group()], text)

    @property
    def site_mac_token(self) -> str:
        """Nonzero deterministic two-octet site token from sha256 of the code."""
        digest = hashlib.sha256(self.code.encode("utf-8")).digest()
        token = int.from_bytes(digest[:2], "big") or 1
        return f"{token >> 8:02x}:{token & 0xff:02x}"

    def new_uuid(self, node_id: str) -> str:
        return str(uuid.uuid5(_UUID_NAMESPACE, f"{self.code}:node:{node_id}:uuid"))

    def new_firstmac(self, old_firstmac: str) -> str:
        """Stamp the site token around the node octet, reserving an interface pool."""
        parts = old_firstmac.lower().split(":")
        if len(parts) != 6:
            raise ValueError(f"unexpected firstmac shape: {old_firstmac!r}")
        site_hi, site_lo = self.site_mac_token.split(":")
        return ":".join(parts[:2] + [site_hi, parts[3], site_lo, "00"])

    def identity_plan(self) -> dict[str, Any]:
        """Derive the EVE identity plan from the source lab (pure, offline).

        Returns ``{"available": False, ...}`` rules-only when the source lab
        is absent; otherwise the full per-node/per-network rename map with
        regenerated uuids and firstmacs.  No network id is remapped and no
        bridge network is ever added (spr1/plan.json pitfall #1: "remap
        NONE — keep ids 1-8 as-is").
        """
        rules: dict[str, Any] = {
            "uuid_rule": f"uuid5(<builder-ns>, '{self.code}:node:<id>:uuid')",
            "firstmac_rule": "52:01:<site-hi>:NN:<site-lo>:00 "
                             "(sha256(code) first 16 bits, zero mapped to 1)",
            "network_id_rule": "unchanged — never remap, never add bridges",
        }
        if not self.source_lab.is_file():
            return {"available": False, "rules": rules, "source_lab": str(self.source_lab)}

        from .eve_xml import parse_lab  # local import keeps ctx XML-free at import time

        root = parse_lab(self.source_lab)
        lab_name = root.get("name") or self.source_lab.stem
        tokens = self.token_map(lab_name, self.name)
        nodes: list[dict[str, Any]] = []
        for node in root.iter("node"):
            entry: dict[str, Any] = {
                "id": node.get("id"),
                "old_name": node.get("name"),
                "new_name": self.apply_tokens(node.get("name") or "", tokens),
            }
            old_uuid = node.get("uuid")
            old_mac = node.get("firstmac")
            if old_uuid:
                entry["old_uuid"] = old_uuid
                entry["new_uuid"] = self.new_uuid(entry["id"] or "")
            if old_mac:
                entry["old_firstmac"] = old_mac
                entry["new_firstmac"] = self.new_firstmac(old_mac)
            nodes.append(entry)
        networks: list[dict[str, Any]] = []
        for network in root.iter("network"):
            old_name = network.get("name") or ""
            networks.append({
                "id": network.get("id"),
                "old_name": old_name,
                "new_name": self.apply_tokens(old_name, tokens),
            })
        return {
            "available": True,
            "source_lab": str(self.source_lab),
            "lab_name": lab_name,
            "lab_uuid": self.new_uuid("lab"),
            "tokens": [[old, new] for old, new in tokens],
            "nodes": nodes,
            "networks": networks,
            "rules": rules,
        }

    # ------------------------------------------------------- serialization
    def to_plan(self) -> dict[str, Any]:
        """The ``out/plan.json`` document: every derived site parameter."""
        site = self.manifest.get("site") or {}
        lan = self.manifest.get("lan") or {}
        return {
            "site": {
                "code": self.code,
                "name": self.name,
                "slug": self.slug,
                "title": self.title,
                "address": site.get("address"),
                "country_code": site.get("country_code"),
                "timezone": site.get("timezone"),
                "lat": site.get("lat"),
                "lng": site.get("lng"),
                "notes": self.site_notes,
            },
            "deployment_type": self.deployment_type,
            "deployment_lane": self.lane,
            "edge_ha": self.is_edge_ha,
            "lan": {
                "cidr": str(self.lan_net),
                "vlan": self.lan_vlan,
                "gateway": self.gateway,
                "ec01_ip": self.ec01_ip,
                "ec02_ip": self.ec02_ip,
                "dns": list(LAN_DNS),
            },
            "wan_links": [
                {
                    "name": link.name,
                    "vlan": link.vlan,
                    "subnet": link.subnet,
                    "ec01_ip": link.ec01_ip,
                    "ec02_ip": link.ec02_ip,
                    "nexthop": link.nexthop,
                }
                for link in self.wan_links
            ],
            "ha_links": [
                {
                    "subnet": link.subnet,
                    "vlan": link.vlan,
                    "ec01_ip": link.ec01_ip,
                    "ec02_ip": link.ec02_ip,
                    "ec01_wan_side": link.ec01_wan_side,
                }
                for link in self.ha_links
            ],
            "mgmt": {"dhcp": True, "nexthop": MGMT_NEXTHOP, "mask": MGMT_MASK},
            "label_ids": dict(self.label_ids),
            "lan_label_id": LAN_LABEL_ID,
            "appliances": self.appliances,
            "ne_pks": {app: self.ne_pk(app) for app in self.appliances},
            "hostnames": dict(self.hostnames),
            "vex_hostname": self.vex_hostname,
            "image": dict(self.image),
            "mist": {
                "base": self.mist_base,
                "org_id": self.mist_org_id,
                "site_name": self.name,
            },
            "vrrp": self.manifest.get("vrrp"),
            "region": self.manifest.get("region"),
            "template_groups": self.manifest.get("template_groups"),
            "base_license_tier": self.manifest.get("base_license_tier"),
            "advanced_security_license": self.manifest.get("advanced_security_license"),
            "ids_mode": self.manifest.get("ids_mode"),
            "hpe_sse": self.manifest.get("hpe_sse"),
            "mist_onboarding": self.manifest.get("mist_onboarding"),
            "source_lab": str(self.source_lab),
            "identity": self.identity_plan(),
        }

    # -------------------------------------------------------- construction
    @classmethod
    def from_manifest(
        cls,
        manifest: dict[str, Any],
        *,
        source_lab: str | Path | None = None,
        ne_pk_start: int | None = None,
        wan_links: tuple[WanLink, ...] | None = None,
        ha_links: tuple[HaLink, ...] | None = None,
        manifest_path: str | Path | None = None,
        admitted_mist_site_id: str | None = None,
        owned_mist_site_ids: list[str] | None = None,
    ) -> "BuildContext":
        """Build the context from a validated (or app-exported) manifest."""
        from .manifest import normalize  # local: avoid import cycle at module load

        data = normalize(manifest)
        site = data["site"]
        lan = data["lan"]
        name = str(site["name"]).strip()
        net = ipaddress.ip_network(str(lan["cidr"]), strict=False)
        kwargs: dict[str, Any] = {
            "manifest": data,
            "code": str(site["code"]).strip(),
            "name": name,
            "slug": name.lower().replace(" ", "-"),
            "title": name.split("-")[0],
            "lan_net": net,
            "lan_vlan": int(lan["vlan"]),
            "gateway": str(lan["gateway"]),
            "ec01_ip": str(lan["ec01_ip"]),
            "ec02_ip": None if lan.get("ec02_ip") in (None, "") else str(lan["ec02_ip"]),
            "deployment_type": str(data["deployment_type"]),
            "admitted_mist_site_id": admitted_mist_site_id,
            "owned_mist_site_ids": tuple(owned_mist_site_ids or ()),
        }
        if source_lab is not None:
            kwargs["source_lab"] = Path(source_lab)
        if ne_pk_start is not None:
            kwargs["ne_pk_start"] = ne_pk_start
        if wan_links is not None:
            kwargs["wan_links"] = wan_links
        elif _wan_links_from_interfaces(data) is not None:
            # [2026-12-08] manifest interface rows are the source of
            # truth when present (a wan row with dhcp: true renders a
            # DHCP interface everywhere); the DEFAULT_WAN_LINKS only
            # cover legacy manifests without an interfaces key.
            kwargs["wan_links"] = _wan_links_from_interfaces(data)
        if ha_links is not None:
            kwargs["ha_links"] = ha_links
        if manifest_path is not None:
            kwargs["manifest_path"] = Path(manifest_path)
        return cls(**kwargs)


def _env_or(key: str, fallback: str) -> str:
    """Read a non-secret config value from the environment (never a token)."""
    import os

    value = os.environ.get(key, "").strip()
    return value or fallback
