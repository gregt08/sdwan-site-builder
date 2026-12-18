"""Strict collection envelopes with extensible inventory rows.

Lists are nonempty arrays of objects, bare or under data/the resource name.
Optional total/count (also inside meta) must match the entire array. Classic
UniFi meta.rc must be "ok" when supplied. No pagination or extra envelope metadata.
A shape error invalidates the source, never an implicit empty collection.
"""
import ipaddress
import re
from typing import Any

from .validate import CODE_RE


def require(condition: Any) -> None:
    if not condition:
        raise ValueError("incomplete or unsupported inventory response")


def fields(row: dict, allowed: str) -> None:
    require(isinstance(row, dict) and row.keys() <= set(allowed.split()))


def metadata(value: Any) -> None:
    """Allow vendor metadata without silently swallowing nested inventory."""
    if isinstance(value, dict):
        require(value.keys().isdisjoint({
            "networks", "sites", "appliances", "modeIfs", "applianceIPs",
            "mgmtIfData", "ip_subnet", "subnet", "cidr", "vlan", "vlan_id",
            "nePk", "code", "codes",
        }))
        for child in value.values():
            metadata(child)
    elif isinstance(value, list):
        for child in value:
            metadata(child)


def rows(value: Any) -> list[dict]:
    require(isinstance(value, list) and value and all(isinstance(r, dict) for r in value))
    return value


def collection(payload: Any, resource: str) -> list[dict]:
    if isinstance(payload, list):
        return rows(payload)
    fields(payload, f"data {resource} total count meta")
    require(("data" in payload) != (resource in payload))
    result = rows(payload.get("data", payload.get(resource)))
    meta = payload.get("meta", {})
    fields(meta, "rc total count")
    require(("meta" not in payload or meta) and meta.get("rc", "ok") == "ok")
    for container in (payload, meta):
        for key in ("count", "total"):
            if key in container:
                require(type(container[key]) is int and container[key] == len(result))
    return result


def text(value: Any) -> str:
    require(isinstance(value, str))
    return value.strip()


def networks(payload: Any) -> list[dict]:
    """UniFi flat networkconf rows. Gateway CIDRs or VLAN-only ownership.
    A WAN with neither consumes nothing. Never derive an IP from a VLAN.
    """
    result = []
    for row in collection(payload, "networks"):
        metadata({k: v for k, v in row.items() if k not in ("ip_subnet", "subnet", "vlan", "vlan_id")})
        for key in ("_id", "site_id", "purpose"):
            text(row.get(key, ""))
        for key in ("enabled", "vlan_enabled"):
            require(isinstance(row.get(key, True), bool))
        name = text(row.get("name", ""))
        vlans = set()
        for key in ("vlan", "vlan_id"):
            value = row.get(key)
            if value is not None:
                require(re.fullmatch(r"[0-9]{1,4}", str(value)) and 1 <= int(value) <= 4094)
                vlans.add(int(value))
        require(len(vlans) <= 1)
        addresses = [text(row[k]) for k in ("ip_subnet", "subnet") if row.get(k) is not None]
        if addresses:
            require(all("/" in a for a in addresses))
            require(len({ipaddress.IPv4Interface(a) for a in addresses}) == 1)
        elif not vlans and row.get("purpose") == "wan":
            continue
        else:
            require(vlans)
        network = {"name": name, "vlan_id": next(iter(vlans), None),
                   "ip_subnet": addresses[0] if addresses else None}
        if not addresses and row.get("purpose") != "vlan-only":
            network["needs_cidr"] = True
        result.append(network)
    require(result)
    return result


def mist_sites(payload: Any, *, include_create_readback: bool = False) -> list[dict]:
    """Flat Mist sites with a name and/or code. All Site code notes must agree."""
    result = []
    for row in collection(payload, "sites"):
        metadata({k: v for k, v in row.items() if k != "code"})
        if "latlng" in row:
            fields(row["latlng"], "lat lng")
        for key in ("id", "org_id", "address", "country_code", "timezone"):
            text(row.get(key, ""))
        name = text(row.get("name", ""))
        code = text(row.get("code", "")).upper()
        notes = text(row.get("notes", ""))
        codes = {code} if code else set()
        for match in re.finditer(r"site code:", notes, re.I):
            token = re.match(r"[ \t]*([a-zA-Z0-9]+)(?=\s|$|[,;.])", notes[match.end():])
            require(token)
            codes.add(token[1].upper())
        require(len(codes) <= 1 and all(CODE_RE.fullmatch(c) for c in codes))
        require(name or codes)
        site: dict[str, Any] = {"name": name, "code": next(iter(codes), ""),
                                "id": text(row.get("id", ""))}
        for key in ("address", "country_code", "timezone", "notes"):
            if key in row:
                site[key] = text(row[key])
        if "latlng" in row:
            site["latlng"] = dict(row["latlng"])
        if include_create_readback:
            site["_create_readback"] = {
                key: row[key] for key in
                ("name", "address", "country_code", "timezone", "notes", "latlng")
                if key in row
            }
        result.append(site)
    return result


def address(row: dict, *, dhcp: bool = False) -> str | None:
    raw = text(row.get("ip", ""))
    mask = row.get("mask", "")
    if dhcp and raw in ("", "0.0.0.0"):
        require(mask == "" or (re.fullmatch(r"[0-9]{1,2}", str(mask)) and int(mask) <= 32))
        return None
    ip = ipaddress.IPv4Address(raw)
    require(re.fullmatch(r"[0-9]{1,2}", str(mask)) and not ip.is_unspecified)
    return str(ipaddress.IPv4Network((ip, int(mask)), strict=False))


def deployment(payload: Any, label: str) -> list[dict]:
    """Direct modeIfs[].applianceIPs[] (ip + mask), optional mgmtIfData.mgmtN.
    Side flags take precedence for HA links on WAN ports. Without flags the
    interface name determines the side. Only LAN and management count.
    """
    fields(payload, "modeIfs mgmtIfData scalars sysConfig dpRoutes vifs dhcpFailover")
    for key in ("scalars", "sysConfig", "dhcpFailover"):
        require(isinstance(payload.get(key, {}), dict))
    # The captures have no additional routes or virtual interfaces to interpret.
    require(payload.get("dpRoutes", []) == [])
    vifs = payload.get("vifs", {})
    fields(vifs, "pppoe bondedIfs")
    require(all(value == [] for value in vifs.values()))
    claims = []
    for interface in rows(payload.get("modeIfs")):
        fields(interface, "ifName devNum applianceIPs")
        name = text(interface.get("ifName"))
        require(re.fullmatch(r"(lan|wan|mgmt)[0-9]+", name))
        text(interface.get("devNum", ""))
        for item in rows(interface.get("applianceIPs")):
            fields(item, "ip mask lanSide wanSide vlan dhcp wanNexthop label zone harden "
                         "behindNAT maxBW comment vrf role proxy_arp dhcpd intf_mode version")
            require(item.get("version", 4) == 4)
            lan = item.get("lanSide", not name.startswith("wan"))
            require(isinstance(lan, bool) and item.get("wanSide", not lan) is (not lan))
            require(lan or name.startswith("wan"))
            require(isinstance(item.get("dhcp", False), bool))
            if "vlan" in item:
                require(re.fullmatch(r"[0-9]{1,4}", str(item["vlan"])) and int(item["vlan"]) <= 4094)
            dhcp_wan = not lan and item.get("dhcp") is True and item.get("intf_mode") == "dhcpv4"
            cidr = address(item, dhcp=dhcp_wan)
            if "dhcpd" in item:
                config = item["dhcpd"]
                fields(config, "type server relay")
                server = config.get("server")
                require(lan and config.get("type") == "server" and isinstance(server, dict))
                require(server.get("prefix") == cidr)
            if lan:
                claim = {"source": "orchestrator", "label": label, "cidr": cidr}
                if int(item.get("vlan", 0)):
                    claim["vlan"] = int(item["vlan"])
                claims.append(claim)
    if "mgmtIfData" in payload:
        mgmt = payload["mgmtIfData"]
        require(isinstance(mgmt, dict) and mgmt)
        for name, item in mgmt.items():
            require(re.fullmatch(r"mgmt[0-9]+", name))
            fields(item, "ip mask dhcp nexthop")
            require(isinstance(item.get("dhcp", False), bool))
            if "nexthop" in item:
                hop = text(item["nexthop"])
                if hop:
                    ipaddress.IPv4Address(hop)
            cidr = address(item, dhcp=item.get("dhcp", False))
            if cidr is not None:
                claims.append({"source": "orchestrator", "label": label, "cidr": cidr})
    require(claims)
    return claims
