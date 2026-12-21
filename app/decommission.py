"""Safe, evidence-gated, resumable site decommissioning.

The service deliberately exposes a small adapter seam.  Production adapters
talk to EVE/Mist/Orchestrator; tests provide in-memory fakes, so a test can
never reach a live plane by accident.
"""
from __future__ import annotations

import hashlib
import json
import base64
import os
import re
import shlex
import threading
import time
import uuid
from collections.abc import Sequence
from contextlib import ExitStack
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Protocol

from pipeline.ctx import validate_lab_name
from pipeline.http import CallLedger, ExecuteHttp, HttpError, scrub
from . import storage
from . import instances as site_instances

PROTECTED_NAMES = frozenset({
    "Yoder-Taylor", "Pittsgrove-Taylor", "Orlando-Taylor",
    "Towson-Sanford", "SE-WAN",
})
PROTECTED_GROUPS = frozenset({
    "5.Network", "6.Network", "7.Network", "13.Network", "14.Network",
    "0.Network",
})
PLANE_ORDER = ("eve", "orchestrator", "mist", "site_builder")
#: Per-step absence flags for planes that prove absence STRAND by strand
#: (the orchestrator carries no plane-level ``absence`` key).
STEP_ABSENCE_FLAGS = {
    "orch-appliances": "appliances_absence",
    "orch-group": "group_absence",
    "orch-preconfigs": "preconfigs_absence",
}
TEARDOWN_STEPS: tuple[dict[str, str], ...] = (
    {"id": "eve-processes", "order": "1", "plane": "eve", "step": "stop EVE node processes and verify zero survivors", "why": "running VMs can re-register after their runtime directory is removed"},
    {"id": "eve-mounts", "order": "2", "plane": "eve", "step": "unmount the runtime tree deepest-first", "why": "mounted runtime paths must be released before removal"},
    {"id": "eve-lab", "order": "3", "plane": "eve", "step": "remove the EVE lab file", "why": "the lab definition is removed only after its processes and mounts are gone"},
    {"id": "eve-runtime", "order": "4", "plane": "eve", "step": "remove the EVE runtime directory", "why": "runtime removal is last on EVE so it cannot hide surviving processes"},
    {"id": "orch-deny", "order": "5", "plane": "orchestrator", "step": "deny discovered appliances", "why": "denial is the persistent registration wall"},
    {"id": "orch-appliances", "order": "6", "plane": "orchestrator", "step": "delete managed appliances", "why": "remove recorded appliances from the managed tree"},
    {"id": "orch-quiet", "order": "7", "plane": "orchestrator", "step": "observe the discovery quiet window", "why": "catch and deny registrations that arrive after teardown starts"},
    {"id": "orch-preconfigs", "order": "8", "plane": "orchestrator", "step": "delete preconfigurations", "why": "remove site-owned bootstrap configuration"},
    {"id": "orch-group", "order": "9", "plane": "orchestrator", "step": "delete the group", "why": "remove the now-empty site group"},
    {"id": "mist-unassign", "order": "10", "plane": "mist", "step": "unassign Mist inventory", "why": "release devices from the site"},
    {"id": "mist-inventory", "order": "11", "plane": "mist", "step": "delete Mist inventory", "why": "remove site-owned inventory"},
    {"id": "mist-site", "order": "12", "plane": "mist", "step": "delete the Mist site", "why": "remove the empty site"},
    {"id": "mist-templates", "order": "13", "plane": "mist", "step": "delete site-owned templates", "why": "remove templates after their site binding is gone"},
    {"id": "builder-record", "order": "14", "plane": "site_builder", "step": "retire deployment ownership and retain the saved definition", "why": "local evidence is retained until every remote plane is complete"},
)
STATES = frozenset({"pending", "running", "done", "failed", "skipped"})
PREVIEW_TTL_SECONDS = 600
ABSENT_VERIFIED = "absent (verified live)"
_SAFE_ID = re.compile(r"^[A-Za-z0-9_.:-]+$")


def _eve_lab_path(labs: str, code: str, site_name: str | None) -> str:
    try:
        name = validate_lab_name(site_name or "")
    except ValueError:
        name = code
    return f"{labs}/{name}.unl"


def _eve_process_stems(code: str, site_name: str, lab_file: str) -> tuple[str, str]:
    site_file = _eve_lab_path("", code, site_name).rsplit("/", 1)[-1]
    if site_file != f"{code}.unl" and lab_file.rsplit("/", 1)[-1] == site_file:
        return "", site_file[:-4]
    return code, site_name


def _eve_node_names(lab: dict[str, Any] | None) -> tuple[str, ...]:
    if not isinstance(lab, dict) or not isinstance(lab.get("nodes"), list):
        return ()
    return tuple(str(node["name"]) for node in lab["nodes"]
                 if isinstance(node, dict) and node.get("name"))


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _jsonable(value: Any) -> Any:
    """Secret-scrubbed, size-bounded audit representation."""
    try:
        raw = json.dumps(value, default=str)
    except Exception:  # noqa: BLE001 - audit must survive odd SDK values
        raw = repr(value)
    clean = scrub(raw)
    if len(clean) > 8000:
        clean = clean[:8000] + "...[truncated]"
    try:
        return json.loads(clean)
    except ValueError:
        return clean


class EveAdapter(Protocol):
    def inspect(self, code: str, site_name: str | None = None,
                expected_lab_uuid: str | None = None) -> dict[str, Any] | None: ...
    def process_survivors(self, lab_stem: str, lab_uuid: str,
                          name_stem: str = "",
                          node_names: tuple[str, ...] = (),
                          previously_owned: Sequence[dict[str, Any]] = ()) -> list[dict[str, Any]]: ...
    def process_identity(self, pid: int, starttime: str) -> str: ...
    def stop_node_process(self, pid: int,
                          evidence: dict[str, Any] | None = None) -> Any: ...
    def mounts(self, lab_uuid: str) -> list[str]: ...
    def unmount_lab(self, lab_uuid: str) -> Any: ...
    def remove_lab(self, code: str, lab_uuid: str,
                   lab_file: str, site_name: str | None = None) -> Any: ...
    def remove_runtime(self, lab_uuid: str) -> Any: ...
    def runtime_exists(self, lab_uuid: str) -> bool: ...


class MistAdapter(Protocol):
    def sites(self) -> list[dict[str, Any]]: ...
    def inventory(self, site_id: str | None = None) -> list[dict[str, Any]]: ...
    def unassign(self, site_id: str, macs: list[str]) -> Any: ...
    def delete_inventory(self, macs: list[str]) -> Any: ...
    def delete_site(self, site_id: str) -> Any: ...
    def templates(self) -> list[dict[str, Any]]: ...
    def delete_template(self, template_id: str) -> Any: ...


class OrchAdapter(Protocol):
    def appliances(self) -> list[dict[str, Any]]: ...
    def groups(self) -> list[dict[str, Any]]: ...
    def preconfigs(self) -> list[dict[str, Any]]: ...
    def discovered(self) -> list[dict[str, Any]]: ...
    def denied(self) -> list[dict[str, Any]]: ...
    def deny(self, row_id: str) -> Any: ...
    def delete_appliance(self, portal_object_id: str) -> Any: ...
    def delete_preconfig(self, preconfig_id: str) -> Any: ...
    def delete_group(self, group_id: str) -> Any: ...


class AppAdapter(Protocol):
    def exists(self, code: str) -> bool: ...
    def delete(self, code: str) -> Any: ...


@dataclass
class Adapters:
    eve: EveAdapter
    mist: MistAdapter
    orchestrator: OrchAdapter
    app: AppAdapter


class FileAppAdapter:
    def __init__(self, sites_dir: Path):
        self.sites_dir = sites_dir

    def _path(self, code: str) -> Path:
        return self.sites_dir / f"{code}.json"

    def exists(self, code: str) -> bool:
        return self._path(code).is_file()

    def delete(self, code: str) -> dict[str, str]:
        self._path(code).unlink(missing_ok=True)
        return {"deleted": code}


def _rows(payload: Any, keys: tuple[str, ...]) -> list[dict[str, Any]]:
    if isinstance(payload, list):
        return [row for row in payload if isinstance(row, dict)]
    if isinstance(payload, dict):
        for key in keys:
            if isinstance(payload.get(key), list):
                return [row for row in payload[key] if isinstance(row, dict)]
        # Orchestrator group trees are often nested.
        out: list[dict[str, Any]] = []
        if any(k in payload for k in ("id", "nePk", "name")):
            out.append(payload)
        for value in payload.values():
            if isinstance(value, (dict, list)):
                out.extend(_rows(value, keys))
        return out
    return []


def _eve_process_survivors(proc_rows: list[dict[str, Any]], lab_stem: str,
                           runtime_root: str, checker_pid: int,
                           name_stems: tuple[str, ...] = (),
                           node_names: tuple[str, ...] = (),
                           previously_owned: Sequence[dict[str, Any]] = ()) -> list[dict[str, Any]]:
    """Select genuine EVE processes from structured /proc evidence."""
    by_pid = {row["pid"]: row for row in proc_rows}
    excluded: set[int] = set()
    pid = checker_pid
    while pid > 0 and pid not in excluded:
        excluded.add(pid)
        row = by_pid.get(pid)
        if row is None:
            break
        pid = row["ppid"]

    qemu_pids = {
        row["pid"] for row in proc_rows
        if row["pid"] not in excluded and row["argv"] and
        (os.path.basename(row["argv"][0]) == "qemu" or
         os.path.basename(row["argv"][0]).startswith("qemu-system"))
    }
    rooted = {
        row["pid"] for row in proc_rows
        if row["pid"] in qemu_pids and
        (row["cwd"] == runtime_root or row["cwd"].startswith(runtime_root + "/"))
    } if runtime_root else set()
    matched = set(rooted)
    wrappers: set[int] = set()
    wrapper_names: dict[int, str] = {}
    target_prefixes = tuple(f"{stem}-".casefold() for stem in
                            (lab_stem, *name_stems) if stem)
    exact_node_names = {name.casefold() for name in node_names if name}
    for row in proc_rows:
        pid = row["pid"]
        argv = row["argv"]
        if pid in excluded or not argv:
            continue
        if not any(os.path.basename(arg) == "qemu_wrapper" for arg in argv[:2]):
            continue
        for index, arg in enumerate(argv[:-1]):
            if arg != "-t":
                continue
            target = argv[index + 1]
            target_matches = (
                target.casefold() in exact_node_names if node_names else
                any(target.casefold().startswith(prefix) and len(target) > len(prefix)
                    for prefix in target_prefixes)
            )
            if not target_matches:
                break
            owned_children = {
                child["pid"] for child in proc_rows
                if child["pid"] in qemu_pids and child["ppid"] == pid and
                (not runtime_root or child["pid"] in rooted)
            }
            rooted_wrapper = bool(runtime_root) and (
                row["cwd"] == runtime_root or row["cwd"].startswith(runtime_root + "/"))
            remembered = row.get("starttime") not in (None, "") and any(
                prior.get("kind") == "wrapper" and
                prior.get("pid") == pid and
                prior.get("starttime") is not None and
                prior["starttime"] == row["starttime"] and
                prior.get("target") == target and prior.get("cwd") == row["cwd"]
                for prior in previously_owned
            )
            if owned_children or rooted_wrapper or remembered:
                wrappers.add(pid)
                wrapper_names[pid] = target
                matched.update(owned_children)
            break

    matched.update(wrappers)
    return [{
        "pid": row["pid"],
        "name": wrapper_names.get(row["pid"], row["name"]),
        "starttime": row.get("starttime"),
        "kind": "wrapper" if row["pid"] in wrappers else "qemu",
        "target": wrapper_names.get(row["pid"], ""),
        "runtime_root": runtime_root,
        "cwd": row["cwd"],
    } for row in proc_rows if row["pid"] in matched]


class HttpMistAdapter:
    def __init__(self, http: ExecuteHttp, org: str):
        self.http, self.org = http, org

    def sites(self) -> list[dict[str, Any]]:
        return _rows(self.http.call("decommission", "mist", "GET",
                    f"/orgs/{self.org}/sites"), ("sites", "data", "rows"))

    def inventory(self, site_id: str | None = None) -> list[dict[str, Any]]:
        return _rows(self.http.call("decommission", "mist", "GET",
                    f"/orgs/{self.org}/inventory",
                    **({"params": {"site_id": site_id}} if site_id else {})),
                    ("inventory", "devices", "data", "rows"))

    def unassign(self, site_id: str, macs: list[str]) -> Any:
        response = self.http.call("decommission", "mist", "PUT",
            f"/orgs/{self.org}/inventory",
            json={"op": "unassign", "macs": macs})
        return self._inventory_result("unassign", macs, response)

    def delete_inventory(self, macs: list[str]) -> Any:
        response = self.http.call("decommission", "mist", "PUT",
            f"/orgs/{self.org}/inventory",
            json={"op": "delete", "macs": macs})
        return self._inventory_result("delete", macs, response)

    @staticmethod
    def _inventory_result(operation: str, macs: list[str], response: Any) -> Any:
        expected_keys = {"op", "success", "error", "reason"}
        valid = (
            isinstance(response, dict)
            and set(response) == expected_keys
            and response.get("op") == operation
            and isinstance(response.get("success"), list)
            and isinstance(response.get("error"), list)
            and response.get("error") == []
            and all(mac in response.get("success", []) for mac in macs)
        )
        if not valid:
            raise MistInventoryOperationError(response)
        return response

    def delete_site(self, site_id: str) -> Any:
        return self.http.call("decommission", "mist", "DELETE",
                              f"/sites/{site_id}")

    def templates(self) -> list[dict[str, Any]]:
        return _rows(self.http.call("decommission", "mist", "GET",
                    f"/orgs/{self.org}/networktemplates"),
                    ("networktemplates", "templates", "data", "rows"))

    def delete_template(self, template_id: str) -> Any:
        return self.http.call("decommission", "mist", "DELETE",
            f"/orgs/{self.org}/networktemplates/{template_id}")


class MistInventoryOperationError(RuntimeError):
    def __init__(self, envelope: Any):
        self.envelope = envelope
        super().__init__(
            "Mist inventory operation returned an unsuccessful envelope: "
            + json.dumps(envelope, sort_keys=True))


class HttpOrchAdapter:
    def __init__(self, http: ExecuteHttp):
        self.http = http

    def appliances(self) -> list[dict[str, Any]]:
        return _rows(self.http.call("decommission", "orch", "GET",
                    "/appliance"), ("appliances", "data", "rows"))

    def groups(self) -> list[dict[str, Any]]:
        return _rows(self.http.call("decommission", "orch", "GET",
                    "/gms/group"), ("groups", "data", "rows", "children"))

    def preconfigs(self) -> list[dict[str, Any]]:
        return _rows(self.http.call("decommission", "orch", "GET",
                    "/gms/appliance/preconfiguration"),
                    ("preconfigurations", "preconfigs", "data", "rows"))

    def discovered(self) -> list[dict[str, Any]]:
        return _rows(self.http.call("decommission", "orch", "GET",
                    "/appliance/discovered"), ("appliances", "data", "rows"))

    def denied(self) -> list[dict[str, Any]]:
        return _rows(self.http.call("decommission", "orch", "GET",
                    "/appliance/denied"), ("appliances", "data", "rows"))

    def deny(self, row_id: str) -> Any:
        return self.http.call("decommission", "orch", "POST",
                              "/appliance/discovered/deny", params={"id": row_id})

    def delete_appliance(self, portal_object_id: str) -> Any:
        try:
            return self.http.call("decommission", "orch", "DELETE",
                "/appliance/discovered/delete",
                params={"portalObjectId": portal_object_id})
        except HttpError as exc:
            # The correct route reports an already-absent discovered
            # appliance as an application error. A status alone (especially
            # a route-level 404) proves nothing and must remain a failure.
            if "discovered appliance not found in the database" in exc.snippet.lower():
                return {"status": exc.status, "satisfied": "already absent"}
            raise

    def delete_group(self, group_id: str) -> Any:
        try:
            return self.http.call("decommission", "orch", "DELETE",
                "/gms/group", params={"id": group_id})
        except HttpError as exc:
            # Match the application's resource-specific response, including
            # the requested key. A bare route 404 is not absence evidence.
            absent = re.search(
                rf"gms group with key:\s*{re.escape(group_id)}\s+"
                r"not found in database\.?\s*$",
                exc.snippet,
                flags=re.IGNORECASE,
            )
            if absent:
                return {"status": exc.status, "satisfied": "already absent"}
            raise

    def delete_preconfig(self, preconfig_id: str) -> Any:
        return self.http.call("decommission", "orch", "DELETE",
            "/gms/appliance/preconfiguration",
            params={"preconfigId": preconfig_id})


class SshEveAdapter:
    """EVE teardown using recorded runtime ownership (never pkill)."""
    LABS = "/opt/unetlab/labs/Lab"
    TMP = "/opt/unetlab/tmp/2"

    def __init__(self) -> None:
        from pipeline.stages.eve_lab import _ssh_env, ssh_connect
        host, user, key = _ssh_env()
        self.client = ssh_connect(host, user, key)

    def _exec(self, command: str) -> str:
        status, out, err = self.client.exec(command, timeout=120)
        if status:
            raise RuntimeError(f"EVE command exit {status}: {scrub(err or out)}")
        return out

    def inspect(self, code: str, site_name: str | None = None,
                expected_lab_uuid: str | None = None) -> dict[str, Any] | None:
        return self.inspect_with_foreign(code, site_name, expected_lab_uuid)[0]

    def inspect_with_foreign(self, code: str, site_name: str | None = None,
                             expected_lab_uuid: str | None = None
                             ) -> tuple[dict[str, Any] | None, list[str]]:
        if not _SAFE_ID.fullmatch(code):
            raise ValueError("unsafe EVE identifier")
        from defusedxml import ElementTree

        def parse(path: str, xml: str) -> dict[str, Any]:
            root = ElementTree.fromstring(xml)
            if root.tag != "lab":
                raise ValueError(f"invalid EVE lab file: {path}")
            return {"file": path, "lab_uuid": root.get("id"),
                    "nodes": [{"id": n.get("id"), "name": n.get("name"),
                               "uuid": n.get("uuid")} for n in root.iter("node")]}

        legacy_path = f"{self.LABS}/{code}.unl"
        site_path = _eve_lab_path(self.LABS, code, site_name)
        if expected_lab_uuid is not None:
            labs = []
            for path in dict.fromkeys((site_path, legacy_path)):
                status, out, err = self.client.exec(
                    f"if [ -f {shlex.quote(path)} ]; then cat {shlex.quote(path)} || exit 2; "
                    "else exit 1; fi", timeout=30)
                if status == 1:
                    continue
                if status:
                    raise RuntimeError(f"EVE command exit {status}: {scrub(err)}")
                labs.append(parse(path, out))
            matches = [lab for lab in labs if lab["lab_uuid"] == expected_lab_uuid]
            foreign = [lab["file"] for lab in labs if lab["lab_uuid"] != expected_lab_uuid]
            if len(matches) > 1:
                raise ValueError(f"ambiguous EVE labs: multiple files match {expected_lab_uuid}")
            return (matches[0] if matches else None, foreign)
        if site_path != legacy_path:
            status, _, err = self.client.exec(
                f"test -f {shlex.quote(site_path)} && test -f {shlex.quote(legacy_path)}",
                timeout=30)
            if status == 0:
                raise ValueError(
                    f"ambiguous EVE labs: both {site_path} and {legacy_path} "
                    "exist; resolve (archive/remove one) before decommissioning")
            if status != 1:
                raise RuntimeError(f"EVE command exit {status}: {scrub(err)}")
        command = (
            f"if [ -f {shlex.quote(site_path)} ]; then path={shlex.quote(site_path)}; "
            f"elif [ -f {shlex.quote(legacy_path)} ]; then path={shlex.quote(legacy_path)}; "
            "else exit 1; fi; printf '%s\\n' \"$path\"; sed -n '1,240p' \"$path\""
        )
        status, out, err = self.client.exec(command, timeout=30)
        if status == 1:
            return None, []
        if status:
            raise RuntimeError(f"EVE command exit {status}: {scrub(err)}")
        path, _, xml = out.partition("\n")
        lab = parse(path, xml)
        return lab, []

    def process_survivors(self, lab_stem: str, lab_uuid: str,
                          name_stem: str = "",
                          node_names: tuple[str, ...] = (),
                          previously_owned: Sequence[dict[str, Any]] = ()) -> list[dict[str, Any]]:
        if ((lab_stem and not _SAFE_ID.fullmatch(lab_stem)) or
                (not lab_stem and not name_stem) or
                (lab_uuid and not _SAFE_ID.fullmatch(lab_uuid))):
            raise ValueError("unsafe EVE lab identity")
        cwd_read = ("cwd=$(readlink \"/proc/$pid/cwd\" 2>/dev/null) || cwd=; "
                    "case \"$cwd\" in *' (deleted)') cwd=;; esac; ") if lab_uuid else "cwd=; "
        script = (
            "printf 'SELF\\t%s\\n' \"$$\"; for d in /proc/[0-9]*; do "
            "pid=${d#/proc/}; ppid=$(awk '/^PPid:/{print $2}' \"$d/status\" 2>/dev/null) || continue; "
            "[ -r \"$d/cmdline\" ] || continue; "
            "starttime=$(awk '{sub(/^.*[)] /,\"\"); print $20}' "
            "\"$d/stat\" 2>/dev/null) || continue; "
            f"{cwd_read}"
            "printf '%s\\t%s\\t%s\\t' \"$pid\" \"$ppid\" \"$starttime\"; "
            "printf '%s' \"$cwd\" | base64 | tr -d '\\n'; printf '\\t'; "
            "base64 < \"$d/cmdline\" 2>/dev/null | tr -d '\\n'; printf '\\t'; "
            "base64 < \"$d/comm\" 2>/dev/null | tr -d '\\n'; printf '\\n'; done"
        )
        output = self._exec(script).splitlines()
        checker_pid = int(output[0].partition("\t")[2]) if output and output[0].startswith("SELF\t") else -1
        proc_rows: list[dict[str, Any]] = []
        for line in output[1:]:
            fields = line.split("\t")
            if (len(fields) != 6 or not fields[0].isdigit() or
                    not fields[1].isdigit() or not fields[2].isdigit()):
                continue
            try:
                cwd = base64.b64decode(fields[3]).decode(errors="replace")
                argv = [part.decode(errors="replace") for part in
                        base64.b64decode(fields[4]).split(b"\0") if part]
                name = base64.b64decode(fields[5]).decode(errors="replace").rstrip("\n")
            except (ValueError, base64.binascii.Error):
                continue
            proc_rows.append({"pid": int(fields[0]), "ppid": int(fields[1]),
                              "starttime": fields[2], "cwd": cwd,
                              "argv": argv, "name": name})
        root = f"{self.TMP}/{lab_uuid}" if lab_uuid else ""
        return _eve_process_survivors(proc_rows, lab_stem, root, checker_pid,
                                      (name_stem,) if name_stem else (), node_names,
                                      previously_owned)

    @staticmethod
    def _process_identity_script() -> str:
        return """import os, sys
pid, expected = sys.argv[1:]
path = f"/proc/{pid}"
try:
    with open(path + "/stat") as stream:
        stat = stream.read()
except FileNotFoundError:
    # A missing stat file is not enough if the process directory still exists.
    os.stat("/proc/self/stat")
    try:
        os.stat(path)
    except FileNotFoundError:
        # A hidden /proc entry is not proof of exit; pinning also detects it.
        try:
            pidfd = os.pidfd_open(int(pid))
        except ProcessLookupError:
            print("exited")
            sys.exit(0)
        os.close(pidfd)
    sys.exit("process identity is unreadable")
end = stat.rfind(")")
if not stat.startswith(pid + " (") or end < 0:
    sys.exit("invalid process stat")
fields = stat[end + 2:].split()
if len(fields) <= 19 or not fields[19].isdigit():
    sys.exit("invalid process start time")
print("same" if fields[19] == expected else "exited")
"""

    def process_identity(self, pid: int, starttime: str) -> str:
        if (not isinstance(pid, int) or pid <= 1 or
                not isinstance(starttime, str) or not starttime.isdigit()):
            raise ValueError("valid EVE process identity is required")
        command = "python3 -c " + shlex.quote(self._process_identity_script()) + " " + " ".join(
            shlex.quote(str(value)) for value in (pid, starttime))
        result = self._exec(command).strip()
        if result not in ("same", "exited"):
            raise RuntimeError("invalid EVE process identity readback")
        return result

    @staticmethod
    def _stop_node_process_script() -> str:
        return """import os, select, signal, sys, time
pid = int(sys.argv[1])
expected_start, root, expected_cwd, kind, target = sys.argv[2:]
def read_process():
    with open(f"/proc/{pid}/stat") as stream:
        stat = stream.read()
    fields = stat[stat.rfind(")") + 2:].split()
    start = fields[19]
    state = fields[0]
    with open(f"/proc/{pid}/cmdline", "rb") as stream:
        argv = [part.decode(errors="replace") for part in stream.read().split(b"\\0") if part]
    cwd = os.readlink(f"/proc/{pid}/cwd")
    return start, argv, cwd, state
def refuse(message):
    sys.exit("refusing to signal EVE process: " + message)
try:
    if not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
        refuse("atomic process signaling is unavailable")
    pidfd = os.pidfd_open(pid)
except (OSError, ValueError) as exc:
    refuse(f"could not pin process identity: {exc}")
try:
    start, argv, cwd, state = read_process()
except (OSError, IndexError, ValueError) as exc:
    refuse(f"process disappeared or is unreadable: {exc}")
if start != expected_start:
    refuse("start time changed")
if cwd != expected_cwd:
    refuse("working directory changed")
if kind == "qemu":
    executable = os.path.basename(argv[0]) if argv else ""
    if not (executable == "qemu" or executable.startswith("qemu-system")):
        refuse("executable is not QEMU")
    if not (cwd == root or cwd.startswith(root + "/")):
        refuse("QEMU cwd is outside the expected runtime root")
else:
    if not any(os.path.basename(arg) == "qemu_wrapper" for arg in argv[:2]):
        refuse("executable is not qemu_wrapper")
    try:
        target_index = argv.index("-t")
    except ValueError:
        refuse("wrapper target is missing")
    if target_index + 1 >= len(argv) or argv[target_index + 1] != target:
        refuse("wrapper target changed")
    owned_child = False
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        child_pid = int(entry)
        if child_pid == pid:
            continue
        try:
            with open(f"/proc/{child_pid}/status") as stream:
                status = stream.read()
            parent = next(line.split()[1] for line in status.splitlines()
                          if line.startswith("PPid:"))
            if int(parent) != pid:
                continue
            with open(f"/proc/{child_pid}/cmdline", "rb") as stream:
                child_argv = [part.decode(errors="replace")
                              for part in stream.read().split(b"\\0") if part]
            child_cwd = os.readlink(f"/proc/{child_pid}/cwd")
            executable = os.path.basename(child_argv[0]) if child_argv else ""
            if ((executable == "qemu" or executable.startswith("qemu-system")) and
                    (child_cwd == root or child_cwd.startswith(root + "/"))):
                owned_child = True
                break
        except (OSError, ValueError, StopIteration):
            continue
    if not owned_child and not (cwd == root or cwd.startswith(root + "/")):
        refuse("wrapper has no QEMU child in the expected runtime root")
def send_signal(sig):
    try:
        signal.pidfd_send_signal(pidfd, sig)
    except ProcessLookupError:
        sys.exit(0)
    except (OSError, ValueError) as exc:
        refuse(f"could not signal process: {exc}")
def wait_for_exit():
    try:
        poller = select.poll()
        poller.register(pidfd, select.POLLIN | select.POLLHUP | select.POLLERR)
        deadline = time.monotonic() + 2
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            events = poller.poll(max(1, int(remaining * 1000)))
            for fd, event in events:
                if fd != pidfd or event & (select.POLLERR | select.POLLNVAL):
                    refuse("could not confirm process exit: pidfd poll error")
                if event & (select.POLLIN | select.POLLHUP):
                    return True
    except (OSError, ValueError) as exc:
        refuse(f"could not confirm process exit: pidfd poll error: {exc}")
send_signal(signal.SIGTERM)
if wait_for_exit():
    sys.exit(0)
send_signal(signal.SIGKILL)
if wait_for_exit():
    sys.exit(0)
refuse("process survived SIGKILL; could not confirm process exit")
"""

    def stop_node_process(self, pid: int,
                          evidence: dict[str, Any] | None = None) -> Any:
        if not isinstance(pid, int) or pid <= 1 or not isinstance(evidence, dict):
            raise ValueError("EVE process ownership evidence is required")
        starttime = evidence.get("starttime")
        root, cwd, kind, target = (
            evidence.get("runtime_root"), evidence.get("cwd"),
            evidence.get("kind"), evidence.get("target"))
        if (evidence.get("pid") != pid or not isinstance(starttime, str) or
                not starttime.isdigit() or not isinstance(root, str) or not root.startswith("/") or
                not isinstance(cwd, str) or not cwd.startswith("/") or
                kind not in ("qemu", "wrapper") or not isinstance(target, str) or
                (kind == "wrapper" and not target) or
                (kind == "qemu" and target)):
            raise ValueError("invalid EVE process ownership evidence")
        command = "python3 -c " + shlex.quote(self._stop_node_process_script()) + " " + " ".join(
            shlex.quote(str(value)) for value in
            (pid, starttime, root, cwd, kind, target))
        return self._exec(command)

    def mounts(self, lab_uuid: str) -> list[str]:
        if not _SAFE_ID.fullmatch(lab_uuid):
            raise ValueError("unsafe EVE lab uuid")
        root = f"{self.TMP}/{lab_uuid}"
        cmd = (f"findmnt -rn -o TARGET | awk '$0==\"{root}\" || "
               f"index($0,\"{root}/\")==1' | sort -Vr")
        return [row for row in self._exec(cmd).splitlines() if row]

    def unmount_lab(self, lab_uuid: str) -> Any:
        if not _SAFE_ID.fullmatch(lab_uuid):
            raise ValueError("unsafe EVE lab uuid")
        root = f"{self.TMP}/{lab_uuid}"
        select = (f"findmnt -rn -o TARGET | awk '$0==\"{root}\" || "
                  f"index($0,\"{root}/\")==1' | sort -Vr")
        cmd = (f"mounts=$({select}); while IFS= read -r m; do [ -z \"$m\" ] || "
               "umount -- \"$m\" || exit 1; done <<EOF\n$mounts\nEOF\n"
               f"remaining=$({select}); [ -z \"$remaining\" ] || "
               "{ printf 'mounts remain: %s\\n' \"$remaining\" >&2; exit 1; }")
        return self._exec(cmd)

    def remove_lab(self, code: str, lab_uuid: str,
                   lab_file: str, site_name: str | None = None) -> Any:
        if not _SAFE_ID.fullmatch(code) or not _SAFE_ID.fullmatch(lab_uuid):
            raise ValueError("unsafe EVE identifier")
        legacy_path = f"{self.LABS}/{code}.unl"
        site_path = _eve_lab_path(self.LABS, code, site_name)
        if lab_file not in (site_path, legacy_path):
            raise ValueError("unsafe or unexpected inspected EVE lab path")
        script = (
            "import fcntl, os, sys, xml.etree.ElementTree as ET\n"
            "path, expected, lock_path = sys.argv[1:]\n"
            "with open(lock_path, 'a') as lock:\n"
            "    fcntl.flock(lock, fcntl.LOCK_EX)\n"
            "    try:\n"
            "        root = ET.parse(path).getroot()\n"
            "    except FileNotFoundError:\n"
            "        sys.exit(0)\n"
            "    if root.tag != 'lab' or root.get('id') != expected:\n"
            "        sys.exit('EVE lab UUID changed; refusing removal')\n"
            "    os.unlink(path)\n"
        )
        command = (f"python3 -c {shlex.quote(script)} "
                   f"{shlex.quote(lab_file)} {shlex.quote(lab_uuid)} "
                   f"{shlex.quote(f'{self.LABS}/.site-builder-upload.lock')}")
        return self._exec(command)

    def remove_runtime(self, lab_uuid: str) -> Any:
        if not _SAFE_ID.fullmatch(lab_uuid):
            raise ValueError("unsafe EVE lab uuid")
        return self._exec(f"rm -rf -- {shlex.quote(f'{self.TMP}/{lab_uuid}')}")

    def runtime_exists(self, lab_uuid: str) -> bool:
        if not _SAFE_ID.fullmatch(lab_uuid):
            raise ValueError("unsafe EVE lab uuid")
        status, _, _ = self.client.exec(
            f"test -e {shlex.quote(f'{self.TMP}/{lab_uuid}')}", timeout=30)
        return status == 0


class _LazyAdapter:
    """Construct a credentialed adapter only on its first actual call."""
    def __init__(self, factory: Callable[[], Any]):
        self.factory, self.instance = factory, None

    def __getattr__(self, name: str) -> Any:
        if self.instance is None:
            self.instance = self.factory()
        return getattr(self.instance, name)


def live_adapters(data_root: Path) -> Adapters:
    http: ExecuteHttp | None = None

    def get_http() -> ExecuteHttp:
        nonlocal http
        if http is None:
            http = ExecuteHttp.from_env(CallLedger())
        return http

    def mist() -> HttpMistAdapter:
        org = os.environ.get("MIST_ORG_ID", "").strip()
        if not org:
            raise ValueError("MIST_ORG_ID is required")
        return HttpMistAdapter(get_http(), org)

    return Adapters(_LazyAdapter(SshEveAdapter), _LazyAdapter(mist),
                    _LazyAdapter(lambda: HttpOrchAdapter(get_http())),
                    FileAppAdapter(data_root / "sites"))


class DecommissionService:
    def __init__(self, data_root: Path, adapters: Adapters,
                 *, now: Callable[[], float] = time.time,
                 sleep: Callable[[float], None] = time.sleep,
                 orch_poll_interval: float = 10.0,
                 orch_poll_budget: float = 600.0,
                 discovery_quiet_seconds: float = 90.0,
                 discovery_poll_interval: float = 10.0,
                 discovery_poll_budget: float = 300.0):
        self.data_root, self.adapters = Path(data_root), adapters
        self.now, self.sleep = now, sleep
        self.orch_poll_interval, self.orch_poll_budget = orch_poll_interval, orch_poll_budget
        self.discovery_quiet_seconds = discovery_quiet_seconds
        self.discovery_poll_interval = discovery_poll_interval
        self.discovery_poll_budget = discovery_poll_budget
        self._previews: dict[str, dict[str, Any]] = {}

    @property
    def root(self) -> Path:
        path = self.data_root / "decommissions"
        path.mkdir(parents=True, exist_ok=True)
        return path

    def _manifest(self, code: str) -> dict[str, Any]:
        path = self.data_root / "sites" / f"{code}.json"
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise LookupError(f"site '{code}' not found") from exc
        return value

    def _latest_build_dir(self, code: str) -> Path | None:
        dirs = self._build_dirs(code)
        return dirs[0] if dirs else None

    def _build_dirs(self, code: str) -> list[Path]:
        return sorted(
            (p for p in (self.data_root / "builds").glob(f"{code}-*")
             if p.is_dir()),
            key=lambda p: p.name, reverse=True)

    def _latest_artifact(self, code: str, name: str) -> dict[str, Any]:
        for directory in self._build_dirs(code):
            value = self._load(directory / name)
            if value:
                return value
        return {}

    @staticmethod
    def _parse_iso_timestamp(raw: Any) -> datetime | None:
        if not isinstance(raw, str):
            return None
        try:
            value = datetime.fromisoformat(
                raw[:-1] + "+00:00" if raw.endswith("Z") else raw)
        except ValueError:
            return None
        if value.tzinfo is None or value.utcoffset() is None:
            return None
        return value.astimezone(timezone.utc)

    @staticmethod
    def _record_matches_dir(raw_out_dir: Any, directory: Path) -> bool:
        if not isinstance(raw_out_dir, str) or not raw_out_dir.strip():
            return False
        raw = Path(raw_out_dir)
        try:
            if raw.resolve() == directory.resolve():
                return True
        except OSError:
            if raw == directory:
                return True
        return (raw.name == directory.name and
                raw.parent.name == directory.parent.name)

    @staticmethod
    def _directory_base_timestamp(code: str,
                                  directory: Path) -> datetime | None:
        prefix = f"{code}-"
        if not directory.name.startswith(prefix):
            return None
        suffix = directory.name[len(prefix):]
        match = re.fullmatch(
            r"(\d{8}T\d{6}Z)(?:-([0-9a-fA-F]{8}))?", suffix)
        if match is None:
            return None
        try:
            stamp = datetime.strptime(
                match.group(1), "%Y%m%dT%H%M%SZ")
        except ValueError:
            return None
        return stamp.replace(tzinfo=timezone.utc)

    @staticmethod
    def _timestamp_precision_is_seconds(raw: Any) -> bool:
        return not (isinstance(raw, str)
                    and re.search(r"\d{2}:\d{2}:\d{2}\.\d+", raw))

    def _build_registry_records(self, code: str) -> list[dict[str, Any]]:
        records: list[dict[str, Any]] = []
        for path in sorted((self.data_root / "builds").glob("*.json")):
            value = self._load(path)
            if not value or value.get("code") != code:
                continue
            out_dir = value.get("out_dir")
            if isinstance(out_dir, str) and out_dir.strip():
                records.append(value)
        return records

    def _instance_build_dirs(self, code: str,
                             manifest: dict[str, Any]) -> tuple[list[Path], str | None]:
        """Newest-first build directories belonging to this saved-site instance.

        Membership is bound to the immutable site-instance identity in the
        build registry; full-precision ``started_utc`` orders the result.
        Legacy records/directories without an identity fall back to timestamp
        matching against the persisted boundary, failing closed when the
        directory's truncated second could straddle a fractional boundary.
        """
        dirs = self._build_dirs(code)
        instance = site_instances.read_instance(self.data_root, code)
        boundary: datetime | None = None
        current_id: str | None = None
        if instance is not None:
            current_id = str(instance.get("instance_id") or "")
            boundary = self._parse_iso_timestamp(instance.get("created_utc"))
            if boundary is None:
                boundary = self._parse_iso_timestamp(
                    manifest.get("generated_utc"))
        else:
            raw = manifest.get("generated_utc")
            if raw is None:
                return [], "generated_utc missing"
            if not isinstance(raw, str):
                return [], "generated_utc malformed"
            try:
                generated = datetime.fromisoformat(
                    raw[:-1] + "+00:00" if raw.endswith("Z") else raw)
            except ValueError:
                return [], "generated_utc malformed"
            if generated.tzinfo is None or generated.utcoffset() is None:
                return [], "generated_utc no timezone"
            boundary = generated.astimezone(timezone.utc)
            current_id = site_instances.legacy_instance_id(raw)

        records = self._build_registry_records(code)
        included: list[tuple[datetime, str, Path]] = []
        for directory in dirs:
            matches = [record for record in records
                       if self._record_matches_dir(
                           record.get("out_dir"), directory)]
            if len(matches) > 1:
                return [], (f"build registry has conflicting records for "
                            f"{directory.name}")
            record = matches[0] if matches else None
            if instance and instance.get("retired_by") and not (
                    record and record.get("site_instance_id") == current_id):
                continue
            record_id = None
            if record is not None and record.get("site_instance_id"):
                record_id = str(record.get("site_instance_id"))
            if record_id is not None and current_id is not None:
                if record_id != current_id:
                    continue  # belongs to a previous/recreated site instance
                started = self._parse_iso_timestamp(record.get("started_utc"))
                if started is None:
                    return [], (f"build registry started_utc is malformed for "
                                f"{directory.name}")
                included.append((started, directory.name, directory))
                continue

            raw_started = record.get("started_utc") if record is not None else None
            built = self._parse_iso_timestamp(raw_started)
            if built is not None:
                seconds_precision = self._timestamp_precision_is_seconds(
                    raw_started)
            else:
                built = self._directory_base_timestamp(code, directory)
                if built is None:
                    continue  # unrelated/unparseable directory name
                seconds_precision = True
            if boundary is None:
                return [], "site instance creation timestamp is malformed"
            if not seconds_precision or boundary.microsecond == 0:
                if built >= boundary:
                    included.append((built, directory.name, directory))
                continue
            if built.replace(microsecond=0) == boundary.replace(microsecond=0):
                return [], (f"build timestamp precision is ambiguous for "
                            f"{directory.name}")
            if built >= boundary:
                included.append((built, directory.name, directory))
        included.sort(key=lambda row: (row[0], row[1]), reverse=True)
        return [row[2] for row in included], None

    def _first_artifact(self, dirs: list[Path],
                        name: str) -> tuple[Path | None, dict[str, Any]]:
        for directory in dirs:
            value = self._load(directory / name)
            if value:
                return directory, value
        return None, {}

    @staticmethod
    def _load(path: Path) -> dict[str, Any]:
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
            return value if isinstance(value, dict) else {}
        except (OSError, ValueError):
            return {}

    def _evidence(self, code: str, manifest: dict[str, Any]) -> dict[str, Any]:
        # Explicit evidence supports migrated records.  Normal builds source
        # the same fields from immutable execute artifacts.
        evidence = dict(manifest.get("decommission_ownership") or {})
        build = self._latest_build_dir(code)
        if build:
            all_dirs = self._build_dirs(code)
            instance_dirs, instance_error = self._instance_build_dirs(
                code, manifest)
            has_instance_artifacts = any(
                (directory / artifact).is_file()
                for directory in all_dirs
                for artifact in ("mist-site-execute.json",
                                 "vex-adopt-execute.json",
                                 "ecv-register-execute.json"))
            if has_instance_artifacts and instance_error:
                evidence["_mist_ambiguities"] = [
                    "site instance cannot be established "
                    f"({instance_error})"]
            # Registration evidence is independent of Mist/verification
            # artifacts (ZTP registers before swg_enable/mist_site can fail)
            # and is always scoped to the current site instance.
            scoped_dirs = instance_dirs if not instance_error else []
            current_instance = site_instances.read_instance(self.data_root, code) or {}
            artifact_dirs = (instance_dirs if not instance_error else
                             [] if current_instance.get("retired_by") else all_dirs)
            # A plan alone is not evidence that these identities reached EVE.
            executed_dirs = [directory for directory in artifact_dirs
                             if (directory / "eve-lab-execute.json").is_file()]
            _, identity = self._first_artifact(executed_dirs, "identity-map.json")
            mist = {}
            vex = {}
            _, group = self._first_artifact(artifact_dirs, "group-execute.json")
            _, register = self._first_artifact(
                scoped_dirs, "ecv-register-execute.json")
            snapshot_register: dict[str, Any] = {}
            _, preconfig = self._first_artifact(
                artifact_dirs, "preconfig-execute.json")
            switch = {}
            _, verify = self._first_artifact(
                artifact_dirs, "verify-execute.json")
            if identity:
                evidence.setdefault("eve", {
                    "lab_uuid": identity.get("lab_uuid"),
                    "nodes": [{"id": row.get("node_id"),
                               "name": row.get("new_name"),
                               "uuid": row.get("new_uuid")}
                              for row in identity.get("changes", [])
                              if row.get("node_id")],
                })
            # Mist evidence is one site-instance snapshot, not a per-file merge
            # across historical builds that happened to reuse this code.
            if "mist" not in evidence:
                if instance_error:
                    instance_dirs = []
                mist_rows = []
                for directory in instance_dirs:
                    value = self._load(directory / "mist-site-execute.json")
                    if value:
                        mist_rows.append((directory, value))
                site_ids = {str((value.get("site") or {}).get("site_id") or "").strip()
                            for _, value in mist_rows}
                site_ids.discard("")
                if len(site_ids) > 1:
                    evidence["_mist_ambiguities"] = [
                        "in-instance mist-site artifacts disagree on site_id: "
                        + ", ".join(sorted(site_ids))]
                newest_vex_path = next(
                    (directory / "vex-adopt-execute.json"
                     for directory in instance_dirs
                     if (directory / "vex-adopt-execute.json").is_file()), None)
                if mist_rows:
                    evidence_dir, mist = mist_rows[0]
                    # Mist identity enrichment reads the registration artifact
                    # from the SAME snapshot directory, never another build's.
                    snapshot_register = self._load(
                        evidence_dir / "ecv-register-execute.json")
                    switch = self._load(
                        evidence_dir / "mist-switch-template-execute.json")
                    instance_site_id = str(
                        (mist.get("site") or {}).get("site_id") or "").strip()
                    if newest_vex_path is not None:
                        candidate = self._load(newest_vex_path)
                        vex_site_id = str(candidate.get("site_id") or "").strip()
                        if not vex_site_id or self._site_id(vex_site_id) != self._site_id(
                                instance_site_id):
                            evidence.setdefault("_mist_ambiguities", []).append(
                                "vex-adopt artifact site_id "
                                f"{vex_site_id or '<missing>'} does not match Mist site "
                                f"{instance_site_id or '<missing>'}")
                        else:
                            vex = candidate
                elif newest_vex_path is not None:
                    evidence.setdefault("_mist_ambiguities", []).append(
                        "vex-adopt artifact cannot be linked because no in-instance "
                        "Mist site evidence exists")
            site = mist.get("site") or {}
            assignments = mist.get("inventory") or mist.get("assignments") or {}
            mist_ids = [row for row in mist.get("mist_device_ids", [])
                        if isinstance(row, dict)]
            ne_apps = [row for row in (mist.get("ne_pk") or {}).get("appliances", [])
                       if isinstance(row, dict)]
            register_apps = [row for row in snapshot_register.get("appliances", [])
                             if isinstance(row, dict)]
            ne_by_appliance = {str(row.get("appliance") or ""): row
                               for row in ne_apps}
            register_by_nepk = {str(row.get("nePk") or ""): row
                                for row in register_apps if row.get("nePk")}
            register_by_appliance = {str(row.get("appliance") or ""): row
                                     for row in register_apps}
            mist_devices = []
            for row in mist_ids:
                live_id = row.get("live_device_id")
                if str(live_id or "").strip().lower() == "unavailable":
                    live_id = ""
                mac = re.sub(r"[^0-9a-f]", "", str(
                    live_id or row.get("manifest_mac") or "").lower())
                if not mac:
                    continue
                appliance = str(row.get("appliance") or "")
                ne_row = ne_by_appliance.get(appliance) or {}
                nepk = str(row.get("nePk") or ne_row.get("nePk") or "")
                reg_row = (register_by_nepk.get(nepk) or
                           register_by_appliance.get(appliance) or {})
                mist_devices.append({
                    "kind": "ec-v", "mac": mac,
                    "name": str(ne_row.get("hostname") or ""),
                    "serial": re.sub(r"[^0-9a-f]", "", str(
                        reg_row.get("serial") or "").lower()),
                    "nePk": nepk, "source": "mist-site-execute.json",
                })
            vex_mac = (vex.get("mac") or
                       (vex.get("adoption_proof") or {}).get("mist_device_id") or
                       (vex.get("console") or {}).get("device_id"))
            inventory_macs = {re.sub(r"[^0-9a-f]", "", str(mac).lower())
                           for key in ("macs", "assigned", "unassigned",
                                       "assigned_macs")
                           for mac in (assignments.get(key) or []) if mac}
            recorded_id_macs = {row["mac"] for row in mist_devices}
            for mac in sorted(inventory_macs - recorded_id_macs):
                mist_devices.append({"kind": "ec-v", "mac": mac, "name": "",
                                     "serial": "", "nePk": "",
                                     "source": "mist-site-execute.json"})
            if vex_mac:
                mist_devices.append({
                    "kind": "vex",
                    "mac": re.sub(r"[^0-9a-f]", "", str(vex_mac).lower()),
                    "name": str(vex.get("target") or ""), "serial": "", "nePk": "",
                    "source": "vex-adopt-execute.json",
                })
            deduped_devices: dict[str, dict[str, Any]] = {}
            for device in mist_devices:
                old = deduped_devices.get(device["mac"])
                if old is None:
                    deduped_devices[device["mac"]] = device
                elif device["kind"] == "vex":
                    deduped_devices[device["mac"]] = {
                        **old, **device,
                        "name": device["name"] or old["name"],
                        "serial": device["serial"] or old["serial"],
                        "nePk": device["nePk"] or old["nePk"],
                    }
                elif device["name"] and not old["name"]:
                    deduped_devices[device["mac"]] = device
            mist_devices = [deduped_devices[mac] for mac in sorted(deduped_devices)]
            macs = sorted(deduped_devices)
            if site:
                mist_evidence = {"site_id": site.get("site_id"), "macs": macs,
                                 "devices": mist_devices}
                template = switch.get("template") or {}
                if template:
                    mist_evidence["templates"] = [{
                        "id": template.get("template_id"),
                        "name": template.get("name"),
                    }]
                if "mist" not in evidence:
                    evidence["mist"] = mist_evidence
            grp = group.get("group") or {}
            apps = (register.get("appliances") or verify.get("appliances") or
                    group.get("approvals") or [])
            convergence = {str(row.get("appliance")): row for row in
                           (register.get("preconfig_convergence") or {}).get("appliances", [])
                           if isinstance(row, dict)}
            normalized_apps = []
            for row in apps:
                if not isinstance(row, dict):
                    continue
                joined = convergence.get(str(row.get("appliance"))) or {}
                # [Card t_61afb1c0] Ownership identity is the portal object
                # id a LIVE orchestrator row carries — never a discovery or
                # approval queue id (97, 98, …), which can never match a
                # live row and produced a permanent false "shared group"
                # refusal.  Drop the queue ids so a record without a
                # recorded portal identity refuses honestly instead of
                # comparing the wrong number.
                normalized = {key: value for key, value in row.items()
                              if key not in ("approved_id", "discovery_id",
                                             "id")}
                normalized.update({
                    "nePk": row.get("nePk") or joined.get("nePk"),
                    "portal_object_id": (row.get("portalObjectId") or
                                         row.get("portal_object_id") or
                                         joined.get("portalObjectId") or
                                         joined.get("portal_object_id") or
                                         ""),
                    "serial": row.get("serial") or joined.get("serial") or
                              (joined.get("readback") or {}).get("serial") or "",
                })
                normalized_apps.append(normalized)
            if grp:
                evidence.setdefault("orchestrator", {
                    "group_id": grp.get("id"), "appliances": normalized_apps})
            preconfig_apps = preconfig.get("appliances") or []
            if "preconfigs" not in evidence:
                evidence["preconfigs"] = [
                    {"id": str(row.get("preconfig_id") or ""),
                     "name": str(row.get("name") or "")}
                    for row in preconfig_apps if isinstance(row, dict)
                    and row.get("name")]
            preconfig_group = preconfig.get("group") or {}
            if ("orchestrator" not in evidence and
                    preconfig_group.get("name")):
                evidence["orchestrator"] = {
                    "group_id": "",
                    "group_name": preconfig_group.get("name"),
                    "group_parent": preconfig_group.get("parent") or "6.Network",
                    "group_created": preconfig_group.get("existed") is False,
                    "appliances": [],
                }
        return evidence

    def protection_rules(self, code: str, manifest: dict[str, Any]) -> list[str]:
        """Permanent rules discoverable without contacting any plane."""
        rules: list[str] = []
        name = self._site_name(manifest)
        if name in PROTECTED_NAMES:
            rules.append(f"protected site-name rule matched: {name}")
        evidence = self._evidence(code, manifest)
        group = self._group_id({"id": (evidence.get("orchestrator") or {}).get("group_id")})
        if group in PROTECTED_GROUPS:
            rules.append(f"protected orchestrator-group rule matched: {group}")
        return rules

    @staticmethod
    def _site_name(manifest: dict[str, Any]) -> str:
        return str((manifest.get("site") or {}).get("name") or "")

    @staticmethod
    def _group_id(row: dict[str, Any]) -> str:
        # Appliance rows carry BOTH nePk (the appliance id) and groupId;
        # groupId must win or 22.NE would be misread as 22.NE.Network.
        value = row.get("groupId") or row.get("group_id") or row.get("id") or row.get("nePk") or ""
        text = str(value)
        return text if text.endswith(".Network") else (f"{text}.Network" if text else "")

    @staticmethod
    def _portal_id(row: dict[str, Any]) -> str:
        return str(row.get("portalObjectId") or row.get("portal_object_id") or
                   row.get("approved_id") or row.get("discovery_id") or
                   row.get("id") or "")

    @staticmethod
    def _nepk(row: dict[str, Any]) -> str:
        return str(row.get("nePk") or row.get("ne_pk") or "")

    @staticmethod
    def _mac(row: dict[str, Any]) -> str:
        return re.sub(r"[^0-9a-f]", "", str(row.get("mac") or "").lower())

    @staticmethod
    def _site_id(value: Any) -> str:
        return str(value or "").strip().lower()

    @staticmethod
    def _mist_opaque_token(recorded: dict[str, Any], live: dict[str, Any]) -> str:
        recorded_serial = re.sub(r"[^0-9a-f]", "", str(
            recorded.get("serial") or "").lower())
        live_serial = re.sub(r"[^0-9a-f]", "", str(live.get("serial") or "").lower())
        if (re.fullmatch(r"[0-9a-f]{32}", live_serial) and
                re.fullmatch(r"[0-9a-f]{12}", recorded_serial) and
                str(recorded.get("kind") or "").strip().lower() == "ec-v" and
                str(live.get("model") or "").strip().upper() == "EC-V" and
                str(live.get("type") or "").strip().lower() == "gateway"):
            return live_serial
        return ""

    @staticmethod
    def _mist_identity_error(recorded: dict[str, Any],
                             live: dict[str, Any]) -> str | None:
        recorded_name = str(recorded.get("name") or "").strip().lower()
        live_name = str(live.get("name") or live.get("hostname") or "").strip().lower()
        if recorded_name and live_name and recorded_name != live_name:
            return "unproven ownership: live device name disagrees with the build record"
        recorded_serial = re.sub(r"[^0-9a-f]", "", str(
            recorded.get("serial") or "").lower())
        live_serial = re.sub(r"[^0-9a-f]", "", str(live.get("serial") or "").lower())
        authorized = re.sub(r"[^0-9a-f]", "", str(
            recorded.get("authorized_opaque_serial") or "").lower())
        if authorized:
            if DecommissionService._mist_opaque_token(recorded, live) != authorized:
                return "unproven ownership: live device serial disagrees with the build record"
            return None
        opaque_token = DecommissionService._mist_opaque_token(recorded, live)
        if opaque_token:
            return None
        if recorded_serial and live_serial and recorded_serial != live_serial:
            return "unproven ownership: live device serial disagrees with the build record"
        return None

    @staticmethod
    def _mist_live_label(row: dict[str, Any]) -> str:
        return str(row.get("name") or row.get("hostname") or row.get("model") or "unknown")

    @staticmethod
    def _inventory_rows_by_mac(
            inventory_rows: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
        grouped: dict[str, list[dict[str, Any]]] = {}
        for row in inventory_rows:
            mac = DecommissionService._mac(row)
            if mac:
                grouped.setdefault(mac, []).append(row)
        return grouped

    def _duplicate_inventory_conflict(
            self, mac: str, rows: list[dict[str, Any]]) -> str | None:
        if len(rows) <= 1:
            return None
        sites = {self._site_id(row.get("site_id")) for row in rows}
        names = {str(row.get("name") or row.get("hostname") or "")
                 .strip().lower() for row in rows}
        serials = {re.sub(r"[^0-9a-f]", "", str(row.get("serial") or "")
                          .lower()) for row in rows}
        if len(sites) <= 1 and len(names) <= 1 and len(serials) <= 1:
            return None
        details = "; ".join(
            f"row {index + 1} site_id={row.get('site_id')!r} "
            f"name={row.get('name') or row.get('hostname') or ''!r} "
            f"serial={row.get('serial') or ''!r}"
            for index, row in enumerate(rows))
        return f"conflicting duplicate inventory rows for {mac}: {details}"

    def _mist_revalidate(self, job: dict[str, Any] | None,
                         inventory_rows: list[dict[str, Any]], *, site_id: str,
                         recorded_devices: dict[str, dict[str, Any]],
                         recorded_macs: set[str], stage: str) -> None:
        """Fail closed on assignment, identity, or target-set drift.

        Every inventory row for each normalized target MAC is validated (never
        a last-row/first-row projection), and contradictory duplicate rows are
        refused before any mutation list is built.
        """
        normalized_site = self._site_id(site_id)
        grouped = self._inventory_rows_by_mac(inventory_rows)
        duplicate_errors = []
        for mac in sorted(recorded_macs):
            conflict = self._duplicate_inventory_conflict(
                mac, grouped.get(mac, []))
            if conflict:
                duplicate_errors.append(conflict)
        if duplicate_errors:
            raise RuntimeError(
                "; ".join(duplicate_errors) + f" at {stage}; review required")
        target_rows = [(mac, row) for mac in sorted(recorded_macs)
                       for row in grouped.get(mac, [])]
        foreign = [(mac, row) for mac, row in target_rows
                   if self._site_id(row.get("site_id")) not in
                   ("", normalized_site)]
        if foreign:
            details = ", ".join(
                f"{mac} -> {row.get('site_id')}" for mac, row in foreign)
            raise RuntimeError(
                f"Mist changed assignment at {stage} for {details}; review required")
        identity_errors = [(mac, self._mist_identity_error(recorded_devices[mac], row))
                           for mac, row in target_rows if mac in recorded_devices]
        identity_errors = [(mac, error) for mac, error in identity_errors if error]
        if identity_errors:
            raise RuntimeError("Mist " + "; ".join(
                f"{mac}: {error}" for mac, error in identity_errors) +
                f" at {stage}; review required")
        unreviewed = [row for row in inventory_rows
                      if self._mac(row) not in recorded_macs
                      and self._site_id(row.get("site_id")) == normalized_site]
        if unreviewed:
            details = ", ".join(
                f"{self._mac(row) or '<missing-mac>'} ({self._mist_live_label(row)})"
                for row in unreviewed)
            raise RuntimeError(
                "Mist unrecorded device(s) bound to the site: " + details +
                f" not in the confirmed target list at {stage}; review required")

    @staticmethod
    def _authorization(preview: dict[str, Any]) -> dict[str, Any]:
        planes = preview.get("planes") or {}
        mist = planes.get("mist") or {}
        devices = mist.get("devices") or []
        normalize = lambda value: re.sub(  # noqa: E731 - shared identity rule
            r"[^0-9a-f]", "", str(value or "").lower())
        mist_macs = {normalize(mac) for mac in mist.get("macs", [])}
        mist_macs.update(normalize(row.get("mac")) for row in devices
                         if isinstance(row, dict))
        mist_macs.discard("")
        mist_devices = sorted((
                str(row.get("kind") or ""),
                normalize(row.get("mac")),
                str(row.get("name") or "").strip().lower(),
                normalize(row.get("serial")),
                normalize(row.get("authorized_opaque_serial")),
            ) for row in devices if isinstance(row, dict))
        mist_templates = sorted(
            str(row.get("id")) for row in mist.get("templates", [])
            if isinstance(row, dict) and row.get("id") not in (None, ""))
        orch = planes.get("orchestrator") or {}
        appliances = sorted((
            str(row.get("portal_object_id") or ""), str(row.get("nePk") or ""),
            re.sub(r"[^0-9a-f]", "", str(row.get("serial") or "").lower()),
            str(row.get("tag") or "").strip().lower(),
        ) for row in orch.get("appliances", []) if isinstance(row, dict))
        preconfigs = sorted((
            str(row.get("id") or ""),
            str(row.get("name") or "").strip().lower(),
        ) for row in orch.get("preconfigs", []) if isinstance(row, dict))
        return {
            "mist site": str((mist.get("site") or {}).get("id") or ""),
            "eve lab": str((planes.get("eve") or {}).get("lab_uuid") or ""),
            "orchestrator group": str(orch.get("group_id") or ""),
            "mist macs": sorted(mist_macs),
            "mist devices": mist_devices,
            "mist templates": mist_templates,
            "orchestrator appliances": appliances,
            "orchestrator preconfigs": preconfigs,
        }

    @staticmethod
    def _site_tag_prefixes(code: str, manifest: dict[str, Any]) -> tuple[str, ...]:
        """Return exact appliance tags plus the dash-delimited site prefix."""
        values = [f"{code.upper()}-"]
        tags = manifest.get("appliance_tags") or {}
        tag_values = tags.values() if isinstance(tags, dict) else tags
        values.extend(str(value).strip().upper() for value in tag_values if value)
        return tuple(dict.fromkeys(values))

    @staticmethod
    def _site_tagged(value: Any, prefixes: tuple[str, ...]) -> bool:
        """Match an exact recorded tag or a code prefix without code collisions."""
        text = str(value or "").strip().upper()
        return bool(text and any(text == prefix or
                   (prefix.endswith("-") and text.startswith(prefix))
                   for prefix in prefixes))

    @staticmethod
    def _group_candidates(name: str) -> tuple[str, ...]:
        """Every group name this site's build could legitimately have created.

        ``orch_group`` and ``preconfig_ztp`` both name the group from
        ``BuildContext.title`` — the site name up to its first dash — so a
        site named ``Test-Taylor`` owns (or would create) the group ``Test``.
        The full name stays in the set so an older record shape is still
        checked rather than silently treated as absent.
        """
        text = str(name or "").strip()
        if not text:
            return ()
        return tuple(dict.fromkeys([text.split("-")[0], text]))

    @staticmethod
    def _live_group_by_name(groups: list[dict[str, Any]], name: str,
                            parent: Any) -> dict[str, Any] | None:
        """Find the named group only beneath the build-recorded numeric parent."""
        parent_head = str(parent or "6").split(".")[0]
        return next((row for row in groups
                     if str(row.get("name") or "").lower() == name.lower()
                     and str(row.get("parentId") or row.get("parent_id") or "").split(".")[0]
                     == parent_head), None)

    @staticmethod
    def _mist_absence(sites: list[dict[str, Any]], name: str) -> dict[str, Any]:
        """Record exactly which live Mist rows proved the named site absent."""
        matches = [str(row.get("id") or "") for row in sites
                   if str(row.get("name") or "").lower() == name.lower()]
        return {"name": name, "sites_read": len(sites),
                "matching_site_ids": matches}

    @staticmethod
    def _appliance_tag_value(row: dict[str, Any]) -> str:
        info = row.get("applianceInfo")
        values = [((info or {}).get("site") if isinstance(info, dict) else ""),
                  row.get("site"), row.get("name"), row.get("hostname")]
        return next((str(value) for value in values if value), "")

    @staticmethod
    def _serial(row: dict[str, Any]) -> str:
        info = row.get("applianceInfo")
        return str(((info or {}).get("serial") if isinstance(info, dict) else "")
                   or row.get("serial") or "")

    def _discovery_match(self, row: dict[str, Any],
                         identities: list[dict[str, Any]], code: str) -> str | None:
        values = {
            "portalObjectId": self._portal_id(row),
            "serial": self._serial(row),
            "nePk": self._nepk(row),
            "tag": self._appliance_tag_value(row),
        }
        for field, value in values.items():
            if not value:
                continue
            for identity in identities:
                candidates = {
                    "portalObjectId": identity.get("portal_object_id"),
                    "serial": identity.get("serial"),
                    "nePk": identity.get("nePk"),
                    "tag": identity.get("tag") or identity.get("name"),
                }
                candidate = candidates[field]
                if candidate and str(candidate).lower() == value.lower():
                    return field
        tag = values["tag"].upper()
        prefix = f"{code.upper()}-"
        return "site-prefix" if tag.startswith(prefix) and len(tag) > len(prefix) else None

    def _discovery_report(self, row: dict[str, Any], matched_by: str) -> dict[str, Any]:
        info = row.get("applianceInfo") if isinstance(row.get("applianceInfo"), dict) else {}
        return {"id": str(row.get("id") or ""), "serial": self._serial(row),
                "tag": str(info.get("site") or row.get("site") or ""),
                "hostname": str(row.get("hostName") or row.get("hostname") or
                                row.get("name") or ""), "matched_by": matched_by}

    def _same_discovery_identity(self, left: dict[str, Any],
                                 right: dict[str, Any]) -> bool:
        pairs = ((self._portal_id(left), self._portal_id(right)),
                 (self._serial(left), self._serial(right)),
                 (self._nepk(left), self._nepk(right)),
                 (self._appliance_tag_value(left), self._appliance_tag_value(right)))
        return any(a and b and a.lower() == b.lower() for a, b in pairs)

    def _deleted_record_job(self, code: str) -> dict[str, Any] | None:
        """Only the last plane of an unfinished job can explain a missing record."""
        job = self._latest_job(code)
        if (not job or job.get("status") == "done"
                or not job.get("planes", {}).get("site_builder", {}).get("attempts")):
            return None
        sidecar = self.data_root / "sites" / ".instances" / f"{code}.json"
        try:
            instance = sidecar.read_bytes()
        except FileNotFoundError:
            return job
        if hashlib.sha256(instance).hexdigest() != job.get("instance_digest"):
            raise storage.SiteConflict(f"site {code} changed")
        return job

    def preview(self, code: str, *, actor: str = "unknown") -> dict[str, Any]:
        with storage.guard(self.data_root, code, teardown=True):
            path = self.data_root / "sites" / f"{code}.json"
            job = self._latest_job(code)
            if path.exists() and job and job.get("status") != "done" and job.get("retirement"):
                snapshot = storage.Snapshot.read(path, code)
                self._check_retirement(job, snapshot)
                result = job["preview"]
                result["resume_id"] = job["job_id"]
                return self._cache_preview(code, actor, result, snapshot)
            if not path.exists() and (job := self._deleted_record_job(code)):
                # After a restart only the original authorized targets remain.
                result = job["preview"]
                result["planes"]["site_builder"]["present"] = False
                result["resume_id"] = job["job_id"]
                return self._cache_preview(code, actor, result, snapshot=None)
            manifest = self._manifest(code)
            snapshot = storage.Snapshot.read(path, code)
        evidence = self._evidence(code, manifest)
        name = self._site_name(manifest)
        refusals: list[dict[str, Any]] = []
        if name in PROTECTED_NAMES:
            refusals.append({"plane": "all", "resource": name,
                "reason": f"protected site-name rule matched: {name}"})

        def refuse(plane: str, resource: str, reason: str) -> None:
            refusals.append({"plane": plane, "resource": resource, "reason": reason})

        unreadable: dict[str, str] = {}

        def read(plane: str, resource: str, fn: Callable[..., Any], *args: Any) -> Any:
            try:
                return fn(*args)
            except Exception as exc:  # noqa: BLE001 - preview degrades per plane
                error = scrub(str(exc))
                unreadable.setdefault(plane, error)
                refuse(plane, resource, f"unreadable: {error}")
                return None

        prefixes = self._site_tag_prefixes(code, manifest)
        # Live reads only; preview never invokes a mutating adapter method.
        ev_eve = evidence.get("eve") or {}
        inspect_details = getattr(self.adapters.eve, "inspect_with_foreign", None)
        foreign_eve: list[str] = []
        if inspect_details and ev_eve.get("lab_uuid"):
            details = read("eve", code, inspect_details, code, name,
                           ev_eve["lab_uuid"])
            live_eve, foreign_eve = details if details is not None else (None, [])
        else:
            live_eve = read("eve", code, self.adapters.eve.inspect, code, name,
                            ev_eve.get("lab_uuid"))
        eve_absence = None
        eve_absence_readback = None
        if "eve" in unreadable:
            pass
        elif not ev_eve.get("lab_uuid"):
            if live_eve is not None:
                refuse("eve", code,
                       "unproven ownership: live EVE lab exists without build evidence")
            else:
                survivors = read("eve", code, self.adapters.eve.process_survivors,
                                 code, "", name)
                if "eve" not in unreadable and survivors:
                    refuse("eve", code,
                           "unproven ownership: live EVE node processes exist without build evidence")
                elif "eve" not in unreadable:
                    eve_absence = ABSENT_VERIFIED
                    eve_absence_readback = {
                        "lab_file_absent": True, "processes": [],
                        "runtime": "unverifiable (no recorded lab uuid)",
                    }
        elif live_eve and str(live_eve.get("lab_uuid")) != str(ev_eve["lab_uuid"]):
            refuse("eve", code, "unproven ownership: live lab uuid disagrees with the build record")
        recorded_nodes = {str(n.get("id")): n for n in ev_eve.get("nodes", [])}
        for node in (live_eve or {}).get("nodes", []):
            expected = recorded_nodes.get(str(node.get("id")))
            if (not expected or str(expected.get("name") or "") != str(node.get("name") or "")
                    or (expected.get("uuid") and
                        str(expected.get("uuid")) != str(node.get("uuid")))):
                refuse("eve", str(node.get("name") or node.get("id")),
                       "unproven ownership: node id/uuid is missing or mismatched")

        sites = read("mist", name, self.adapters.mist.sites)
        inventory = read("mist", name, self.adapters.mist.inventory)
        templates = read("mist", name, self.adapters.mist.templates)
        sites = sites if isinstance(sites, list) else []
        inventory = inventory if isinstance(inventory, list) else []
        templates = templates if isinstance(templates, list) else []
        ev_mist = evidence.get("mist") or {}
        for detail in evidence.get("_mist_ambiguities", []):
            refuse("mist", name,
                   f"ambiguous ownership evidence: {detail} — review required")
        site_id = str(ev_mist.get("site_id") or "")
        normalized_site_id = self._site_id(site_id)
        live_site = next((r for r in sites
                          if self._site_id(r.get("id")) == normalized_site_id), None)
        mist_absence = None
        mist_absence_readback = None
        macs = sorted({re.sub(r"[^0-9a-f]", "", str(m).lower())
                       for m in ev_mist.get("macs", []) if m})
        devices = [dict(row) if isinstance(row, dict) else row
                   for row in ev_mist.get("devices") or []]
        for row in devices:
            if isinstance(row, dict):
                row.pop("authorized_opaque_serial", None)
        recorded_devices = {re.sub(r"[^0-9a-f]", "", str(
            row.get("mac") or "").lower()): row for row in devices
            if isinstance(row, dict) and row.get("mac")}
        if "mist" in unreadable:
            pass
        elif not site_id and not macs:
            if not name:
                refuse("mist", name,
                       "unproven ownership: site name is missing so live absence cannot be verified")
            else:
                mist_absence_readback = self._mist_absence(sites, name)
                if mist_absence_readback["matching_site_ids"]:
                    refuse("mist", name,
                           f"unproven ownership: live Mist site '{name}' exists without build evidence")
                else:
                    mist_absence = ABSENT_VERIFIED
        elif not site_id:
            refuse("mist", name, "unproven ownership: recorded Mist site id is missing")
        elif live_site and str(live_site.get("name") or "") != name:
            refuse("mist", site_id, "unproven ownership: live Mist site name disagrees")
        elif site_id and live_site is None and any(
                str(r.get("name") or "") == name for r in sites):
            refuse("mist", name,
                   "unproven ownership: live Mist site name exists under a different id")
        if site_id and not macs:
            refuse("mist", site_id or name, "unproven ownership: recorded device MACs are missing")
        inventory_by_mac = self._inventory_rows_by_mac(inventory)
        for mac in macs if "mist" not in unreadable else []:
            rows = inventory_by_mac.get(mac, [])
            conflict = self._duplicate_inventory_conflict(mac, rows)
            if conflict:
                refuse("mist", mac, conflict)
            for row in rows:
                if self._site_id(row.get("site_id")) not in ("", normalized_site_id):
                    refuse("mist", mac, "unproven ownership: inventory site binding disagrees")
                if mac in recorded_devices:
                    identity_error = self._mist_identity_error(
                        recorded_devices[mac], row)
                    if identity_error:
                        refuse("mist", mac, identity_error)
                    else:
                        opaque_token = self._mist_opaque_token(recorded_devices[mac], row)
                        if opaque_token:
                            recorded_devices[mac]["authorized_opaque_serial"] = opaque_token
        for row in inventory if "mist" not in unreadable else []:
            mac = self._mac(row)
            if (site_id and mac not in set(macs) and
                    self._site_id(row.get("site_id")) == normalized_site_id):
                label = self._mist_live_label(row)
                resource = mac or "<missing-mac>"
                refuse("mist", resource,
                       f"unreviewed device bound to the site: {resource} ({label}) is not in "
                       "the recorded builder ownership — review required")
        recorded_templates = []
        for item in ev_mist.get("templates", []):
            template_id = str(item.get("id") or item.get("template_id") or "")
            template_name = str(item.get("name") or "")
            if (not template_id or not template_name or
                    template_name == "Client-Site-Switch-Baseline"):
                refuse("mist", template_name or template_id or name,
                       "unproven ownership: site-owned template id/name is missing or protected")
                continue
            live_template = next((r for r in templates
                                  if str(r.get("id") or "") == template_id), None)
            if live_template and str(live_template.get("name") or "") != template_name:
                refuse("mist", template_id,
                       "unproven ownership: live template name disagrees with build record")
            if any(str(r.get("id") or "") != site_id and
                   str(r.get("networktemplate_id") or "") == template_id for r in sites):
                refuse("mist", template_id, "shared template: bound to another live site")
            recorded_templates.append({"id": template_id, "name": template_name})
        expected_name = f"{code}-vEX-Baseline"
        owned_template_ids = {r["id"] for r in recorded_templates}
        if any(str(r.get("id") or "") not in owned_template_ids for r in templates
               if str(r.get("name") or "") == expected_name):
            refuse("mist", expected_name,
                   "unproven ownership: matching template exists without build evidence")

        appliances = read("orchestrator", name, self.adapters.orchestrator.appliances)
        groups = read("orchestrator", name, self.adapters.orchestrator.groups)
        preconfig_rows = read("orchestrator", name,
                              self.adapters.orchestrator.preconfigs)
        discovered_rows = read("orchestrator", name,
                               self.adapters.orchestrator.discovered)
        denied_rows = read("orchestrator", name,
                           self.adapters.orchestrator.denied)
        appliances = appliances if isinstance(appliances, list) else []
        groups = groups if isinstance(groups, list) else []
        preconfig_rows = preconfig_rows if isinstance(preconfig_rows, list) else []
        discovered_rows = discovered_rows if isinstance(discovered_rows, list) else []
        denied_rows = denied_rows if isinstance(denied_rows, list) else []
        ev_orch = evidence.get("orchestrator") or {}
        group_id = self._group_id({"id": ev_orch.get("group_id")})
        group_name = str(ev_orch.get("group_name") or "")
        group_parent = str(ev_orch.get("group_parent") or "6.Network")
        group_created = ev_orch.get("group_created") is True
        group_absence = None
        group_identified_by = None
        if group_id in PROTECTED_GROUPS:
            refuse("orchestrator", group_id,
                   f"protected orchestrator-group rule matched: {group_id}")
        if not group_id and "orchestrator" not in unreadable:
            if group_name:
                live_group = self._live_group_by_name(groups, group_name, group_parent)
                different_parent = next((row for row in groups
                    if str(row.get("name") or "").lower() == group_name.lower()
                    and row is not live_group), None)
                if different_parent:
                    refuse("orchestrator", group_name,
                           f"unproven ownership: live group '{group_name}' sits under a different parent than the build record")
                elif live_group and group_created:
                    group_id = self._group_id(live_group)
                    group_identified_by = "build-attested name"
                elif live_group:
                    refuse("orchestrator", group_name,
                           f"unproven ownership: live group '{group_name}' is not attested "
                           f"as created by this build")
                else:
                    group_absence = ABSENT_VERIFIED
            else:
                # No recorded group evidence at all: the only group this site's
                # build could have created is the one ``orch_group`` /
                # ``preconfig_ztp`` name from ``ctx.title`` (the site name up to
                # its first dash).  A live node under that name (or under the
                # full site name, for an older record shape) is ambiguous
                # ownership, never "nothing to remove".
                live_group = next(
                    (row for candidate in self._group_candidates(name)
                     for row in [self._live_group_by_name(groups, candidate, "6.Network")]
                     if row), None)
                if live_group:
                    found = str(live_group.get("name") or name)
                    refuse("orchestrator", found,
                           f"unproven ownership: live orchestrator group '{found}' exists without build evidence")
                else:
                    group_name, group_parent = name, "6.Network"
                    group_absence = ABSENT_VERIFIED
        if group_id in PROTECTED_GROUPS and not any(
                r["reason"] == f"protected orchestrator-group rule matched: {group_id}"
                for r in refusals):
            refuse("orchestrator", group_id,
                   f"protected orchestrator-group rule matched: {group_id}")
        recorded_apps = []
        for item in ev_orch.get("appliances", []):
            if not isinstance(item, dict):
                continue
            portal = self._portal_id(item)
            nepk = self._nepk(item)
            if not portal or not nepk:
                refuse("orchestrator", str(item.get("name") or "appliance"),
                       "unproven ownership: portal object id or nePk is missing")
                continue
            live = next((r for r in appliances if self._portal_id(r) == portal), None)
            if live and (self._nepk(live) != nepk or self._group_id(live) != group_id):
                refuse("orchestrator", portal,
                       "unproven ownership: live nePk/group disagrees with build record")
            recorded_apps.append({"name": item.get("appliance") or item.get("name"),
                                  "nePk": nepk, "portal_object_id": portal,
                                  "serial": str(item.get("serial") or ""),
                                  "tag": str(item.get("tag") or item.get("name") or ""),
                                  "group_id": group_id})
        appliances_absence = None
        appliances_absence_readback = None
        if not recorded_apps and "orchestrator" not in unreadable:
            tagged_apps = [r for r in appliances if self._site_tagged(
                self._appliance_tag_value(r), prefixes)]
            if tagged_apps:
                row = tagged_apps[0]
                refuse("orchestrator", group_id or name,
                       f"unproven ownership: live orchestrator appliance '{self._appliance_tag_value(row)}' exists without build evidence")
            else:
                appliances_absence = ABSENT_VERIFIED
                appliances_absence_readback = {
                    "appliances_read": len(appliances), "tagged": []}
        members = [r for r in appliances if self._group_id(r) == group_id]
        owned_ids = {r["portal_object_id"] for r in recorded_apps}
        foreign = [r for r in members if self._portal_id(r) not in owned_ids]
        # An empty recorded set already refuses above ("recorded appliance
        # ids are missing"); reporting every live member as foreign on top
        # of that would bury the real gap (card t_61afb1c0).
        if foreign and recorded_apps and "orchestrator" not in unreadable:
            descriptions = ", ".join(
                f"{self._nepk(row) or self._portal_id(row)} "
                f"({row.get('hostName') or row.get('hostname') or row.get('name') or ''})"
                for row in foreign)
            refuse("orchestrator", group_id,
                   "shared group: live group contains appliances not recorded for this site: "
                   + descriptions)

        discovered = []
        denied = []
        for rows, output in ((discovered_rows, discovered), (denied_rows, denied)):
            for row in rows:
                matched_by = self._discovery_match(row, recorded_apps, code)
                if matched_by:
                    output.append(self._discovery_report(row, matched_by))
        for row in discovered:
            if not row["id"]:
                identity = row["serial"] or row["tag"]
                refuse("orchestrator", identity,
                       f"unproven ownership: discovered appliance '{identity}' carries no row id — the deny wall needs it")

        preconfigs = []
        recorded_preconfigs = evidence.get("preconfigs") or []
        recorded_names = {str(row.get("name") or "").lower()
                          for row in recorded_preconfigs}
        matched_live_ids: set[str] = set()
        for recorded in recorded_preconfigs:
            recorded_id = str(recorded.get("id") or "")
            recorded_name = str(recorded.get("name") or "")
            by_id = next((row for row in preconfig_rows
                          if recorded_id and str(row.get("id") or "") == recorded_id), None)
            if by_id and str(by_id.get("name") or "").lower() != recorded_name.lower():
                refuse("orchestrator", recorded_id,
                       f"unproven ownership: live preconfig {recorded_id} name disagrees with the build record")
            live = by_id or next((row for row in preconfig_rows
                                  if str(row.get("name") or "").lower() == recorded_name.lower()), None)
            live_id = str((live or {}).get("id") or "")
            if live_id:
                matched_live_ids.add(live_id)
            preconfigs.append({"id": recorded_id, "name": recorded_name,
                               "live_id": live_id, "present": live is not None})
        unrecorded = next((row for row in preconfig_rows
            if str(row.get("id") or "") not in matched_live_ids
            and str(row.get("name") or "").lower() not in recorded_names
            and (self._site_tagged(row.get("name"), prefixes)
                 or self._site_tagged(row.get("tag"), prefixes))), None)
        if unrecorded and "orchestrator" not in unreadable:
            pre_name = str(unrecorded.get("name") or unrecorded.get("tag") or "")
            refuse("orchestrator", pre_name,
                   f"unproven ownership: live preconfig '{pre_name}' exists without build evidence")
        preconfigs_absence = (ABSENT_VERIFIED if not recorded_preconfigs
                              and unrecorded is None and "orchestrator" not in unreadable
                              else None)

        app_present = read("site_builder", code, self.adapters.app.exists, code)

        def plane_status(plane: str) -> str:
            return "unreadable" if plane in unreadable else "readable"

        result = {
            "code": code, "site_name": name, "generated_at": utcnow(),
            "expires_in_seconds": PREVIEW_TTL_SECONDS,
            "planes": {
                "eve": {"lab_file": (live_eve or {}).get("file"),
                        "foreign_lab_files": foreign_eve,
                        "lab_uuid": ev_eve.get("lab_uuid"),
                        "nodes": (live_eve or {}).get("nodes", ev_eve.get("nodes", [])),
                        "present": live_eve is not None,
                        "status": plane_status("eve"), "absence": eve_absence,
                        "absence_readback": eve_absence_readback},
                "mist": {"site": live_site or {"id": site_id, "name": name},
                         "macs": macs, "devices": devices,
                         "templates": recorded_templates,
                         "present": live_site is not None,
                         "status": plane_status("mist"), "absence": mist_absence,
                         "absence_readback": mist_absence_readback},
                "orchestrator": {"group_id": group_id,
                                 "group_name": group_name,
                                 "group_parent": group_parent,
                                 "group_identified_by": group_identified_by,
                                 "group_present": any(self._group_id(r) == group_id for r in groups),
                                 "appliances": recorded_apps,
                                 "discovered": discovered,
                                 "denied": denied,
                                 "preconfigs": preconfigs,
                                 "group_absence": group_absence,
                                 "appliances_absence": appliances_absence,
                                 "appliances_absence_readback": appliances_absence_readback,
                                 "preconfigs_absence": preconfigs_absence,
                                 "tag_prefixes": prefixes,
                                 "status": plane_status("orchestrator")},
                "site_builder": {"code": code, "present": bool(app_present),
                                 "status": plane_status("site_builder")},
            },
            "refusals": refusals,
        }
        return self._cache_preview(code, actor, result, snapshot)

    def _cache_preview(self, code: str, actor: str, result: dict[str, Any],
                       snapshot: storage.Snapshot | None) -> dict[str, Any]:
        self._previews[code] = {"at": self.now(), "preview": result, "actor": actor,
                                "snapshot": snapshot}
        self._append_global({"event": "preview", "at": utcnow(), "actor": actor,
                             "code": code, "preview": result})
        return result

    def _append_global(self, event: dict[str, Any]) -> None:
        path = self.root / "history.jsonl"
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(_jsonable(event), sort_keys=True) + "\n")

    def _append(self, job: dict[str, Any], event: str, **detail: Any) -> None:
        row = {"event": event, "at": utcnow(), **detail}
        with (Path(job["audit_path"])).open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(_jsonable(row), sort_keys=True) + "\n")
        job.setdefault("events", []).append(_jsonable(row))
        self._save(job, durable=event == "final_verification")

    def _save(self, job: dict[str, Any], *, durable: bool = False) -> None:
        job["updated_at"] = utcnow()
        path = Path(job["job_dir"]) / "teardown.json"
        content = json.dumps(job, indent=2, sort_keys=True) + "\n"
        if durable or job.get("retirement"):
            storage.durable_replace(path, content)
        else:
            tmp = path.with_suffix(".tmp")
            tmp.write_text(content, encoding="utf-8")
            tmp.replace(path)

    def start(self, code: str, confirm_code: str, *, actor: str,
              background: bool = True) -> dict[str, Any]:
        try:
            with ExitStack() as lease:
                lease.enter_context(storage.guard(self.data_root, code, lifecycle=True))
                with storage.guard(self.data_root, code, teardown=True):
                    job = self._reserve(code, confirm_code, actor)
                if background:
                    worker_lease = lease.pop_all()
                    try:
                        threading.Thread(target=self._run_reserved,
                                         args=(job["job_id"], worker_lease),
                                         daemon=True).start()
                    except Exception:
                        worker_lease.close()
                        raise
                return self.view(job["job_id"]) or job
        except storage.SiteConflict as exc:
            raise PermissionError(str(exc)) from None

    def _run_reserved(self, job_id: str, lease: ExitStack) -> None:
        with lease:
            self._run(job_id)

    def _reserve(self, code: str, confirm_code: str, actor: str) -> dict[str, Any]:
        if confirm_code != code:
            raise PermissionError("confirm_code must exactly match the site code")
        cached = self._previews.get(code)
        if not cached or self.now() - float(cached["at"]) > PREVIEW_TTL_SECONDS:
            raise PermissionError("a preview generated in this process within the last 10 minutes is required")
        preview = cached["preview"]
        if preview["refusals"]:
            reasons = "; ".join(r["reason"] for r in preview["refusals"])
            raise PermissionError(f"decommission refused: {reasons}")
        snapshot = cached.get("snapshot")
        # Legacy records have no sidecar. Bind those to the exact manifest.
        digest = (hashlib.sha256(snapshot.instance or snapshot.manifest).hexdigest()
                  if snapshot else None)
        path = self.data_root / "sites" / f"{code}.json"
        manifest_present = path.exists()
        if manifest_present:
            if snapshot is None:
                raise storage.SiteConflict(f"site {code} changed")
            snapshot.validate()
            existing = self._latest_job(code)
        else:
            existing = self._deleted_record_job(code)
            if not existing or (snapshot is None and preview.get("resume_id") != existing["job_id"]):
                raise storage.SiteConflict(f"site {code} was deleted")
        if existing and existing.get("status") != "done":
            authorized = self._authorization(existing.get("preview") or {})
            fresh = self._authorization(preview)
            difference = next((key for key in authorized
                               if authorized[key] != fresh[key]), None)
            if difference:
                raise PermissionError(
                    "confirmed preview differs from the authorized job "
                    f"({difference}); review required")
            if existing.get("retirement") and snapshot:
                self._check_retirement(existing, snapshot)
            elif (digest and "instance_digest" in existing
                    and existing["instance_digest"] != digest):
                raise storage.SiteConflict(f"site {code} changed")
            if manifest_present:
                # Bind pre-guard jobs before deletion can leave just the sidecar.
                existing.setdefault("instance_digest", digest)
            job = existing
            job["resumed_at"] = utcnow()
        else:
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            job_id = f"{code}-{stamp}-{uuid.uuid4().hex[:8]}"
            job_dir = self.root / job_id
            job_dir.mkdir(parents=True, exist_ok=False)
            job = {"job_id": job_id, "code": code, "site_name": preview["site_name"],
                   "status": "running", "created_at": utcnow(), "updated_at": utcnow(),
                   "actor": actor, "job_dir": str(job_dir),
                   "audit_path": str(job_dir / "audit.jsonl"), "preview": preview,
                   "planes": {p: {"state": "pending", "attempts": 0,
                                   "before_count": None, "after_count": None}
                              for p in PLANE_ORDER}, "events": []}
            job["instance_digest"] = digest
            job["retain_definition"] = True
            job["teardown_steps"] = [{**step, "outcome": "pending"}
                                     for step in TEARDOWN_STEPS]
            self._save(job, durable=True)
        # The job-local audit begins with the exact preview that authorized
        # it.  Neither this record nor later call records is ever rewritten.
        self._append(job, "preview", actor=cached.get("actor", "unknown"),
                     preview=preview)
        self._append(job, "confirmation", actor=actor, confirm_code=confirm_code)
        job["status"] = "running"
        job["current_stage"] = "resuming" if job is existing else "reserved"
        self._save(job, durable=True)
        return job

    def _check_retirement(self, job: dict[str, Any], snapshot: storage.Snapshot) -> None:
        retirement = job["retirement"]
        manifest_hash = hashlib.sha256(snapshot.manifest).hexdigest()
        instance_hash = hashlib.sha256(snapshot.instance).hexdigest() if snapshot.instance else None
        if (manifest_hash not in (retirement["manifest_before"], retirement["manifest_after"])
                or instance_hash not in (retirement["instance_before"], retirement["instance_after"])):
            raise storage.SiteConflict(f"site {job['code']} changed")

    def _retire_definition(self, job: dict[str, Any]) -> None:
        code = job["code"]
        path = self.data_root / "sites" / f"{code}.json"
        snapshot = storage.Snapshot.read(path, code)
        retirement = job.get("retirement")
        if retirement is None:
            digest = hashlib.sha256(snapshot.instance or snapshot.manifest).hexdigest()
            if job.get("instance_digest") and job["instance_digest"] != digest:
                raise storage.SiteConflict(f"site {code} changed")
            manifest = json.loads(snapshot.manifest)
            manifest.pop("appliance_macs", None)
            manifest.pop("decommission_ownership", None)
            content = (json.dumps(manifest, indent=2) + "\n").encode()
            instance = {"instance_id": uuid.uuid4().hex, "created_utc": utcnow(),
                        "retired_by": job["job_id"]}
            instance_content = (json.dumps(instance, indent=2, sort_keys=True) + "\n").encode()
            retirement = job["retirement"] = {
                "manifest_before": hashlib.sha256(snapshot.manifest).hexdigest(),
                "manifest_after": hashlib.sha256(content).hexdigest(),
                "instance_before": hashlib.sha256(snapshot.instance).hexdigest() if snapshot.instance else None,
                "instance_after": hashlib.sha256(instance_content).hexdigest(),
                "instance": instance,
            }
            self._save(job, durable=True)
        self._check_retirement(job, snapshot)
        if hashlib.sha256(snapshot.manifest).hexdigest() != retirement["manifest_after"]:
            manifest = json.loads(snapshot.manifest)
            manifest.pop("appliance_macs", None)
            manifest.pop("decommission_ownership", None)
            storage.durable_replace(path, json.dumps(manifest, indent=2) + "\n")
        site_instances._write_instance(
            self.data_root, code, retirement["instance"], durable=True)

    def _latest_job(self, code: str) -> dict[str, Any] | None:
        jobs = [self._load(p) for p in self.root.glob(f"{code}-*/teardown.json")]
        jobs = [j for j in jobs if j]
        return max(jobs, key=lambda j: str(j.get("created_at"))) if jobs else None

    def view(self, job_id: str) -> dict[str, Any] | None:
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,100}", job_id or ""):
            return None
        data = self._load(self.root / job_id / "teardown.json")
        return data or None

    def list(self) -> list[dict[str, Any]]:
        jobs = [self._load(p) for p in self.root.glob("*/teardown.json")]
        return sorted((j for j in jobs if j), key=lambda j: str(j.get("created_at")), reverse=True)

    def site_job(self, code: str) -> dict[str, Any] | None:
        """Discover a decommission, never infer one from a busy build alone."""
        job = self._latest_job(code)
        if not job or job.get("status") != "running":
            return {**job, "active": False} if job else None
        try:
            with storage.guard(self.data_root, code, lifecycle=True), \
                    storage.guard(self.data_root, code, teardown=True):
                job = self._latest_job(code)
                if job and job.get("status") == "running":
                    job["status"] = "failed"
                    job["current_stage"] = "interrupted"
                    self._append(job, "interrupted",
                                 error="Worker interrupted; re-preview and confirm to resume safely")
                    self._save(job, durable=True)
                return {**job, "active": False} if job else None
        except storage.SiteConflict:
            job = self._latest_job(code)
            return {**job, "active": job.get("status") == "running"} if job else None

    def _call(self, job: dict[str, Any], plane: str, operation: str,
              fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        job["current_stage"] = f"{plane}: {operation}"
        self._save(job)
        started = utcnow()
        try:
            response = fn(*args, **kwargs)
        except Exception as exc:
            self._append(job, "call", plane=plane, operation=operation,
                         started_at=started, ok=False,
                         response=_jsonable(getattr(exc, "envelope", str(exc))))
            raise
        self._append(job, "call", plane=plane, operation=operation,
                     started_at=started, ok=True, response=_jsonable(response))
        return response

    def _step(self, job: dict[str, Any], step_id: str, outcome: str) -> None:
        for step in job.get("teardown_steps", []):
            if step.get("id") == step_id:
                step["outcome"] = outcome
                self._save(job)
                return

    def _owned_discovery(self, rows: list[dict[str, Any]], target: dict[str, Any],
                         code: str) -> list[tuple[dict[str, Any], str]]:
        return [(row, matched) for row in rows
                if (matched := self._discovery_match(
                    row, list(target.get("appliances") or []), code))]

    def _deny_discovered(self, job: dict[str, Any], rows: list[dict[str, Any]],
                         *, late: bool = False) -> list[dict[str, Any]]:
        plane, code = "orchestrator", job["code"]
        target = job["preview"]["planes"][plane]
        denied_now: list[dict[str, Any]] = []
        for row, matched_by in self._owned_discovery(rows, target, code):
            row_id = str(row.get("id") or "")
            report = self._discovery_report(row, matched_by)
            if not row_id:
                identity = report["serial"] or report["tag"]
                raise RuntimeError(f"discovered appliance '{identity}' carries no row id — the deny wall needs it")
            self._call(job, plane, "deny-discovered",
                       self.adapters.orchestrator.deny, row_id)
            deadline = self.now() + self.discovery_poll_budget
            while True:
                current = self._call(job, plane, "verify-discovered-left",
                                     self.adapters.orchestrator.discovered)
                if not any(str(item.get("id") or "") == row_id for item in current):
                    break
                if self.now() >= deadline:
                    raise RuntimeError(f"discovered row {row_id} remained after deny")
                self.sleep(self.discovery_poll_interval)
            # The denied wall is an ASYNC materialisation on the orchestrator's
            # own poll cycle: settle the read instead of failing a deny that
            # has already taken effect (a single-shot read here fails a run
            # that is seconds from green).
            while True:
                denied_rows = self._call(job, plane, "verify-denied-wall",
                                         self.adapters.orchestrator.denied)
                if any(self._same_discovery_identity(row, denied)
                       for denied in denied_rows):
                    break
                if self.now() >= deadline:
                    raise RuntimeError(
                        f"denied wall was not observed for discovered row {row_id}")
                self.sleep(self.discovery_poll_interval)
            # Never delete a denied row: deletion discards the persistent wall
            # and permits the appliance to register into discovery again.
            denied_now.append(report)
        if late:
            job["planes"][plane].setdefault("late_denials", []).extend(denied_now)
        return denied_now

    def _discovery_quiet_window(self, job: dict[str, Any]) -> None:
        plane, code = "orchestrator", job["code"]
        target = job["preview"]["planes"][plane]
        started = quiet_since = self.now()
        recurring: list[str] = []
        while True:
            rows = self._call(job, plane, "poll-discovered-quiet",
                              self.adapters.orchestrator.discovered)
            owned = self._owned_discovery(rows, target, code)
            if owned:
                recurring.extend(str(row.get("id") or self._serial(row) or
                                     self._appliance_tag_value(row)) for row, _ in owned)
                self._deny_discovered(job, rows, late=True)
                quiet_since = self.now()
            if self.now() - quiet_since >= self.discovery_quiet_seconds:
                return
            if self.now() - started >= self.discovery_poll_budget:
                raise RuntimeError("discovery quiet window budget expired; recurring rows: "
                                   + ", ".join(recurring))
            self.sleep(self.discovery_poll_interval)

    def run(self, job_id: str) -> None:
        current = self.view(job_id)
        if not current:
            return
        with ExitStack() as lease:
            try:
                lease.enter_context(storage.guard(
                    self.data_root, current["code"], lifecycle=True))
            except storage.SiteConflict:
                return
            self._run(job_id)

    def _run(self, job_id: str) -> None:
        job = self.view(job_id)
        if not job or job["status"] == "done":
            return
        job["status"], job["current_stage"] = "running", "resuming"
        self._save(job, durable=True)
        for plane in PLANE_ORDER:
            state = job["planes"][plane]
            try:
                # Done is not trusted blindly: verify it again on resume.
                if state["state"] == "done" and self._verify(job, plane):
                    self._append(job, "reverify", plane=plane, satisfied=True)
                    continue
                state["state"], state["attempts"] = "running", state["attempts"] + 1
                state["started_at"] = utcnow()
                self._save(job)
                self._execute_plane(job, plane)
                if not self._verify(job, plane):
                    if plane == "eve":
                        remaining = state["verification_readback"].get("processes")
                        if isinstance(remaining, list) and remaining:
                            raise RuntimeError(
                                "leftover EVE processes still alive after TERM/KILL: " +
                                ", ".join(str(r.get("name") or r.get("pid"))
                                          for r in remaining))
                    raise RuntimeError(f"{plane} post-condition was not observed")
                for step in job.get("teardown_steps", []):
                    if step.get("plane") == plane and (
                            step.get("outcome") == "pending"
                            or str(step.get("outcome") or "").startswith("failed:")):
                        # Proven-absent strands did not execute their steps.
                        target = job["preview"]["planes"][plane]
                        absent = (target.get("absence") == ABSENT_VERIFIED or
                                  target.get(STEP_ABSENCE_FLAGS.get(
                                      str(step["id"]), "")) == ABSENT_VERIFIED)
                        self._step(job, str(step["id"]),
                                   "skipped: absent (verified live)" if absent
                                   else "done")
            except Exception as exc:  # noqa: BLE001 - persist and stop
                state["state"], state["error"] = "failed", scrub(str(exc))
                pending_step = next((step for step in job.get("teardown_steps", [])
                                     if step.get("plane") == plane
                                     and step.get("outcome") == "pending"), None)
                if pending_step:
                    self._step(job, str(pending_step["id"]),
                               f"failed: {state['error']}")
                state["finished_at"] = utcnow()
                job["status"], job["current_stage"] = "failed", f"{plane}: failed"
                self._append(job, "plane_failed", plane=plane, error=state["error"])
                return
            state["state"], state["finished_at"] = "done", utcnow()
            state.pop("error", None)
            self._append(job, "plane_done", plane=plane,
                         before_count=state.get("before_count"),
                         after_count=state.get("after_count"))
        job["status"], job["current_stage"], job["final_verification"] = "done", "done", True
        self._append(job, "final_verification", ok=True,
                     planes={p: job["planes"][p]["state"] for p in PLANE_ORDER})

    def _execute_plane(self, job: dict[str, Any], plane: str) -> None:
        preview, state = job["preview"], job["planes"][plane]
        code = job["code"]
        if plane == "eve":
            target = preview["planes"][plane]
            lab_uuid = str(target.get("lab_uuid") or "")
            name_stem = str(preview.get("site_name") or "")
            if target.get("absence") == ABSENT_VERIFIED:
                live = self._call(job, plane, "reverify-lab-absence-before-write",
                                  self.adapters.eve.inspect, code, name_stem, None)
                survivors = self._call(job, plane,
                    "reverify-process-absence-before-write",
                    self.adapters.eve.process_survivors, code, "", name_stem,
                    _eve_node_names(live))
                state["before_count"] = int(live is not None) + len(survivors)
                state["absence_readback"] = {
                    "lab_file_absent": live is None, "processes": survivors,
                    "runtime": "unverifiable (no recorded lab uuid)",
                }
                if live is not None or survivors:
                    raise RuntimeError("EVE absence changed after preview")
                return
            if (not _SAFE_ID.fullmatch(code) or
                    not _SAFE_ID.fullmatch(str(target.get("lab_uuid") or ""))):
                raise ValueError("unsafe or missing recorded EVE identity")
            live = self._call(job, plane, "read-lab-before",
                              self.adapters.eve.inspect, code, name_stem, lab_uuid)
            if live is not None and live.get("file") != target.get("lab_file"):
                if str(live.get("lab_uuid") or "") == lab_uuid:
                    raise RuntimeError("EVE lab path changed; refusing teardown")
                live = None
            state["before_count"] = int(live is not None)
            if live is not None and str(live.get("lab_uuid") or "") != lab_uuid:
                raise RuntimeError("EVE lab UUID changed; refusing teardown")
            process_stem, process_name = _eve_process_stems(
                code, name_stem, str(target.get("lab_file") or ""))
            node_names = _eve_node_names(live)
            state["process_node_names"] = node_names
            survivors = self._call(job, plane, "read-process-survivors-before",
                                   self.adapters.eve.process_survivors, process_stem, lab_uuid,
                                   process_name, node_names)
            state["processes_before"] = survivors
            state["process_count_before"] = len(survivors)
            state["before_count"] += len(survivors)
            unconfirmed = []
            for row in survivors:
                try:
                    fresh = self._call(job, plane, "recheck-process-ownership",
                                       self.adapters.eve.process_survivors,
                                       process_stem, lab_uuid, process_name, node_names)
                except Exception as exc:
                    unconfirmed.append({**row, "reason": scrub(str(exc))})
                    continue
                if not any(r.get("pid") == row["pid"] and
                           r.get("starttime") == row.get("starttime")
                           for r in fresh):
                    try:
                        identity = self._call(job, plane, "recheck-process-identity",
                                              self.adapters.eve.process_identity,
                                              row["pid"], row.get("starttime"))
                    except Exception as exc:
                        unconfirmed.append({**row, "reason": scrub(str(exc))})
                        continue
                    if identity != "exited":
                        unconfirmed.append({**row, "reason": "ownership no longer confirmed"})
                    continue
                self._call(job, plane, "stop-node-process",
                           self.adapters.eve.stop_node_process, int(row["pid"]), row)
            state["ownership_unconfirmed"] = unconfirmed
            try:
                after_stop = self._call(job, plane, "read-process-survivors-after-stop",
                                        self.adapters.eve.process_survivors, process_stem, lab_uuid,
                                        process_name, node_names, previously_owned=survivors)
            except Exception:
                state["verification_readback"] = {
                    "processes": "unreadable", "ownership_unconfirmed": unconfirmed,
                }
                raise
            state["processes_after"] = after_stop
            state["process_count_after"] = len(after_stop)
            if unconfirmed:
                state["verification_readback"] = {
                    "processes": after_stop, "ownership_unconfirmed": unconfirmed,
                }
                error = "EVE process ownership could not be confirmed before signaling"
                if after_stop:
                    error += ("; leftover EVE processes still alive after TERM/KILL: " +
                              ", ".join(str(r.get("name") or r.get("pid"))
                                        for r in after_stop))
                raise RuntimeError(error)
            if after_stop:
                state["verification_readback"] = {
                    "processes": after_stop, "ownership_unconfirmed": [],
                }
                raise RuntimeError("EVE qemu processes still alive after TERM/KILL: " +
                                   ", ".join(str(r.get("name") or r.get("pid"))
                                             for r in after_stop))
            self._step(job, "eve-processes", "done")
            state["mounts_before"] = self._call(job, plane, "read-mounts-before",
                                                 self.adapters.eve.mounts, lab_uuid)
            state["mount_count_before"] = len(state["mounts_before"])
            if state["mounts_before"]:
                self._call(job, plane, "unmount-deepest-first", self.adapters.eve.unmount_lab,
                           lab_uuid)
            state["mounts_after"] = self._call(job, plane, "read-mounts-after",
                                                self.adapters.eve.mounts, lab_uuid)
            state["mount_count_after"] = len(state["mounts_after"])
            if state["mounts_after"]:
                raise RuntimeError("EVE mounts remain after unmount: " +
                                   ", ".join(state["mounts_after"]))
            self._step(job, "eve-mounts", "done")
            if live is not None:
                self._call(job, plane, "remove-lab", self.adapters.eve.remove_lab,
                           code, lab_uuid, str(live.get("file") or ""), name_stem)
            self._step(job, "eve-lab", "done" if live is not None else "skipped: already absent")
            if self._call(job, plane, "read-runtime-before",
                          self.adapters.eve.runtime_exists, lab_uuid):
                self._call(job, plane, "remove-runtime", self.adapters.eve.remove_runtime,
                           lab_uuid)
            self._step(job, "eve-runtime", "done")
        elif plane == "mist":
            target = preview["planes"][plane]
            if target.get("absence") == ABSENT_VERIFIED:
                sites = self._call(job, plane, "reverify-site-absence-before-write",
                                   self.adapters.mist.sites)
                readback = self._mist_absence(sites, str(target["site"].get("name") or ""))
                state["before_count"] = len(readback["matching_site_ids"])
                state["absence_readback"] = readback
                if readback["matching_site_ids"]:
                    raise RuntimeError("Mist site appeared after preview")
                return
            site_id = str(target["site"].get("id") or "")
            devices = [row for row in target.get("devices", []) if isinstance(row, dict)]
            recorded_devices = {re.sub(r"[^0-9a-f]", "", str(
                row.get("mac") or "").lower()): row for row in devices
                if row.get("mac")}
            macs = sorted({re.sub(r"[^0-9a-f]", "", str(mac).lower())
                           for mac in target.get("macs", []) if mac} |
                          set(recorded_devices))
            recorded_macs = set(macs)
            normalized_site_id = self._site_id(site_id)
            sites = self._call(job, plane, "read-sites-before", self.adapters.mist.sites)
            inv = self._call(job, plane, "read-inventory-before", self.adapters.mist.inventory)
            self._mist_revalidate(job, inv, site_id=site_id,
                                  recorded_devices=recorded_devices,
                                  recorded_macs=recorded_macs, stage="pre-flight")
            grouped = self._inventory_rows_by_mac(inv)
            state["before_count"] = (sum(self._site_id(r.get("id")) == normalized_site_id
                                         for r in sites) +
                                     sum(self._site_id(r.get("site_id")) == normalized_site_id
                                         for r in inv))
            target_rows = [row for mac in sorted(recorded_macs)
                           for row in grouped.get(mac, [])]
            bound = [row for row in target_rows if
                     self._site_id(row.get("site_id")) == normalized_site_id]
            unassigned = [row for row in target_rows if
                          self._site_id(row.get("site_id")) == ""]
            already_released = sorted(recorded_macs - set(grouped))
            unreviewed = [row for row in inv if self._mac(row) not in recorded_macs and
                          self._site_id(row.get("site_id")) == normalized_site_id]
            state["target_plan"] = {
                "target_macs": macs, "bound": sorted(self._mac(r) for r in bound),
                "unassigned": sorted(self._mac(r) for r in unassigned),
                "already_released": already_released,
                "unreviewed_bound": sorted(self._mac(r) for r in unreviewed),
            }
            if bound:
                try:
                    state["inventory_unassign_result"] = self._call(
                        job, plane, "inventory-unassign",
                        self.adapters.mist.unassign, site_id,
                        sorted(self._mac(row) for row in bound))
                except MistInventoryOperationError as exc:
                    state["inventory_unassign_result"] = exc.envelope
            unassign_readback = self._call(job, plane, "verify-unassign",
                                           self.adapters.mist.inventory)
            state["inventory_unassign_readback"] = unassign_readback
            self._mist_revalidate(job, unassign_readback, site_id=site_id,
                                  recorded_devices=recorded_devices,
                                  recorded_macs=recorded_macs,
                                  stage="verify-unassign")
            still_bound = [r for r in unassign_readback
                           if self._mac(r) in recorded_macs
                           and self._site_id(r.get("site_id")) == normalized_site_id]
            if still_bound:
                bound_macs = sorted({self._mac(r) for r in still_bound})
                try:
                    state["inventory_release_delete_result"] = self._call(
                        job, plane, "inventory-delete-bound",
                        self.adapters.mist.delete_inventory, bound_macs)
                except MistInventoryOperationError as exc:
                    state["inventory_release_delete_result"] = exc.envelope
                release_readback = self._call(job, plane, "verify-inventory-release",
                                              self.adapters.mist.inventory)
                state["inventory_release_readback"] = release_readback
                self._mist_revalidate(
                    job, release_readback, site_id=site_id,
                    recorded_devices=recorded_devices,
                    recorded_macs=recorded_macs,
                    stage="verify-inventory-release")
                refused = sorted({self._mac(r) for r in release_readback
                                  if self._mac(r) in set(bound_macs)
                                  and r.get("site_id") not in (None, "")})
                if refused:
                    envelope = state.get("inventory_release_delete_result")
                    raise RuntimeError(
                        "Mist inventory release refused for MAC(s) "
                        f"{', '.join(refused)}; envelope="
                        f"{json.dumps(envelope, sort_keys=True, default=str)}")
            pre_delete_read = self._call(job, plane, "read-inventory-before-delete",
                                         self.adapters.mist.inventory)
            self._mist_revalidate(job, pre_delete_read, site_id=site_id,
                                  recorded_devices=recorded_devices,
                                  recorded_macs=recorded_macs,
                                  stage="pre-delete")
            remaining = [r for r in pre_delete_read if self._mac(r) in recorded_macs]
            if remaining:
                self._call(job, plane, "inventory-delete",
                           self.adapters.mist.delete_inventory,
                           sorted({self._mac(r) for r in remaining}))
            delete_readback = self._call(job, plane, "verify-inventory-delete",
                                         self.adapters.mist.inventory)
            state["inventory_delete_readback"] = delete_readback
            self._mist_revalidate(
                job, delete_readback, site_id=site_id,
                recorded_devices=recorded_devices,
                recorded_macs=recorded_macs,
                stage="verify-inventory-delete")
            remaining_macs = sorted({self._mac(r) for r in delete_readback
                                     if self._mac(r) in recorded_macs})
            if remaining_macs:
                raise RuntimeError(
                    "Mist inventory rows remain after delete for MAC(s): "
                    + ", ".join(remaining_macs))

            final_inventory = self._call(job, plane, "verify-site-inventory-empty",
                                         self.adapters.mist.inventory)
            refused = [r for r in final_inventory
                       if (self._site_id(r.get("site_id")) == normalized_site_id or
                        self._mac(r) in recorded_macs)]
            if refused:
                details = ", ".join(
                    f"{self._mac(row) or '<missing-mac>'} ({self._mist_live_label(row)})"
                    for row in refused)
                raise RuntimeError(
                    "Mist devices remain bound to the site or recorded in inventory for MAC(s): "
                    + details)
            sites = self._call(job, plane, "read-sites-before-delete", self.adapters.mist.sites)
            if any(self._site_id(r.get("id")) == normalized_site_id for r in sites):
                self._call(job, plane, "delete-site", self.adapters.mist.delete_site, site_id)
            template_ids = {str(r["id"]) for r in target.get("templates", [])}
            template_results = []
            deleted = []
            for recorded in target.get("templates", []):
                template_id = str(recorded.get("id") or "")
                recorded_name = str(recorded.get("name") or "")
                live_sites = self._call(job, plane, "recheck-template-bindings",
                                        self.adapters.mist.sites)
                live_templates = self._call(job, plane, "recheck-template-identity",
                                            self.adapters.mist.templates)
                live = next((r for r in live_templates
                             if str(r.get("id") or "") == template_id), None)
                bindings = [str(r.get("id") or "") for r in live_sites
                            if str(r.get("networktemplate_id") or "") == template_id]
                result = {"id": template_id, "name": recorded_name,
                          "binding_recheck": {"bound": bool(bindings),
                                              "site_ids": bindings}}
                template_results.append(result)
                state["template_results"] = template_results
                if live is None:
                    result["delete_outcome"] = "already_absent_verified"
                    continue
                live_name = str(live.get("name") or "")
                if live_name == "Client-Site-Switch-Baseline":
                    result["delete_outcome"] = "refused_protected"
                    raise RuntimeError("protected shared switch template cannot be deleted")
                if live_name != recorded_name:
                    result["delete_outcome"] = "refused_name_mismatch"
                    raise RuntimeError("Mist template live name disagrees with recorded name")
                if bindings:
                    result["delete_outcome"] = "refused_live_binding"
                    raise RuntimeError("Mist template is bound to a live site")
                self._call(job, plane, "delete-template",
                           self.adapters.mist.delete_template, template_id)
                readback = self._call(job, plane, "verify-template-delete",
                                      self.adapters.mist.templates)
                if any(str(r.get("id") or "") == template_id for r in readback):
                    result["delete_outcome"] = "delete_not_confirmed"
                    raise RuntimeError("Mist site-owned template remains after delete")
                result["delete_outcome"] = "deleted_confirmed"
                deleted.append(template_id)
            template_readback = self._call(job, plane, "verify-templates-delete",
                                           self.adapters.mist.templates)
            state["deleted_template_ids"] = deleted
            state["template_results"] = template_results
            state["template_readback"] = template_readback
            if any(str(r.get("id") or "") in template_ids for r in template_readback):
                raise RuntimeError("Mist site-owned template remains after delete")
        elif plane == "orchestrator":
            target = preview["planes"][plane]
            ids = {a["portal_object_id"] for a in target["appliances"]}
            discovered = self._call(job, plane, "read-discovered-before",
                                    self.adapters.orchestrator.discovered)
            self._call(job, plane, "read-denied-before",
                       self.adapters.orchestrator.denied)
            self._deny_discovered(job, discovered)
            self._step(job, "orch-deny", "done")
            rows = self._call(job, plane, "read-appliances-before",
                              self.adapters.orchestrator.appliances)
            prefixes = tuple(target.get("tag_prefixes") or ())
            if target.get("appliances_absence") == ABSENT_VERIFIED:
                tagged = [row for row in rows if self._site_tagged(
                    self._appliance_tag_value(row), prefixes)]
                state["appliances_absence_readback"] = {
                    "appliances_read": len(rows), "tagged": tagged}
                if tagged:
                    raise RuntimeError("orchestrator appliance appeared after preview")
            present = [r for r in rows if self._portal_id(r) in ids]
            groups = self._call(job, plane, "read-groups-before",
                                self.adapters.orchestrator.groups)
            state["before_count"] = len(present) + int(any(self._group_id(g) == target["group_id"] for g in groups))
            for row in present:
                self._call(job, plane, "delete-appliance", self.adapters.orchestrator.delete_appliance,
                           self._portal_id(row))
            deadline = self.now() + self.orch_poll_budget
            while True:
                rows = self._call(job, plane, "poll-appliances",
                                  self.adapters.orchestrator.appliances)
                remaining = [r for r in rows if self._portal_id(r) in ids]
                self._append(job, "poll", plane=plane, operation="queue-drain",
                             remaining=len(remaining))
                if not remaining:
                    break
                if self.now() >= deadline:
                    raise RuntimeError("orchestrator appliance delete queue did not drain")
                self.sleep(self.orch_poll_interval)
            self._step(job, "orch-appliances",
                       "skipped: absent (verified live)"
                       if target.get("appliances_absence") == ABSENT_VERIFIED
                       else "done")
            self._discovery_quiet_window(job)
            self._step(job, "orch-quiet", "done")

            preconfig_results = []
            for recorded in target.get("preconfigs", []):
                preconfig_rows = self._call(job, plane, "read-preconfigs-before-delete",
                    self.adapters.orchestrator.preconfigs)
                recorded_names = {str(row.get("name") or "").lower()
                                  for row in target.get("preconfigs", [])}
                unrecorded = next((row for row in preconfig_rows
                    if str(row.get("name") or "").lower() not in recorded_names
                    and (self._site_tagged(row.get("name"), prefixes)
                         or self._site_tagged(row.get("tag"), prefixes))), None)
                if unrecorded:
                    raise RuntimeError("unrecorded site preconfig appeared after preview")
                live_id = str(recorded.get("live_id") or "")
                name = str(recorded.get("name") or "")
                live = next((row for row in preconfig_rows
                             if live_id and str(row.get("id") or "") == live_id), None)
                live = live or next((row for row in preconfig_rows
                    if str(row.get("name") or "").lower() == name.lower()), None)
                result = {"id": str(recorded.get("id") or ""), "name": name}
                preconfig_results.append(result)
                state["preconfig_results"] = preconfig_results
                if live is None:
                    result["delete_outcome"] = "already_absent_verified"
                    continue
                actual_id = str(live.get("id") or "")
                if str(live.get("name") or "").lower() != name.lower():
                    raise RuntimeError("preconfig live name disagrees with build record")
                self._call(job, plane, "delete-preconfig",
                           self.adapters.orchestrator.delete_preconfig, actual_id)
                readback = self._call(job, plane, "verify-preconfig-delete",
                                      self.adapters.orchestrator.preconfigs)
                if any(str(row.get("id") or "") == actual_id for row in readback):
                    raise RuntimeError(f"preconfig {actual_id} remained after delete")
                result["delete_outcome"] = "deleted_confirmed"
            self._step(job, "orch-preconfigs",
                       "skipped: absent (verified live)"
                       if target.get("preconfigs_absence") == ABSENT_VERIFIED
                       else "done")
            if target.get("preconfigs_absence") == ABSENT_VERIFIED:
                preconfig_rows = self._call(job, plane,
                    "reverify-preconfigs-absence-before-write",
                    self.adapters.orchestrator.preconfigs)
                tagged = [row for row in preconfig_rows
                          if self._site_tagged(row.get("name"), prefixes)
                          or self._site_tagged(row.get("tag"), prefixes)]
                state["preconfigs_absence_readback"] = {
                    "preconfigs_read": len(preconfig_rows), "tagged": tagged}
                if tagged:
                    raise RuntimeError("orchestrator preconfig appeared after preview")
            groups = self._call(job, plane, "read-groups-before-delete",
                                self.adapters.orchestrator.groups)
            if target.get("group_absence") == ABSENT_VERIFIED:
                live_group = self._live_group_by_name(
                    groups, str(target.get("group_name") or ""),
                    target.get("group_parent") or "6.Network")
                state["group_absence_readback"] = {"matching_groups": [live_group] if live_group else []}
                if live_group:
                    raise RuntimeError("orchestrator group appeared after preview")
            elif target.get("group_identified_by") == "build-attested name":
                live_group = self._live_group_by_name(
                    groups, str(target.get("group_name") or ""),
                    target.get("group_parent") or "6.Network")
                if live_group is None:
                    state["group_delete_outcome"] = "already_absent_verified"
                elif self._group_id(live_group) != target["group_id"]:
                    raise RuntimeError("orchestrator group identity changed after preview")
                else:
                    self._call(job, plane, "delete-group", self.adapters.orchestrator.delete_group,
                               target["group_id"])
            elif any(self._group_id(g) == target["group_id"] for g in groups):
                self._call(job, plane, "delete-group", self.adapters.orchestrator.delete_group,
                           target["group_id"])
            self._step(job, "orch-group",
                       "skipped: absent (verified live)"
                       if target.get("group_absence") == ABSENT_VERIFIED
                       else "done")
        else:
            present = self._call(job, plane, "read-record-before",
                                 self.adapters.app.exists, code)
            state["before_count"] = int(present)
            with storage.guard(self.data_root, code, teardown=True):
                if job.get("retain_definition"):
                    if not present:
                        raise storage.SiteConflict(f"site {code} was deleted")
                    self._retire_definition(job)
                else:
                    # In-flight jobs created by older versions already
                    # authorized deletion and must remain resumable.
                    if present:
                        self._call(job, plane, "delete-record", self.adapters.app.delete, code)
                    site_instances.remove_instance(self.data_root, code)

    def _verify(self, job: dict[str, Any], plane: str) -> bool:
        target, code = job["preview"]["planes"][plane], job["code"]
        if plane == "eve":
            lab_uuid = str(target.get("lab_uuid") or "")
            name = str(job["preview"].get("site_name") or "")
            inspect_details = getattr(self.adapters.eve, "inspect_with_foreign", None)
            foreign_files: list[str] = []
            if inspect_details and lab_uuid:
                live, foreign_files = self._call(
                    job, plane, "verify-lab-absent", inspect_details,
                    code, name, lab_uuid)
            else:
                live = self._call(job, plane, "verify-lab-absent",
                                  self.adapters.eve.inspect, code, name, lab_uuid or None)
            lab_absent = (live is None or (
                target.get("absence") != ABSENT_VERIFIED
                and live.get("file") != target.get("lab_file")
                and str(live.get("lab_uuid") or "") != lab_uuid))
            name_stem = str(job["preview"].get("site_name") or "")
            process_stem, process_name = (
                (code, name_stem) if target.get("absence") == ABSENT_VERIFIED
                else _eve_process_stems(code, name_stem, str(target.get("lab_file") or "")))
            node_names = (_eve_node_names(live) if live is not None and
                          (target.get("absence") == ABSENT_VERIFIED or
                           str(live.get("lab_uuid") or "") == lab_uuid)
                          else tuple(job["planes"][plane].get("process_node_names", ())))
            survivors = self._call(job, plane, "verify-processes-absent",
                                   self.adapters.eve.process_survivors, process_stem,
                                   lab_uuid, process_name, node_names,
                                   previously_owned=job["planes"][plane].get("processes_before", ()))
            if target.get("absence") == ABSENT_VERIFIED:
                ok = lab_absent and not survivors
                count = int(not lab_absent) + len(survivors)
                job["planes"][plane]["verification_readback"] = {
                    "lab_absent": lab_absent, "processes": survivors,
                    "runtime": "unverifiable (no recorded lab uuid)",
                }
                job["planes"][plane]["after_count"] = count
                self._append(job, "verification", plane=plane, ok=ok,
                             after_count=count)
                return ok
            runtime_absent = not self._call(job, plane, "verify-runtime-absent",
                                            self.adapters.eve.runtime_exists,
                                            lab_uuid)
            mounts = self._call(job, plane, "verify-mounts-absent",
                                self.adapters.eve.mounts, lab_uuid)
            ok = lab_absent and not survivors and runtime_absent and not mounts
            count = (int(not lab_absent) + len(survivors) +
                     int(not runtime_absent) + len(mounts))
            job["planes"][plane]["verification_readback"] = {
                "lab_absent": lab_absent, "processes": survivors,
                "runtime_absent": runtime_absent, "mounts": mounts,
                "foreign_lab_files": foreign_files,
            }
        elif plane == "mist":
            site_id, macs = str(target["site"].get("id") or ""), set(target["macs"])
            normalized_site_id = self._site_id(site_id)
            sites = self._call(job, plane, "verify-site-absent", self.adapters.mist.sites)
            if target.get("absence") == ABSENT_VERIFIED:
                readback = self._mist_absence(
                    sites, str(target["site"].get("name") or ""))
                count = len(readback["matching_site_ids"])
                ok = count == 0
                job["planes"][plane]["verification_readback"] = readback
                job["planes"][plane]["after_count"] = count
                self._append(job, "verification", plane=plane, ok=ok,
                             after_count=count)
                return ok
            inv = self._call(job, plane, "verify-macs-absent", self.adapters.mist.inventory)
            templates = self._call(job, plane, "verify-templates-absent",
                                   self.adapters.mist.templates)
            template_ids = {str(r["id"]) for r in target.get("templates", [])}
            ok = (not any(self._site_id(r.get("id")) == normalized_site_id
                          for r in sites) and
                  not any(self._mac(r) in macs for r in inv) and
                  not any(str(r.get("id") or "") in template_ids for r in templates))
            count = sum(self._site_id(r.get("id")) == normalized_site_id
                        for r in sites) + sum(
                self._mac(r) in macs for r in inv) + sum(
                str(r.get("id") or "") in template_ids for r in templates)
        elif plane == "orchestrator":
            ids = {a["portal_object_id"] for a in target["appliances"]}
            prefixes = tuple(target.get("tag_prefixes") or ())
            apps = self._call(job, plane, "verify-appliances-absent",
                              self.adapters.orchestrator.appliances)
            groups = self._call(job, plane, "verify-group-absent",
                                self.adapters.orchestrator.groups)
            preconfigs = self._call(job, plane, "verify-preconfigs-absent",
                                    self.adapters.orchestrator.preconfigs)
            discovered_rows = self._call(job, plane, "verify-discovered-absent",
                                         self.adapters.orchestrator.discovered)
            denied_rows = self._call(job, plane, "verify-denied-present",
                                     self.adapters.orchestrator.denied)
            discovered_matches = [self._discovery_report(row, matched)
                for row, matched in self._owned_discovery(discovered_rows, target, code)]
            denied_matches = [self._discovery_report(row, matched)
                for row, matched in self._owned_discovery(denied_rows, target, code)]
            if target.get("appliances_absence") == ABSENT_VERIFIED:
                app_matches = [row for row in apps if self._site_tagged(
                    self._appliance_tag_value(row), prefixes)]
            else:
                app_matches = [row for row in apps if self._portal_id(row) in ids]
            if target.get("group_absence") == ABSENT_VERIFIED:
                group = self._live_group_by_name(
                    groups, str(target.get("group_name") or ""),
                    target.get("group_parent") or "6.Network")
                group_matches = [group] if group else []
            else:
                group_matches = [row for row in groups
                                 if self._group_id(row) == target["group_id"]]
            preconfig_matches = []
            for recorded in target.get("preconfigs", []):
                recorded_id = str(recorded.get("id") or "")
                name = str(recorded.get("name") or "").lower()
                preconfig_matches.extend(row for row in preconfigs
                    if (recorded_id and str(row.get("id") or "") == recorded_id)
                    or str(row.get("name") or "").lower() == name)
            if target.get("preconfigs_absence") == ABSENT_VERIFIED:
                preconfig_matches.extend(row for row in preconfigs
                    if self._site_tagged(row.get("name"), prefixes)
                    or self._site_tagged(row.get("tag"), prefixes))
            count = (len(app_matches) + len(group_matches) + len(preconfig_matches)
                     + len(discovered_matches))
            ok = count == 0
            job["planes"][plane]["verification_readback"] = {
                "appliances": app_matches, "groups": group_matches,
                "preconfigs": preconfig_matches, "discovered": discovered_matches,
                "denied": denied_matches,
            }
        else:
            if job.get("retain_definition"):
                with storage.guard(self.data_root, code, teardown=True):
                    snapshot = storage.Snapshot.read(
                        self.data_root / "sites" / f"{code}.json", code)
                    self._check_retirement(job, snapshot)
                    retirement = job["retirement"]
                    ok = (hashlib.sha256(snapshot.manifest).hexdigest() == retirement["manifest_after"]
                          and snapshot.instance is not None
                          and hashlib.sha256(snapshot.instance).hexdigest() == retirement["instance_after"])
                    count = int(not ok)
            else:
                present = self._call(job, plane, "verify-record-absent",
                                     self.adapters.app.exists, code)
                ok, count = not present, int(present)
        job["planes"][plane]["after_count"] = count
        self._append(job, "verification", plane=plane, ok=ok, after_count=count)
        return ok
