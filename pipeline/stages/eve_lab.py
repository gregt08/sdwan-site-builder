"""Stage 1 — EVE-NG lab identity transform (pure XML, no network).

Parses the source lab ``.unl``, renames every node/network with the site
prefix, regenerates the lab uuid plus each qemu node's uuid/firstmac
deterministically, and writes ``out/<SITE-NAME>.unl`` plus
``out/identity-map.dry-run.json`` (dry run) or ``out/identity-map.json``
(verified execute).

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

Execute-mode additions (issue #33 chunk 9 — the first non-HTTP stage):

- **Transport:** paramiko ssh to the EVE host (bare metal, verified lab
  facts in ``docs/execute-plan.md`` §1 — never re-probed from code).  The
  ONE live seam is the module-level :func:`ssh_connect`, monkeypatched by
  the test suite — no test ever opens a socket, and the conftest fence
  stays untouched.
- **Env (the one deviation from the injected-registry pattern):** the
  provider registry is HTTP-only, so the SSH transport config is read
  here, execute block only — ``EVE_HOST`` / ``EVE_SSH_USER`` /
  ``EVE_SSH_KEY``.  Missing env raises the shared
  :class:`~pipeline.http.ConfigMissingError` naming the vars BEFORE any
  connection attempt.  ``EVE_SSH_KEY`` carries a PATH; the key VALUE is
  read only by paramiko at live connect and never reaches a record,
  summary, or log line.
- **Running-lab check:** structured process ownership evidence is read
  before ANY write. A live lab means the upload is
  **SKIPPED** (a running lab is never overwritten) and the chain
  proceeds against the live lab — the orchestrator/Mist stages require
  the lab up, so a live lab is the normal resume path: upload (lab down)
  → scripted boot/register/tag the EC-Vs → re-run (upload skipped).
  Wrappers must have a matching target and an EVE runtime cwd.
- **Upload:** SFTP to a unique tmp name, then one locked transaction for
  ownership check, backup, atomic replacement, ownership/mode, SHA-256
  readback, and any rollback. The backup path rides the stage detail.
- Every server interaction is ledger-recorded through the shared
  :class:`~pipeline.http.CallLedger` (same record shape as the HTTP
  stages, ``provider: "eve"``, ``method: "ssh-exec"``/``"sftp-put"``);
  ``eve_lab`` is first in ``STAGE_ORDER``, so its seq numbers stay
  globally consistent with the run's ledger.
"""
from __future__ import annotations

import hashlib
import inspect
import json
import os
import re
import shlex
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from xml.etree.ElementTree import ElementTree

from ..ctx import BuildContext, LAB_TEMPLATES, LAB_TEMPLATES_DIR
from ..eve_xml import parse_lab, strip_site_prefix, write_lab
from . import StageIO, StageResult

STAGE = "eve_lab"

#: EVE labs directory on the bare-metal host (verified plan §1 fact).
LABS_DIR = "/opt/unetlab/labs/Lab"

#: SSH transport env (execute block only; dry-run never touches env).
#: ``EVE_SSH_KEY`` is a PATH — the key VALUE is never read into a record.
EVE_ENV_VARS: tuple[str, ...] = ("EVE_HOST", "EVE_SSH_USER", "EVE_SSH_KEY")
ADOPTION_PROOF_ARTIFACT = "adoption-proof.json"
ADOPTION_PROOF_INVALIDATED_ARTIFACT = "adoption-proof-invalidated.json"


def adoption_proof_path(ctx: BuildContext, out_dir: Path) -> Path:
    """Return the site-scoped proof path shared by all of its builds."""
    out_dir = Path(out_dir)
    data_dir = out_dir.parent.parent if out_dir.parent.name == "builds" else out_dir
    return data_dir / "proofs" / f"{ctx.code}.json"


def adoption_proof_invalidated_path(ctx: BuildContext, out_dir: Path) -> Path:
    proof = adoption_proof_path(ctx, out_dir)
    return proof.with_name(f"{ctx.code}-invalidated.json")


def invalidate_adoption_proof(ctx: BuildContext, out_dir: Path, reason: str) -> bool:
    """Explicitly invalidate a vEX proof after a lab identity change.

    The proof is deliberately removed, rather than retained with a flag that
    an older reader could overlook.  ``reason`` is persisted separately for
    operator evidence and never contains a credential.
    """
    proof = adoption_proof_path(ctx, out_dir)
    if not proof.exists():
        return False
    proof.unlink()
    marker = adoption_proof_invalidated_path(ctx, out_dir)
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text(
        json.dumps({
            "invalidated_at": datetime.now(timezone.utc).isoformat(),
            "reason": reason,
        }, indent=2) + "\n",
        encoding="utf-8",
    )
    return True


def _role_matches(name: str, site_name: str, marker: Any) -> bool:
    stripped = strip_site_prefix(name, site_name)
    if stripped == name:
        stripped = strip_site_prefix(name, site_name.split("-", 1)[0])
    return bool(marker.search(stripped.casefold()))


def vex_node_evidence(ctx: BuildContext, out_dir: Path) -> dict[str, Any]:
    """Read and validate this generation's vEX identity from its lab file."""
    lab_path = Path(out_dir) / ctx.lab_filename
    if not lab_path.is_file():
        raise ValueError(
            f"missing lab-generation evidence for node {ctx.vex_hostname}: "
            f"expected lab file {lab_path}, observed no file"
        )
    root = parse_lab(lab_path)
    matches = [node for node in root.iter("node")
               if (node.get("name") or "").casefold()
               == ctx.vex_hostname.casefold()]
    if len(matches) != 1:
        raise ValueError(
            f"missing lab-generation evidence for node {ctx.vex_hostname}: "
            f"expected one node in {lab_path}, observed {len(matches)}"
        )
    node = matches[0]
    node_id = str(node.get("id") or "")
    found_uuid = str(node.get("uuid") or "")
    expected_uuid = ctx.new_uuid(node_id)
    if found_uuid != expected_uuid:
        invalidate_adoption_proof(
            ctx, out_dir,
            f"node {node_id} uuid changed: expected {expected_uuid}, found {found_uuid}",
        )
        raise ValueError(
            f"stale lab generation for node {node_id}: expected uuid "
            f"{expected_uuid}, found {found_uuid}"
        )
    plan_row = next((row for row in ctx.identity_plan().get("nodes", [])
                     if str(row.get("id") or "") == node_id), None)
    expected_firstmac = str((plan_row or {}).get("new_firstmac") or "").lower()
    found_firstmac = str(node.get("firstmac") or "").lower()
    if not expected_firstmac or found_firstmac != expected_firstmac:
        invalidate_adoption_proof(
            ctx, out_dir,
            f"node {node_id} firstmac changed: expected {expected_firstmac or '<missing>'}, "
            f"found {found_firstmac or '<missing>'}",
        )
        raise ValueError(
            f"stale lab generation for node {node_id}: expected firstmac "
            f"{expected_firstmac or '<missing>'}, found "
            f"{found_firstmac or '<missing>'}"
        )
    trunk_neighbours: dict[str, str] = {}
    all_nodes = list(root.iter("node"))
    trunks = [("ge-0/0/0", "ec01")]
    if not ctx.is_standalone:
        trunks.append(("ge-0/0/1", "ec02"))
    for port, appliance in trunks:
        interfaces = [interface for interface in node.iter("interface")
                      if interface.get("name") == port]
        network_id = str(interfaces[0].get("network_id") or "") \
            if len(interfaces) == 1 else ""
        role = rf"(?:ecv|ec){appliance[-2:]}"
        # Strip site and abbreviated title prefixes before looking for a role.
        marker = re.compile(rf"(?<![a-z0-9]){role}(?![a-z0-9])")
        expected_row = next(
            (row for row in ctx.identity_plan().get("nodes", [])
             if _role_matches(str(row.get("new_name") or ""),
                              ctx.name, marker)), None)
        expected_name = str((expected_row or {}).get("new_name") or "")
        neighbours = [candidate.get("name") or "" for candidate in all_nodes
                      if candidate is not node
                      and any(str(interface.get("network_id") or "") == network_id
                              for interface in candidate.iter("interface"))]
        if (not network_id or len(neighbours) != 1
                or neighbours[0].casefold() != expected_name.casefold()):
            invalidate_adoption_proof(
                ctx, out_dir,
                f"trunk {port} expected neighbour {expected_name}, found {neighbours}",
            )
            raise ValueError(
                f"trunk-neighbour evidence refused for {port}: expected exactly "
                f"{expected_name!r} on one shared network, observed "
                f"network_id={network_id or '<missing>'!r}, neighbours={neighbours!r}"
            )
        trunk_neighbours[port] = neighbours[0]
    observed = datetime.fromtimestamp(
        lab_path.stat().st_mtime, timezone.utc).isoformat()
    return {
        "node_id": node_id,
        "node_uuid": found_uuid,
        "node_firstmac": found_firstmac,
        "observed_at": observed,
        "source": str(lab_path),
        "trunk_neighbours": trunk_neighbours,
    }


def run(ctx: BuildContext, io: StageIO) -> StageResult:
    """Transform the source lab into ``out/<SITE-NAME>.unl``."""
    if not ctx.source_lab.is_file():
        return StageResult(STAGE, False, [], f"source lab missing: {ctx.source_lab}")
    destination = io.out_dir / ctx.lab_filename
    if (ctx.source_lab.resolve() == destination.resolve()
            or (destination.exists() and os.path.samefile(ctx.source_lab, destination))):
        return StageResult(STAGE, False, [], "source lab is the destination artifact; refusing to overwrite it")
    if any(destination.resolve() == path.resolve()
           or (destination.exists() and path.exists() and os.path.samefile(destination, path))
           for path in LAB_TEMPLATES.values()):
        return StageResult(STAGE, False, [], "destination is a vendored lab template; refusing to overwrite it")

    plan = ctx.identity_plan()
    if not plan.get("available"):
        return StageResult(STAGE, False, [], "source lab could not be parsed")

    root = parse_lab(ctx.source_lab)
    tree = ElementTree(root)  # stdlib class; elements come from defusedxml
    lab_name = root.get("name") or ctx.source_lab.stem
    tokens: list[tuple[str, str]] = [tuple(pair) for pair in plan["tokens"]]  # type: ignore[misc]
    changes: list[dict[str, Any]] = []

    def check_name(old_name: str, new_name: str) -> str | None:
        # Track only source text: replacement text can itself contain a token.
        source_parts = [old_name]
        for token, _ in tokens:
            if token:
                for source in source_parts:
                    for placeholder in re.finditer("sitename", source, re.IGNORECASE):
                        for match in re.finditer(re.escape(token), source):
                            if (match.start() < placeholder.end()
                                    and placeholder.start() < match.end()
                                    and not (match.start() <= placeholder.start()
                                             and match.end() >= placeholder.end())):
                                return f"source token 'sitename' remains in {new_name!r}"
                source_parts = [part for source in source_parts
                                for part in source.split(token)]
        for source in source_parts:
            for token in [old for old, _ in tokens if old]:
                if token in source:
                    return f"source token {token!r} remains in {new_name!r}"
            if "sitename" in source.lower():
                return f"source token 'sitename' remains in {new_name!r}"
        if ctx.apply_tokens(old_name, tokens) != new_name:
            return f"source token substitution mismatch in {new_name!r}"
        return None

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
        error = check_name(old_name, entry["new_name"])
        if error:
            return StageResult(STAGE, False, [], error)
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
        error = check_name(old_name, new_name)
        if error:
            return StageResult(STAGE, False, [], error)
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

    if seen_uuids and len(set(seen_uuids)) != len(seen_uuids):
        return StageResult(STAGE, False, [], "regenerated uuids are not unique")
    if seen_macs and len(set(seen_macs)) != len(seen_macs):
        return StageResult(STAGE, False, [], "regenerated firstmacs are not unique")
    source_is_template = ctx.source_lab.parent.resolve() == LAB_TEMPLATES_DIR.resolve()
    siblings = [] if source_is_template else sorted(
        ctx.source_lab.parent.glob("*.unl"))
    for sibling in siblings:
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
    lab_artifact = ctx.lab_filename
    proof_path = adoption_proof_path(ctx, io.out_dir)
    if proof_path.is_file():
        try:
            proof = json.loads(proof_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            invalidate_adoption_proof(ctx, io.out_dir,
                                      "lab re-render found an unreadable proof")
        else:
            vex_change = next((change for change in changes
                               if change.get("new_name") == ctx.vex_hostname), None)
            if vex_change is None or any((
                    str(proof.get("node_id") or "") != str(vex_change.get("node_id") or ""),
                    str(proof.get("node_uuid") or "") != str(vex_change.get("new_uuid") or ""),
                    str(proof.get("node_firstmac") or "").lower()
                    != str(vex_change.get("new_firstmac") or "").lower(),
            )):
                invalidate_adoption_proof(
                    ctx, io.out_dir,
                    "lab re-upload changed the vEX node id, uuid, or firstmac",
                )
    tmp_path = destination.with_name(f".eve-lab-tmp-{uuid.uuid4().hex}")
    fd = os.open(tmp_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o666)
    os.close(fd)
    try:
        write_lab(tree, tmp_path)
        os.replace(tmp_path, destination)
    finally:
        tmp_path.unlink(missing_ok=True)
    identity_map = {
        "site": ctx.name,
        "code": ctx.code,
        "lab_uuid": plan["lab_uuid"],
        "source_lab": str(ctx.source_lab),
        "source_lab_name": lab_name,
        "network_id_rule": plan["rules"]["network_id_rule"],
        "bridge_networks_added": 0,
        "changes": changes,
    }
    artifacts = [lab_artifact]
    summary = (
        f"transformed {len(plan['nodes'])} nodes / {len(plan['networks'])} networks "
        f"-> {lab_artifact} (no bridge adds, no id remap)"
    )
    if io.dry_run:
        artifacts.append(io.write_json("identity-map.dry-run.json", identity_map))
        # Byte-identical dry-run output: the live SSH wiring lives only in
        # the execute block below (issue #33 chunk 9, dry-run parity AC).
        return StageResult(STAGE, True, artifacts, summary)

    # ---- execute (issue #33 chunk 9) ------------------------------------
    from ..http import HttpCallError  # lazy: dry-run never loads it

    try:
        detail = _execute(ctx, io, io.out_dir / lab_artifact)
    except PublishRecoveryError as exc:
        detail = {
            "publish_recovery": True,
            "dest": exc.dest,
            "lab_uuid": exc.lab_uuid,
            "error": exc.error,
            "sha256_verified": False,
        }
        artifacts.append(io.write_json("identity-map.json", identity_map))
        artifacts.append(io.write_json("eve-lab-execute.json", detail))
        return StageResult(
            STAGE, False, artifacts,
            f"{type(exc).__name__}: {exc}; recovery record written for "
            f"lab UUID {exc.lab_uuid}",
        )
    except (HttpCallError, ValueError) as exc:
        # Every server interaction up to the failure is already recorded
        # in io.calls; the mapped error text rides the summary, the
        # rendered lab stays on disk, and no identity or execute artifact
        # from this failed generation is written.
        return StageResult(STAGE, False, artifacts, f"{type(exc).__name__}: {exc}")
    artifacts.append(io.write_json("identity-map.json", identity_map))
    artifacts.append(io.write_json("eve-lab-execute.json", detail))
    return StageResult(STAGE, True, artifacts, _execute_summary(summary, detail))


# --------------------------------------------------------- execute seam
def ssh_connect(host: str, user: str, key_path: str, *, timeout: float = 30.0):
    """Open the EVE ssh session — the ONE live seam (tests monkeypatch it).

    Key auth only (the hermes ed25519 key); the key VALUE is read directly
    by paramiko at connect and never appears in a command, record, or log.
    """
    import paramiko  # lazy: dry-run and the test suite never load it

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(hostname=host, username=user, key_filename=key_path,
                   timeout=timeout, look_for_keys=False, allow_agent=False)
    return _ParamikoSession(client)


class _ParamikoSession:
    """The three remote ops the stage needs (exec / sftp_put / close)."""

    def __init__(self, client: Any) -> None:
        self._client = client

    def exec(self, command: str, *, timeout: float = 90.0
             ) -> tuple[int, str, str]:
        _stdin, stdout, stderr = self._client.exec_command(
            command, timeout=timeout)
        status = stdout.channel.recv_exit_status()
        return (status,
                stdout.read().decode("utf-8", errors="replace"),
                stderr.read().decode("utf-8", errors="replace"))

    def sftp_put(self, local_path: Path, remote_tmp: str) -> None:
        sftp = self._client.open_sftp()
        try:
            sftp.put(str(local_path), remote_tmp)
        finally:
            sftp.close()

    def close(self) -> None:
        self._client.close()


class PublishRecoveryError(ValueError):
    """Post-publish rollback failed; ownership evidence must be retained."""

    def __init__(self, dest: str, lab_uuid: str, error: str):
        self.dest = dest
        self.lab_uuid = lab_uuid
        self.error = error
        super().__init__(error)


def _ssh_env(env: dict[str, str] | None = None) -> tuple[str, str, str]:
    """EVE ssh transport config from env — execute block only.

    Raises the shared :class:`~pipeline.http.ConfigMissingError` naming
    every missing var BEFORE any connection is attempted.  Dry-run never
    calls this (the dry-run block returns above).
    """
    from ..http import ConfigMissingError

    source = os.environ if env is None else env
    missing = [name for name in EVE_ENV_VARS
               if not source.get(name, "").strip()]
    if missing:
        raise ConfigMissingError("eve", missing)
    return tuple(source[name].strip() for name in EVE_ENV_VARS)  # type: ignore[return-value]


_PROC_PROBE_SCRIPT = r"""
import json, os
rows = []
for entry in os.listdir("/proc"):
    if not entry.isascii() or not entry.isdigit():
        continue
    path = "/proc/" + entry
    try:
        with open(path + "/stat") as f:
            stat = f.read()
        fields = stat[stat.rindex(")") + 2:].split()
        with open(path + "/cmdline", "rb") as f:
            argv = [os.fsdecode(arg) for arg in f.read().split(b"\0") if arg]
        with open(path + "/comm") as f:
            name = f.read().rstrip("\n")
        cwd = os.readlink(path + "/cwd")
        rows.append({"pid": int(entry), "ppid": int(fields[1]),
                     "starttime": int(fields[19]), "cwd": cwd,
                     "argv": argv, "name": name})
    except OSError:
        continue
print(json.dumps({"checker_pid": os.getpid(), "rows": rows}))
"""
_PROC_PROBE_COMMAND = "exec python3 -c " + shlex.quote(_PROC_PROBE_SCRIPT)
_RUNTIME_CWD_RE = re.compile(r"^/opt/unetlab/tmp/2/([A-Za-z0-9_-]+)(?:/|$)")


def _runtime_root(cwd: str) -> str | None:
    cwd = cwd.removesuffix(" (deleted)")
    # Do not let dot components make a textual prefix escape its root.
    if any(part in (".", "..") for part in cwd.split("/")):
        return None
    match = _RUNTIME_CWD_RE.match(cwd)
    return f"/opt/unetlab/tmp/2/{match.group(1)}" if match else None


def _expected_runtime_root(lab_uuid: str | None) -> str | None:
    if not isinstance(lab_uuid, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", lab_uuid):
        return None
    return f"/opt/unetlab/tmp/2/{lab_uuid}"


def _is_qemu(row: dict[str, Any]) -> bool:
    executable = os.path.basename(row["argv"][0]) if row["argv"] else ""
    return executable == "qemu" or executable.startswith("qemu-system")


def _select_site_processes(proc_rows: list[dict[str, Any]], lab_uuid: str | None,
                           node_names: set[str], checker_pid: int, *,
                           previous: set[tuple[int, int]] | None = None
                           ) -> list[dict[str, Any]]:
    """Select wrappers and QEMU processes backed by EVE ownership evidence."""
    expected_root = _expected_runtime_root(lab_uuid)
    if expected_root is None:
        return []
    by_pid = {row["pid"]: row for row in proc_rows}
    excluded: set[int] = {1}
    pid = checker_pid
    while pid > 0 and pid not in excluded:
        excluded.add(pid)
        row = by_pid.get(pid)
        if row is None:
            break
        pid = row["ppid"]
    names = {name.casefold() for name in node_names if name}
    wrappers: set[int] = set()
    for row in proc_rows:
        argv = row["argv"]
        if row["pid"] in excluded or _runtime_root(row["cwd"]) != expected_root:
            continue
        if not any(os.path.basename(arg) == "qemu_wrapper" for arg in argv[:2]):
            continue
        if any(arg == "-t" and argv[i + 1].casefold() in names
               for i, arg in enumerate(argv[:-1])):
            wrappers.add(row["pid"])
    selected = set(wrappers)
    for row in proc_rows:
        if row["pid"] in excluded or not _is_qemu(row):
            continue
        parent = row["ppid"]
        seen: set[int] = set()
        while parent in by_pid and parent not in seen and parent not in wrappers:
            seen.add(parent)
            parent = by_pid[parent]["ppid"]
        if (parent in wrappers or _runtime_root(row["cwd"]) == expected_root or
                (row["pid"], row.get("starttime")) in (previous or set())):
            selected.add(row["pid"])
    return [row for row in proc_rows if row["pid"] in selected]


def _parse_process_probe(out: str) -> tuple[list[dict[str, Any]], int]:
    try:
        data = json.loads(out)
        if not isinstance(data, dict) or type(data.get("checker_pid")) is not int:
            raise ValueError("missing checker pid")
        checker = data["checker_pid"]
        rows = data.get("rows")
        if checker <= 1 or not isinstance(rows, list):
            raise ValueError("invalid probe header")
        pids: set[int] = set()
        for row in rows:
            if (not isinstance(row, dict) or type(row.get("pid")) is not int or
                    row["pid"] <= 0 or row["pid"] in pids or
                    type(row.get("ppid")) is not int or row["ppid"] < 0 or
                    type(row.get("starttime")) is not int or row["starttime"] < 0 or
                    not isinstance(row.get("cwd"), str) or
                    not isinstance(row.get("name"), str) or
                    not isinstance(row.get("argv"), list) or
                    not all(isinstance(arg, str) for arg in row["argv"])):
                raise ValueError("invalid process row")
            pids.add(row["pid"])
        if checker not in pids:
            raise ValueError("checker missing from process rows")
        return rows, checker
    except (ValueError, TypeError) as exc:
        raise ValueError(
            "unrecognized running-check output (invalid process probe) — "
            "refusing to write"
        ) from exc


def _probe_site_processes(lab_uuid: str, node_names: set[str], exec_fn: Any, *,
                          previous: set[tuple[int, int]] | None = None
                          ) -> list[dict[str, Any]]:
    _, out = exec_fn(_PROC_PROBE_COMMAND, timeout=60)
    rows, checker = _parse_process_probe(out)
    return _select_site_processes(rows, lab_uuid, node_names, checker,
                                  previous=previous)


_SHA_LINE_RE = re.compile(r"^\s*([0-9a-fA-F]{64})\s", re.MULTILINE)


def _sha256_from(out: str) -> str:
    """The digest from a ``sha256sum`` line — unreadable output refuses."""
    match = _SHA_LINE_RE.search(out or "")
    if match is None:
        raise ValueError(
            f"unrecognized sha256sum output {out!r} — refusing to verify "
            "the upload from an unreadable readback"
        )
    return match.group(1).lower()


_REAP_SCRIPT = """\
from __future__ import annotations
import contextlib, io, json, os, re, signal, sys, time
expected_id, names_json, selected_json = sys.argv[1:]
node_names = set(json.loads(names_json))
initial = json.loads(selected_json)
""" + f"_RUNTIME_CWD_RE = re.compile({_RUNTIME_CWD_RE.pattern!r})\n" + "\n".join(
    inspect.getsource(func) for func in (
        _runtime_root, _expected_runtime_root, _is_qemu, _select_site_processes,
        _parse_process_probe)
) + f"""
def snapshot():
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        exec({_PROC_PROBE_SCRIPT!r})
    rows, checker = _parse_process_probe(output.getvalue())
    return _select_site_processes(rows, expected_id, node_names, checker, previous=previous)
""" + """\
previous = {(row["pid"], row["starttime"]) for row in initial if _is_qemu(row)}
handles = []
if not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
    sys.exit("atomic process signaling is unavailable")
try:
    for row in initial:
        try:
            handles.append((row, os.pidfd_open(row["pid"])))
        except OSError:
            continue
    for sig, delay in ((signal.SIGTERM, 6), (signal.SIGKILL, 2)):
        for original, pidfd in handles:
            current = snapshot()
            previous.update((row["pid"], row["starttime"]) for row in current if _is_qemu(row))
            if not any(row["pid"] == original["pid"] and
                       row["starttime"] == original["starttime"] for row in current):
                continue
            try:
                signal.pidfd_send_signal(pidfd, sig)
            except ProcessLookupError:
                pass
        time.sleep(delay)
    remaining = len(snapshot())
    pids = [row["pid"] for row in initial]
    print(json.dumps({"pids": pids, "count": len(pids), "remaining": remaining}))
finally:
    for _, pidfd in handles:
        os.close(pidfd)
"""


def _reap_orphan_nodes(ctx: Any, exec_fn: Any, lab_uuid: str, node_names: set[str],
                       selected: list[dict[str, Any]]) -> dict[str, Any]:
    """Reap verified processes for a deleted lab using pinned process identities."""
    pids = [row["pid"] for row in selected]
    args = ("python3", "-c", _REAP_SCRIPT, lab_uuid,
            json.dumps(sorted(node_names)), json.dumps(selected))
    _, out = exec_fn(" ".join(shlex.quote(arg) for arg in args), timeout=120)
    try:
        detail = json.loads(out)
        if (not isinstance(detail, dict) or detail.get("pids") != pids or
                type(detail.get("count")) is not int or detail["count"] != len(pids) or
                type(detail.get("remaining")) is not int or detail["remaining"] < 0):
            raise ValueError("invalid reaper response")
    except (ValueError, TypeError) as exc:
        raise ValueError("unrecognized orphan-reap output — refusing to upload") from exc
    remaining = detail["remaining"]
    if remaining != 0:
        raise ValueError(
            f"{len(pids)} orphaned {ctx.code} node process(es) held the EVE "
            f"host for a lab file that no longer exists, and reaping left "
            f"{remaining} "
            "line(s) behind — refusing to upload: the fresh boot would "
            "collide with their taps/ports (kill them on the EVE host, then "
            "re-run)"
        )
    return detail


def _remote_lab_id(xml_text: str) -> str | None:
    from defusedxml import ElementTree
    try:
        return ElementTree.fromstring(xml_text).get("id")
    except Exception:
        return None


_PUBLISH_SCRIPT = """\
from __future__ import annotations
import contextlib, fcntl, hashlib, io, json, os, re, shutil, sys, tempfile, xml.etree.ElementTree as ET
lock_path, temp_path, destination, expected_id, expected_sha, backup_path, code, name = sys.argv[1:]
""" + f"_RUNTIME_CWD_RE = re.compile({_RUNTIME_CWD_RE.pattern!r})\n" + "\n".join(
    inspect.getsource(func) for func in (
        _runtime_root, _expected_runtime_root, _is_qemu, _select_site_processes,
        _parse_process_probe)
) + f"""
def running_site_processes(node_names):
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        exec({_PROC_PROBE_SCRIPT!r})
    rows, checker = _parse_process_probe(output.getvalue())
    return _select_site_processes(rows, expected_id, node_names, checker)
""" + """\
def lab_id(path):
    root = ET.parse(path).getroot()
    return root.get("id") if root.tag == "lab" else None
def identity(path):
    stat = os.stat(path)
    return (stat.st_dev, stat.st_ino)
def copy_preserving_owner(source, target):
    stat = os.stat(source)
    shutil.copy2(source, target)
    os.chown(target, stat.st_uid, stat.st_gid)
    shutil.copystat(source, target)
result = {"ok": False, "recovery_needed": False, "backup": {"performed": False}}
with open(lock_path, "a") as lock:
    fcntl.flock(lock, fcntl.LOCK_EX)
    installed = False
    installed_identity = None
    try:
        lab = ET.parse(temp_path).getroot()
        if (_expected_runtime_root(expected_id) is None or lab.tag != "lab"
                or lab.get("id") != expected_id):
            raise ValueError("uploaded lab UUID does not match a valid expected UUID")
        node_names = {node.get("name") for node in lab.iter("node") if node.get("name")}
        if running_site_processes(node_names):
            raise ValueError("running lab detected; refusing to replace destination")
        if os.path.exists(destination):
            if lab_id(destination) != expected_id:
                raise ValueError("site-name collision: destination belongs to a different lab; refusing to publish")
            copy_preserving_owner(destination, backup_path)
            result["backup"] = {"performed": True, "path": backup_path}
        os.replace(temp_path, destination)
        installed = True
        installed_identity = identity(destination)
        if lab_id(destination) != expected_id:
            raise ValueError("installed lab UUID does not match expected UUID")
        shutil.chown(destination, user="www-data", group="www-data")
        os.chmod(destination, 0o644)
        with open(destination, "rb") as source:
            digest = hashlib.sha256(source.read()).hexdigest()
        if digest != expected_sha:
            raise ValueError("sha256 readback MISMATCH: expected %s, got %s" % (expected_sha, digest))
        if identity(destination) != installed_identity or lab_id(destination) != expected_id:
            raise ValueError("installed lab identity changed during publish")
        result.update(ok=True, sha256=digest)
    except Exception as error:
        result["error"] = str(error)
        if installed:
            try:
                if (installed_identity is None or identity(destination) != installed_identity
                        or lab_id(destination) != expected_id):
                    raise ValueError("rollback refused: destination UUID or identity changed; expected UUID " + expected_id)
                if result["backup"]["performed"]:
                    backup_id = lab_id(backup_path)
                    if backup_id != expected_id:
                        raise ValueError("backup UUID changed; expected UUID " + expected_id)
                    fd, restore_path = tempfile.mkstemp(prefix=".site-builder-restore-", dir=os.path.dirname(destination))
                    os.close(fd)
                    try:
                        copy_preserving_owner(backup_path, restore_path)
                        os.replace(restore_path, destination)
                    finally:
                        if os.path.exists(restore_path):
                            os.unlink(restore_path)
                    if lab_id(destination) != expected_id:
                        raise ValueError("restored lab UUID verification failed")
                else:
                    os.unlink(destination)
                    if os.path.lexists(destination):
                        raise ValueError("rollback failed: destination still exists")
                result["rolled_back"] = True
            except Exception as rollback_error:
                result["recovery_needed"] = True
                result["error"] += "; rollback failed: " + str(rollback_error)
    finally:
        try:
            if os.path.lexists(temp_path):
                os.unlink(temp_path)
        except OSError as cleanup_error:
            result["ok"] = False
            result["recovery_needed"] = True
            result["error"] = (result.get("error", "") + "; temp cleanup failed: " +
                               str(cleanup_error)).lstrip("; ")
    print(json.dumps(result))
"""


def _publish_command(tmp_path: str, remote_path: str, lab_id: str,
                     local_sha: str, backup_path: str, code: str = "",
                     name: str = "") -> str:
    args = ("python3", "-c", _PUBLISH_SCRIPT, f"{LABS_DIR}/.site-builder-upload.lock",
            tmp_path, remote_path, lab_id, local_sha, backup_path, code, name)
    return " ".join(shlex.quote(arg) for arg in args)


def _execute(ctx: BuildContext, io: StageIO, local_lab: Path) -> dict[str, Any]:
    """Live ssh upload for this stage (issue #33 chunk 9).

    Call order (every step ledger-recorded, shared record shape):
    env check -> connect -> running-check (SKIP the upload when live) ->
    SFTP tmp -> locked ownership check, backup, publish, permissions,
    SHA-256 readback, and rollback on failure.

    Raises :class:`~pipeline.http.ConfigMissingError` (missing env, before
    any connection), or :class:`ValueError` (legible refusal / command
    failure / readback mismatch).  The key VALUE is never read here — only
    its PATH rides env into :func:`ssh_connect`.
    """
    from ..http import CallLedger, scrub

    host, user, key_path = _ssh_env()
    if not Path(key_path).is_file():
        raise ValueError(
            f"EVE_SSH_KEY points at {key_path!r} which does not exist — "
            "refusing to connect (set EVE_SSH_KEY to the ssh private key "
            "PATH, readable by the app container)"
        )
    remote_path = f"{LABS_DIR}/{ctx.lab_filename}"
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    # Keep temporary and backup names within the filesystem component limit.
    aux_base = remote_path
    longest_suffix = f".tmp-{stamp}-{'0' * 32}"
    if len((ctx.lab_filename + longest_suffix).encode("utf-8")) > 255:
        digest = hashlib.sha256(ctx.lab_filename.encode("utf-8")).hexdigest()
        aux_base = f"{LABS_DIR}/.eve-lab-{digest}.unl"
    local_root = parse_lab(local_lab)
    local_id = local_root.get("id")
    if _expected_runtime_root(local_id) is None:
        raise ValueError("generated lab has an invalid or missing id; refusing to upload")
    node_names = {node.get("name") for node in local_root.iter("node") if node.get("name")}

    try:
        client = ssh_connect(host, user, key_path)
    except Exception as exc:  # paramiko/socket errors — scrubbed, typed
        raise ValueError(
            f"ssh connect to the EVE host failed: {scrub(exc)}") from exc

    ledger = CallLedger()

    def _adopt(before: int) -> None:
        """Mirror the ledger into io.calls (same adoption StageIO.call uses)."""
        io.calls.extend(ledger.records[before:])

    def _exec(command: str, *, ok_when: Any = None,
              timeout: float = 90.0) -> tuple[int, str]:
        """One ledger-recorded remote command; returns ``(exit, stdout)``.

        ``ok_when(status)`` decides success (default ``status == 0``);
        an unacceptable status raises a legible ValueError carrying the
        scrubbed stderr snippet — never a silent continue.
        """
        before = len(ledger.records)
        seq = ledger.begin(STAGE, "eve", "ssh-exec", command)
        _adopt(before)
        try:
            status, out, err = client.exec(command, timeout=timeout)
        except Exception as exc:
            ledger.finish(seq, status="ssh-error", ok=False, error=scrub(exc))
            raise ValueError(f"ssh exec failed: {scrub(exc)}") from exc
        ok = ok_when(status) if ok_when is not None else status == 0
        # scrub FIRST (secrets become placeholders), then cap like the
        # HTTP snippet cap so a huge stderr cannot bloat report.json.
        ledger.finish(seq, status=f"exit {status}", ok=ok,
                      error=None if ok else scrub(err or out)[:300])
        if not ok:
            raise ValueError(
                f"ssh command failed (exit {status}) on the EVE host: "
                f"{command} :: {scrub((err or out)[:300])}"
            )
        return status, out

    try:
        # Read-only ownership check before any writes.
        processes = _probe_site_processes(local_id, node_names, _exec)
        running = len(processes)
        orphans: dict[str, Any] | None = None
        foreign_legacy = False
        status, _ = _exec(f"test -f {shlex.quote(remote_path)}",
                          ok_when=lambda code: code in (0, 1))
        site_exists = status == 0
        if not site_exists:
            legacy_path = f"{LABS_DIR}/{ctx.code}.unl"
            if legacy_path != remote_path:
                lstatus, _ = _exec(f"test -f {shlex.quote(legacy_path)}",
                                   ok_when=lambda code: code in (0, 1))
                if lstatus == 0:
                    _, legacy_xml = _exec(f"cat {shlex.quote(legacy_path)}")
                    if _remote_lab_id(legacy_xml) == local_id:
                        raise ValueError(
                            f"legacy EVE lab {legacy_path} exists but "
                            f"{remote_path} does not — refusing to upload (a "
                            "bootable site-name lab would be missing or "
                            "duplicated); remove/archive the legacy lab before "
                            "building the site-name lab")
                    foreign_legacy = True
        if site_exists:
            _, remote_xml = _exec(f"cat {shlex.quote(remote_path)}")
            remote_id = _remote_lab_id(remote_xml)
            if remote_id != local_id:
                raise ValueError(
                    f"site-name collision: {remote_path} belongs to a "
                    f"different lab (id {remote_id!r}, this build "
                    f"{local_id!r}) — refusing to back up or overwrite it")
        if running and site_exists:
            _, remote_sha_out = _exec(
                f"sha256sum {shlex.quote(remote_path)}")
            remote_sha = _sha256_from(remote_sha_out)
            local_sha = hashlib.sha256(local_lab.read_bytes()).hexdigest()
            if remote_sha != local_sha:
                raise ValueError(
                    f"running lab {remote_path} differs from this generation "
                    f"(remote sha256 {remote_sha}, local sha256 {local_sha}) — "
                    "stop and remove it before rebuilding; refusing to kill "
                    "or overwrite the running lab"
                )
            return {
                "code": ctx.code,
                "dest": remote_path,
                "skipped": "running",
                "sha256": local_sha,
                "sha256_verified": True,
                "running_check": {"live_process_lines": running},
                "reason": (
                    f"lab {ctx.lab_filename} is RUNNING on the EVE host "
                    f"({running} verified live process line(s)) — "
                    "upload skipped, a running lab "
                    "is never overwritten; the Orchestrator/Mist stages "
                    "expect the lab up"
                ),
            }
        if running:
            if foreign_legacy:
                raise ValueError(
                    f"foreign legacy EVE lab {legacy_path} occupies the code "
                    "path and matching processes are running — refusing to "
                    "reap processes whose ownership cannot be established")
            # Orphaned node processes of a deleted lab hold its taps and
            # console ports (ALP1 2026-12-12) — reap, then upload normally.
            orphans = _reap_orphan_nodes(ctx, _exec, local_id, node_names, processes)

        # Upload to a unique tmp name, then transact under the shared lock.
        backup_path = f"{aux_base}.bak-{stamp}"
        local_sha = hashlib.sha256(local_lab.read_bytes()).hexdigest()
        tmp_path = f"{aux_base}.tmp-{stamp}-{uuid.uuid4().hex}"
        before = len(ledger.records)
        seq = ledger.begin(STAGE, "eve", "sftp-put", tmp_path)
        _adopt(before)
        try:
            client.sftp_put(local_lab, tmp_path)
        except Exception as exc:
            ledger.finish(seq, status="sftp-error", ok=False,
                          error=scrub(exc))
            error = f"sftp upload failed: {scrub(exc)}"
            try:
                _exec(f"rm -f -- {shlex.quote(tmp_path)}")
            except ValueError as cleanup_exc:
                error += f"; temp cleanup failed: {cleanup_exc}"
            raise ValueError(error) from exc
        ledger.finish(seq, status="uploaded", ok=True)
        try:
            _, out = _exec(_publish_command(tmp_path, remote_path, local_id,
                                            local_sha, backup_path, ctx.code, ctx.name))
            result = json.loads(out)
            if not isinstance(result, dict) or not isinstance(result.get("ok"), bool):
                raise ValueError("invalid publish transaction response")
        except (ValueError, TypeError) as exc:
            ledger.finish(len(ledger.records), status="transaction outcome unknown",
                          ok=False, error=scrub(str(exc))[:300])
            raise PublishRecoveryError(remote_path, local_id,
                                       f"publish transaction outcome unknown: {exc}") from exc
        if not result["ok"]:
            error = str(result.get("error") or "publish transaction failed")
            ledger.finish(len(ledger.records), status="transaction failed",
                          ok=False, error=scrub(error)[:300])
            if result.get("recovery_needed"):
                raise PublishRecoveryError(remote_path, local_id, error)
            raise ValueError(error + ("; installed lab was rolled back"
                                      if result.get("rolled_back") else ""))
        if result.get("sha256") != local_sha or not isinstance(result.get("backup"), dict):
            ledger.finish(len(ledger.records), status="transaction outcome unknown",
                          ok=False, error="invalid successful publish transaction response")
            raise PublishRecoveryError(remote_path, local_id,
                                       "invalid successful publish transaction response")
        backup = result["backup"]
        if not backup.get("performed"):
            backup["skip_reason"] = f"no existing lab at {remote_path} — first upload, no backup taken"
    finally:
        client.close()

    return {
        "code": ctx.code,
        "dest": remote_path,
        "bytes": local_lab.stat().st_size,
        "sha256": local_sha,
        "sha256_verified": True,
        "backup": backup,
        "running_check": {"live_process_lines": running},
        "orphan_nodes_reaped": orphans,
        "upload": {"via": "sftp tmp + locked atomic replace",
                   "tmp_name": tmp_path},
        "owner": "www-data:www-data",
        "mode": "644",
    }


def _execute_summary(base: str, detail: dict[str, Any]) -> str:
    """Human-readable execute summary (report.json + CLI line)."""
    if detail.get("skipped") == "running":
        lines = detail["running_check"]["live_process_lines"]
        return (f"{base}; upload SKIPPED — lab is RUNNING on the EVE host "
                f"({lines} live process line(s)); a running lab is never "
                "overwritten; the chain proceeds against the live lab")
    backup = detail["backup"]
    note = (f"backup {backup['path']}" if backup["performed"]
            else "no prior lab file (no backup)")
    reaped = detail.get("orphan_nodes_reaped") or {}
    if reaped.get("count"):
        note = (f"reaped {reaped['count']} orphan node process(es) of a "
                f"DELETED lab file (pids {','.join(str(p) for p in reaped['pids'])}), "
                f"then {note}")
    return (f"{base}; uploaded {detail['bytes']} B to {detail['dest']} "
            f"(sftp tmp + locked atomic replace, www-data 644, sha256 verified, {note})")
