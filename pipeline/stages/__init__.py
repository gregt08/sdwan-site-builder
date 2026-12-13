"""Common stage interface: ``run(ctx, io) -> StageResult``.

Every stage is a pure function from a :class:`~pipeline.ctx.BuildContext` to
artifacts written under ``out/`` plus a summary string.  ``StageIO`` carries
the dry-run flag and an HTTP shim that **raises** in dry-run, so no stage can
accidentally reach the network during a test or a pre-flight run.

Secrets policy (hard rule from the real builds): credentials come from env
vars (``ORCH_HOST``, ``ORCH_API_KEY``, ``MIST_TOKEN``, ``MIST_ORG_ID``,
``EVE_HOST``, ``EVE_USER``, ``EVE_PASS``, ``EVE_API_USER``, ``EVE_API_PASS``,
``CLOUD_PORTAL_ACCOUNT_KEY``) and their values are never written to an
artifact or a log line — placeholders such as ``<MIST_TOKEN>`` are emitted
instead.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Mapping

from ..manifest import LANES

if TYPE_CHECKING:  # pragma: no cover - annotation-only, keeps dry-run import-free
    from ..http import ExecuteHttp

#: Canonical execution order (also the ``--stages`` vocabulary).  The two
#: declarative-path stages (#19 preconfig ZTP, #20 Mist switch template) sit
#: in the order here but are NOT part of the proven ``wizard`` default run —
#: see :func:`stages_for_lane`.  ``eve_start`` (#33 real-world follow-up,
#: spec ``ecv-activation-spec.md`` §1) boots the uploaded lab via the EVE
#: web API right after ``eve_lab`` in BOTH lanes; the default lane then
#: runs ``mac_assign`` IMMEDIATELY after that boot and BEFORE
#: ``ecv_register`` (Greg 2026-12-11: MACs in place before the
#: registration/gate phase — the 2026-12-08 Unassigned-MAC evidence
#: silenced HA/LAN), then ``ecv_register`` registers each EC-V on its
#: console with the Cloud Portal account key/name plus the derived
#: ``CODE-EC0n`` site TAG and polls discovery until rows carrying the
#: tags appear — appliance approval needs those tags, so both lanes run
#: it.
#:
#: [ZTP lane redesign v2, Greg 2026-12-09 — "first build out the
#: preconfig, then create the eve lab, then start it, then apply
#: preconfig upon discovery"] ``preconfig_ztp`` is the FIRST stage:
#: the render is manifest-only (no discovery input) and the stage's
#: ``_ensure_group`` creates the appliance group itself, so the staged
#: rows exist BEFORE the lab boots.  With ``autoApply=true`` (the
#: vendor-documented semantics: auto-provision an appliance when
#: discovered with matching criteria) the Orchestrator itself applies
#: the preconfig UPON DISCOVERY during ``ecv_register``'s poll —
#: zero human clicks, no scripted apply step needed.  ``orch_group``
#: then tolerates the auto-approved boxes (absent from the discovered
#: list is recorded, not fatal) and the ECOS image upgrade rides the
#: preconfig's ``applianceInfo.softwareVersion`` pin, not a separate
#: upgrade stage.  [Live calibration 2026-12-09, probe against the lab
#: orch] the preconfig VALIDATOR answers 400 "Appliance group does not
#: exist: <name>" when the YAML's ``group:`` has no tree node yet, so
#: preconfig_ztp's execute block ENSURES the group exists before its
#: first validate POST (create-if-absent, orch_group's own gated create
#: then fast-paths to ``existing`` and only approves).
#: The wizard lane never runs preconfig_ztp, so its golden run is
#: untouched: orch_group still creates the group there.
STAGE_ORDER: tuple[str, ...] = (
    # [ZTP preconfig-only lane, Greg 2026-12-11] the CANONICAL order IS
    # the default (ZTP) lane's order now: preconfig -> lab -> start ->
    # MAC assign -> group -> register -> SSE -> Mist -> console -> verify,
    # with mac_assign moved IMMEDIATELY after eve_start and BEFORE
    # ecv_register (Greg 2026-12-11: the MACs must be in place before the
    # registration/gate phase — 2026-12-08 Unassigned MACs silently kill
    # HA/LAN), orch_group still ahead of ecv_register (group create
    # only), and the two out-of-lane stages (orch_deploy / orch_extras)
    # plus the opt-in upgrade kept here for the ``--stages`` vocabulary
    # only.
    "preconfig_ztp",
    "eve_lab",
    "eve_start",
    "mac_assign",
    "orch_group",
    "ecv_register",
    # appliance_upgrade (2026-12-08) was REMOVED from both default lanes
    # 2026-12-09: it duplicated what the early-staged preconfig already
    # does (the upgrade rides softwareVersion at approval).  It stays in
    # STAGE_ORDER as an explicit ``--stages`` opt-in only — see
    # OPT_IN_STAGES below and the module docstring in
    # pipeline/stages/appliance_upgrade.py.
    "appliance_upgrade",
    "orch_deploy",
    "orch_extras",
    "swg_enable",
    "mist_site",
    "mist_switch_template",
    "console_plan",
    "vex_console_apply",
    # [2026-12-13, VPC end-to-end] the lab's VPCS node is the only
    # client on the site LAN, so it is the only place a build can prove
    # the LAN end to end (DHCP lease inside ctx.lan_net with the LAN VIP
    # as gateway, then ping VIP + 1.1.1.1).  ZTP-lane only, AFTER
    # vex_console_apply (the vEX access port must carry the site VLAN
    # first) and BEFORE verify, so a broken LAN fails at the evidence.
    "vpc_e2e",
    "verify",
)

#: Stages only the ``preconfig_ztp`` lane runs by default.  The ``wizard``
#: lane keeps its exact golden-asserted run — 9 stages today (STAGE_ORDER
#: is 13; ``eve_start`` + ``ecv_register`` joined the lane with the #33
#: scripted EC-V activation) — so these two must never join its default
#: set.
DECLARATIVE_STAGES: tuple[str, ...] = ("preconfig_ztp", "mist_switch_template")

#: Stages only the ``preconfig_ztp`` lane runs by default:
#: ``vex_console_apply`` (2026-12-09) — the fully automated vEX bring-up
#: + Mist join (Greg: "Nothing should be manual"); it sits between
#: ``console_plan`` and ``verify`` and the wizard lane keeps its golden
#: 9-stage run untouched.  ``swg_enable`` (2026-12-09) — the automated
#: HPE SSE association (Greg: "should automatically build those SWG
#: tunnels"): gated on ``hpe_sse``; it sits after ``mac_assign`` in the
#: ZTP lane and is a ZTP-only stage, so the wizard lane keeps its golden
#: 9-stage run untouched.
#: ``appliance_upgrade`` LEFT this tuple 2026-12-09 (ZTP lane redesign)
#: and became an out-of-lane opt-in — see OPT_IN_STAGES.
LANE_ZTP_ONLY_STAGES: tuple[str, ...] = ("vex_console_apply",
                                         # swg_enable (2026-12-09) — the
                                         # automated HPE SSE association
                                         # (Greg: "should automatically
                                         # build those SWG tunnels"): gated
                                         # on ``hpe_sse``.  [Reconciliation
                                         # 2026-12-11] NOTHING folded in
                                         # from orch_extras: its axis beat
                                         # is the same endpoint this stage
                                         # already performs (GET+POST
                                         # /thirdPartyServices/axis/
                                         # applianceAssociation,
                                         # read-merge-write) and its other
                                         # beats (templateGroups, license
                                         # tier/boost, overlays) are
                                         # covered by the preconfig YAML.
                                         "swg_enable",
                                         # mac_assign (2026-12-11) — the
                                         # ECOS interface-MAC beat: the
                                         # preconfig YAML cannot carry MAC
                                         # assignments, so the ZTP lane
                                         # gets it as its own stage — and
                                         # since 2026-12-11 (Greg's
                                         # live-calibrated recipe) it runs
                                         # as a CONSOLE flow on the bare
                                         # appliance (login -> show
                                         # interfaces -> per-target `mac
                                         # address` -> write memory ->
                                         # reboot -> verify), while
                                         # orch_deploy keeps its own
                                         # orch-proxy write of the same
                                         # beat for the wizard lane.
                                         "mac_assign")

#: Out-of-lane opt-in stages (ZTP lane redesign, 2026-12-09): loadable via
#: an explicit ``--stages`` list, absent from BOTH default lanes.
#: ``appliance_upgrade`` — the managed pre-deploy ECOS upgrade — was
#: removed from the default ``preconfig_ztp`` lane because it duplicated
#: what the early-staged preconfig already does: the preconfig's
#: ``applianceInfo.softwareVersion`` pin (manifest ``ecos_version``) makes
#: the Orchestrator upgrade the box when approval auto-applies the staged
#: YAML (Aruba VSG "Deploy with Pre-Configuration").  The 2026-12-08
#: "9.6.4.1 has no Mist registration endpoint" evidence came from the
#: WIZARD-lane deployment apply, NOT the ZTP preconfig lane, so it never
#: justified a default pre-deploy upgrade stage.  The module stays as a
#: recovery tool: it fast-paths to a zero-write skip when every box
#: already runs the target (the common case once the preconfig upgrade
#: has landed), and the app's Build button can never fire it (the app
#: always uses the lane default) — only an explicit CLI
#: ``--stages appliance_upgrade`` does.
OPT_IN_STAGES: tuple[str, ...] = ("appliance_upgrade",)

#: The WIZARD lane's proven run order (golden rule: byte-identical —
#: 9 stages, unchanged since eve_start + ecv_register joined it with the
#: #33 scripted EC-V activation).  The wizard lane is a legacy opt-in;
#: its composition is pinned as an explicit tuple because the default
#: lane reorders orch_group AHEAD of ecv_register, so no single filtered
#: STAGE_ORDER can express both orders.
WIZARD_LANE_STAGES: tuple[str, ...] = (
    "eve_lab",
    "eve_start",
    "ecv_register",
    "orch_group",
    "orch_deploy",
    "orch_extras",
    "mist_site",
    "console_plan",
    "verify",
)

#: The ZTP (``preconfig_ztp``) lane — THE default lane — in the
#: preconfig-only order Greg directed 2026-12-11: preconfig does
#: everything for the EC-Vs except MAC assignment, Mist and SSE, so
#: ``orch_deploy`` and ``orch_extras`` are OUT of this lane (their
#: remaining beats live in the preconfig YAML / swg_enable / mac_assign —
#: reconciliation: nothing folded into swg_enable, its SSE/axis beat is
#: the one orch_extras carried, and swg_enable's read-merge-write body is
#: the stricter of the two),
#: ``mac_assign`` runs IMMEDIATELY after ``eve_start`` and BEFORE
#: ``ecv_register`` (Greg 2026-12-11: the MACs must be in place before
#: the registration/gate phase — 2026-12-08 Unassigned MACs silently
#: kill HA/LAN; the stage signs into the BARE appliance's console with
#: the factory credential, configures each interface MAC, saves,
#: reboots and verifies the readback — no Orchestrator call, no approval
#: wait, see ``pipeline.stages.mac_assign``), ``orch_group`` still runs
#: BEFORE ``ecv_register`` (group create only — the approval/site/region
#: beats moved to autoApply + the convergence gate).
ZTP_LANE_STAGES: tuple[str, ...] = (
    "preconfig_ztp",
    "eve_lab",
    "eve_start",
    "mac_assign",
    "orch_group",
    "ecv_register",
    # [Greg 2026-12-13: "the preconfig yaml should be doing all the work
    # if you push it correctly"] the upgrade stays OUT of the lane: the
    # staged YAML carries applianceInfo.softwareVersion and the orch's
    # apply pipeline runs its own "Appliance Upgrade" + reboot tasks
    # (verified live on ORO1 rows 62/63).  appliance_upgrade remains an
    # OPT_IN recovery tool; ecv_register owns the error handling when the
    # box does not come back on the pinned release.
    "swg_enable",
    "mist_site",
    "mist_switch_template",
    "console_plan",
    "vex_console_apply",
    # [2026-12-13, VPC end-to-end] the lab's VPC node is the only client
    # on the site LAN, so it is the only place a build can prove the LAN
    # end to end: `ip dhcp` -> the lease must sit inside ctx.lan_net with
    # the LAN VIP as its gateway, then `ping <vip>` and `ping 1.1.1.1`
    # (NATed through the EC-V) must answer.  AFTER vex_console_apply so
    # the vEX access port already carries the site VLAN, BEFORE verify so
    # the failure names the lease/ping, not a generic checklist row.  A
    # lab with no VPC node skips with a reason (never a failure).
    "vpc_e2e",
    "verify",
)


def stages_for_lane(lane: str | None) -> tuple[str, ...]:
    """Default stage set for a deployment lane.

    ``preconfig_ztp`` (default) = :data:`ZTP_LANE_STAGES` — the
    preconfig-only lane above.  ``wizard`` (legacy opt-in) =
    :data:`WIZARD_LANE_STAGES`, byte-identical to its golden 9-stage run.
    An unknown/absent lane falls back to the wizard set, so historical
    manifests keep building exactly as before.
    """
    if lane == "preconfig_ztp":
        return ZTP_LANE_STAGES
    return WIZARD_LANE_STAGES


class NetworkDisabled(RuntimeError):
    """Raised by the HTTP shim whenever a stage tries the network in dry-run."""


@dataclass
class StageResult:
    """Outcome of one stage."""

    name: str
    ok: bool
    artifacts: list[str]
    summary: str
    #: Execute-mode call records made by this stage (issue #33 chunk 2).
    #: Dry-run stages never call, so the list stays empty there and
    #: :meth:`as_dict` omits the key entirely — dry-run reports stay
    #: byte-identical to the pre-execute era.  ``run_build`` auto-fills
    #: this from ``io.calls`` when the stage itself does not.
    calls: list[dict[str, Any]] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "name": self.name,
            "ok": self.ok,
            "artifacts": list(self.artifacts),
            "summary": self.summary,
        }
        if self.calls:
            # Execute-only key: absent when no calls landed (dry-run parity).
            out["calls"] = list(self.calls)
        return out


class HttpShim:
    """HTTP front-door for stages.

    In dry-run every call raises :class:`NetworkDisabled` — dry-run artifacts
    must be computable with zero network access.  The live path (never
    exercised by this test suite) issues the request with ``urllib`` using
    caller-supplied headers; it exists so the same stage code can be pointed
    at a real Orchestrator/Mist endpoint without modification.
    """

    def __init__(self, dry_run: bool = True) -> None:
        self.dry_run = dry_run

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        body: Any = None,
        timeout: float = 30.0,
    ) -> Any:
        if self.dry_run:
            raise NetworkDisabled(
                f"dry-run: refusing {method.upper()} {url} (no network in dry-run)"
            )
        data = None
        request_headers = dict(headers or {})
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            request_headers.setdefault("Content-Type", "application/json")
        request = urllib.request.Request(  # noqa: S310 - endpoints come from ctx
            url, data=data, headers=request_headers, method=method.upper()
        )
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                payload = response.read()
        except urllib.error.URLError as exc:  # never echo headers/secrets
            raise RuntimeError(f"{method.upper()} {url} failed: {exc.reason}") from exc
        if not payload:
            return None
        try:
            return json.loads(payload)
        except json.JSONDecodeError:
            return payload.decode("utf-8", errors="replace")


@dataclass
class StageIO:
    """Per-run output helpers handed to every stage.

    Execute contract (issue #33 chunk 2): in execute mode ``run_build``
    injects an :class:`~pipeline.http.ExecuteHttp` once via ``http=`` —
    stages never read env themselves — and stages reach the network
    ONLY through :meth:`call`, which records every attempt in
    :attr:`calls`.  In dry-run the default :class:`HttpShim` still raises
    before any socket, and :meth:`call` refuses first.
    """

    dry_run: bool
    out_dir: Path
    #: HTTP front-door.  ``None`` (the default) keeps the dry-run shim;
    #: execute mode injects an ExecuteHttp built once from env by
    #: ``run_build``.  Tests inject a fake at this seam.
    http: "HttpShim | ExecuteHttp | None" = None
    #: Every call record this run has adopted, in order — the flattened
    #: source for ``report["calls"]``.  Empty (and untouched) in dry-run.
    calls: list[dict[str, Any]] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.out_dir = Path(self.out_dir)
        self.out_dir.mkdir(parents=True, exist_ok=True)
        if self.http is None:
            self.http = HttpShim(dry_run=self.dry_run)

    def call(self, stage: str, provider: str, method: str, path: str, *,
             params: Mapping[str, Any] | None = None,
             json: Any = None,
             form: Mapping[str, Any] | None = None,
             timeout: float | None = None,
             id_field: str | None = None,
             retries: int = 0) -> Any:
        """One provider-addressed execute call, recorded in the ledger.

        Passthrough to the injected ``ExecuteHttp`` (same signature as
        ``io.http.call``); the ledger record(s) the call created are
        adopted into :attr:`calls` whether it succeeded or raised a
        typed error, so a failed call still leaves its evidence.  The
        mapped error propagates — turning it into a stage failure is
        stage logic (``required=True`` semantics land in chunks 3-9).

        Dry-run refuses before touching the injected transport at all.
        """
        if self.dry_run:
            raise NetworkDisabled(
                f"dry-run: refusing {method.upper()} {provider}:{path} "
                f"(no network in dry-run)"
            )
        dispatch = getattr(self.http, "call", None)
        ledger = getattr(self.http, "ledger", None)
        if dispatch is None or ledger is None:
            raise RuntimeError(
                "execute transport not injected: StageIO(dry_run=False) "
                "needs http= (an ExecuteHttp from pipeline.http); "
                "run_build injects it once per run"
            )
        before = len(ledger.records)
        try:
            return dispatch(stage, provider, method, path, params=params,
                            json=json, form=form, timeout=timeout,
                            id_field=id_field, retries=retries)
        finally:
            # Adopt whatever records the call created (success or typed
            # error) — the ledger is the evidence, io.calls the mirror.
            self.calls.extend(ledger.records[before:])

    def write_json(self, name: str, payload: Any) -> str:
        """Write ``out/<name>`` as pretty JSON; returns the artifact name."""
        path = self.out_dir / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
                        encoding="utf-8")
        return name

    def write_text(self, name: str, text: str) -> str:
        path = self.out_dir / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return name

    def read_json(self, name: str) -> Any:
        return json.loads((self.out_dir / name).read_text(encoding="utf-8"))


def load_stage(name: str):
    """Import ``pipeline.stages.<name>`` and return its module."""
    import importlib

    if name not in STAGE_ORDER:
        raise KeyError(f"unknown stage {name!r}; expected one of {STAGE_ORDER}")
    return importlib.import_module(f"{__name__}.{name}")
