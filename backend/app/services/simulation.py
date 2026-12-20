"""Simulation Lab: test a proposed fix on a COPY of the snapshot and compare it with the exact
run it started from (base_run_id).

- the original snapshot is never modified; each candidate gets its own new copy;
- a fix that does not match the real config is rejected with reasons, and nothing is written;
- configuration fixes are checked by a full Batfish run: VERIFIED;
- an assumed service restart changes only the evidence copy: PROJECTED;
- passing in simulation never marks the original finding resolved.
"""
import difflib
import json
import shutil
import uuid
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.services.plain import CHANGE_TEXT, TARGET_TEXT, VERDICT_TEXT, plain_change, plain_text
from app.core.config import Settings
from app.models import (AnalysisRun, Candidate, Finding, FindingRequirement, Requirement, RequirementResult,
                        Snapshot, User)
from app.services import config_edit
from app.services.analysis import ACTIVE, AnalysisError, Package

NOTE = "Candidate only: nothing is applied to any device. Human review is required."


class SimulationError(ValueError):
    pass


def _config_for(package: Package, device: str) -> tuple[str, str]:
    assets = package.json("assets_file", "assets.json")["assets"]
    asset = next((a for a in assets if a["id"] == device), None)
    if asset is None:
        raise SimulationError(f"Unknown device: {device}")
    return asset["config_file"], package.path(asset["config_file"]).read_text(encoding="utf-8")


def plan_change(package: Package, change: dict) -> tuple[dict[str, str], list[str]]:
    """Return {relative file: new text} for a valid change, or problems. Reads only; writes nothing."""
    kind = change["type"]
    try:
        if kind == "assume_service":
            rel = next((str(e) for e in package.manifest.get("evidence_files") or [] if Path(str(e)).stem == "services"), None)
            if rel is None:
                return {}, ["This package has no service evidence to change."]
            doc = package.json_file(rel)
            matches = [r for r in doc.get("records") or []
                       if r.get("asset_id") == change["asset_id"] and r.get("service") == change["service"]]
            if len(matches) != 1:
                return {}, [f"Expected exactly one service record for {change['asset_id']} {change['service']}, "
                            f"found {len(matches)}."]
            if matches[0].get("state") == "running" and matches[0].get("listening"):
                return {}, ["That service is already recorded as running: the change would do nothing."]
            if matches[0].get("projection"):
                return {}, ["That service already has a projected restart; fresh evidence is still required."]
            matches[0]["projection"] = {"state": "running", "listening": True,
                                        "source": "ASSUMED in Simulation Lab (not an observation)"}
            return {rel: json.dumps(doc, indent=2) + "\n"}, []
        if kind == "assume_interface":
            # Evidence only: the interface record gets a separate `projection`; configuration files are never touched,
            # so no traffic path is enabled and no configuration fault is resolved by the assumption.
            from app.services.issues import norm_iface
            rel = next((str(e) for e in package.manifest.get("evidence_files") or [] if Path(str(e)).stem == "interfaces"), None)
            if rel is None:
                return {}, ["This package has no interface evidence to change."]
            doc = package.json_file(rel)
            matches = [r for r in doc.get("records") or []
                       if str(r.get("asset_id", "")).lower() == change["asset_id"].lower()
                       and norm_iface(r.get("interface")) == norm_iface(change["interface"])]
            if len(matches) != 1:
                return {}, [f"Expected exactly one interface record for {change['asset_id']} {change['interface']}, "
                            f"found {len(matches)}."]
            if str(matches[0].get("admin_state", "")).lower() == "up" and str(matches[0].get("oper_state", "")).lower() == "up":
                return {}, ["That interface is already recorded as up: the change would do nothing."]
            if matches[0].get("projection"):
                return {}, ["That interface already has a projected restoration; fresh evidence is still required."]
            matches[0]["projection"] = {"admin_state": "up", "oper_state": "up",
                                        "source": "ASSUMED in Simulation Lab (not an observation)"}
            return {rel: json.dumps(doc, indent=2) + "\n"}, []
        rel, text = _config_for(package, change["device"])
        fortios = config_edit.is_fortios(text)
        if kind == "asa_acl":
            from app.services import asa_acl
            if change["operation"] == "delete_entry":
                if change.get("entry_index") is None:
                    return {}, ["Choose the access-list entry to remove."]
                new, problems = asa_acl.delete_entry(text, change["acl"], int(change["entry_index"]), change.get("entry_text"))
            elif change["operation"] == "move_entry":
                if change.get("entry_index") is None or change.get("target_index") is None:
                    return {}, ["Choose the entry to move and the entry it goes above."]
                new, problems = asa_acl.move_entry(text, change["acl"], int(change["entry_index"]), int(change["target_index"]),
                                                   change.get("entry_text"), change.get("target_text"))
            elif change["operation"] == "set_action":
                if change.get("entry_index") is None or not change.get("action"):
                    return {}, ["Choose the entry and the new action (permit or deny)."]
                new, problems = asa_acl.set_action(text, change["acl"], int(change["entry_index"]), change["action"], change.get("entry_text"))
            else:
                if not change.get("entry") or not change.get("position"):
                    return {}, ["An inserted entry needs its position and its permit/deny, protocol, source and destination."]
                new, problems = asa_acl.insert_entry(text, change["acl"], change["position"], change.get("entry_index"),
                                                     dict(change["entry"]), change.get("entry_text"))
        elif kind == "ios_acl":
            from app.services import ios_acl
            if change["operation"] == "delete_entry":
                if change.get("entry_index") is None:
                    return {}, ["Choose the access-list entry to remove."]
                new, problems = ios_acl.delete_entry(text, change["acl"], int(change["entry_index"]), change.get("entry_text"))
            elif change["operation"] == "move_entry":
                if change.get("entry_index") is None or change.get("target_index") is None:
                    return {}, ["Choose the entry to move and the entry it goes above."]
                new, problems = ios_acl.move_entry(text, change["acl"], int(change["entry_index"]), int(change["target_index"]),
                                                   change.get("entry_text"), change.get("target_text"))
            elif change["operation"] == "set_action":
                if change.get("entry_index") is None or not change.get("action"):
                    return {}, ["Choose the entry and the new action (permit or deny)."]
                new, problems = ios_acl.set_action(text, change["acl"], int(change["entry_index"]), change["action"], change.get("entry_text"))
            else:
                if not change.get("entry") or not change.get("position"):
                    return {}, ["An inserted entry needs its position and its permit/deny, protocol, source and destination."]
                new, problems = ios_acl.insert_entry(text, change["acl"], change["position"], change.get("entry_index"),
                                                     dict(change["entry"]), change.get("entry_text"))
        elif kind == "firewall_policy":
            if not fortios:
                return {}, [f"{change['device']} is not a FortiGate: firewall policy changes need one."]
            new, problems = config_edit.fortios_policy_change(text, change["operation"], change["policy_id"],
                                                              change.get("action"), change.get("srcaddr"),
                                                              change.get("before"), change.get("after"))
        elif kind == "static_route":
            new, problems = (config_edit.fortios_add_static_route(text, change["network"], change["gateway"],
                                                                  change.get("interface"))
                             if fortios else config_edit.cisco_add_static_route(text, change["network"], change["gateway"]))
        elif kind == "trunk_vlan":
            if fortios:
                return {}, ["Trunk VLAN changes apply to Cisco switches."]
            new, problems = config_edit.cisco_trunk_add_vlan(text, change["interface"], change["vlan"])
        elif kind == "no_shutdown":
            if fortios:
                return {}, ["no shutdown changes apply to Cisco interfaces."]
            new, problems = config_edit.cisco_no_shutdown(text, change["interface"])
        else:
            return {}, [f"Unsupported change type: {kind}"]
    except SimulationError as exc:
        return {}, [str(exc)]
    return ({rel: new} if new is not None else {}), problems


def _diff(rel: str, old: str, new: str) -> str:
    return "".join(difflib.unified_diff(old.splitlines(keepends=True), new.splitlines(keepends=True),
                                        fromfile=f"original/{rel}", tofile=f"candidate/{rel}"))


def create_candidate(db: Session, settings: Settings, finding: Finding, user: User, change: dict,
                     proposed_by: str, pre_rejected: list[str] | None = None,
                     proposal_log: dict | None = None) -> Candidate:
    from app.services.twin import ensure_versions, run_storage_path, version_of_run  # local import: avoids a cycle
    base_run = db.get(AnalysisRun, finding.run_id)
    if base_run.kind != "original" or base_run.status != "done":
        raise SimulationError("Fixes can only be proposed for findings of a completed original run.")
    snapshot = db.get(Snapshot, base_run.snapshot_id)
    active, base_version = ensure_versions(db, snapshot), version_of_run(db, base_run)
    if base_version is not None and base_version.id != active.id:
        raise SimulationError(f"This finding belongs to v{base_version.number}; the twin is now at v{active.number}. "
                              f"Propose fixes for the findings of v{active.number}.")
    # Copy the package of the version the finding came from, so earlier applied repairs are kept.
    package = Package(settings, snapshot, run_storage_path(db, base_run))
    # FLOW: Validation against the real configuration. plan_change works out the exact edit from the stored files
    # and refuses a change that names a policy, interface or object that is not there. A rejected candidate is
    # still saved with its reasons, but it gets no copy of the package and can never be simulated.
    edits, problems = ({}, list(pre_rejected)) if pre_rejected else plan_change(package, change)
    candidate = Candidate(snapshot_id=snapshot.id, base_run_id=base_run.id, finding_id=finding.id, created_by=user.id,
                          proposed_by=proposed_by, change=change, validation="rejected" if problems else "valid",
                          validation_notes=problems, changed_files=[], storage_path="", result_state="not_run",
                          proposal_log=proposal_log)
    if not problems:
        data_dir = Path(settings.data_dir).resolve()
        # FLOW: A valid change is written into a private copy of the package under a random folder name. The upload and
        # every twin version stay untouched; the stored diff is what the user reviews before starting a simulation.
        target = data_dir / "candidates" / uuid.uuid4().hex / "package"
        shutil.copytree(package.root, target)  # a NEW copy; the original is only read
        changed = []
        for rel, new_text in edits.items():
            old_text = package.path(rel).read_text(encoding="utf-8")
            (target / rel).write_text(new_text, encoding="utf-8", newline="")
            changed.append({"file": rel, "diff": _diff(rel, old_text, new_text)})
        candidate.changed_files = changed
        candidate.storage_path = target.relative_to(data_dir).as_posix()
    db.add(candidate)
    db.commit()
    return candidate


def create_candidate_run(db: Session, candidate: Candidate, user: User) -> AnalysisRun:
    from app.services.twin import lock_snapshot
    lock_snapshot(db, db.get(Snapshot, candidate.snapshot_id))
    if candidate.validation != "valid":
        raise AnalysisError("This candidate was rejected by validation, so it cannot be simulated.")
    busy = db.scalar(select(AnalysisRun).where(AnalysisRun.snapshot_id == candidate.snapshot_id,
                                               AnalysisRun.status.in_(ACTIVE)))
    if busy is not None:
        raise AnalysisError("An analysis of this snapshot is already in progress.")
    token = uuid.uuid4().hex[:12]
    run = AnalysisRun(snapshot_id=candidate.snapshot_id, candidate_id=candidate.id, kind="candidate", status="queued",
                      version_id=db.get(AnalysisRun, candidate.base_run_id).version_id,
                      started_by=user.id, batfish_network=f"twinsight_s{candidate.snapshot_id}_c{candidate.id}_{token}",
                      batfish_snapshot="candidate")
    db.add(run)
    db.commit()
    return run


def _results(db: Session, run_id: int) -> dict[str, str]:
    rows = db.execute(select(Requirement.code, RequirementResult.status)
                      .join(Requirement, Requirement.id == RequirementResult.requirement_id)
                      .where(RequirementResult.run_id == run_id)).all()
    return dict(rows)


def _coverages(db: Session, run_id: int) -> dict[str, str | None]:
    """Requirement code -> coverage ("projected" when a pass only assumes a service restart)."""
    rows = db.execute(select(Requirement.code, RequirementResult.coverage)
                      .join(Requirement, Requirement.id == RequirementResult.requirement_id)
                      .where(RequirementResult.run_id == run_id)).all()
    return dict(rows)


def with_provenance(rows: list[dict], before: dict[str, str | None], after: dict[str, str | None]) -> list[dict]:
    """Each row keeps each side's coverage, so a projected pass is never shown as a plain pass (review fix 2)."""
    for r in rows:
        r["before_coverage"], r["after_coverage"] = before.get(r["code"]), after.get(r["code"])
        r["before_projected"] = r["before"] == "pass" and before.get(r["code"]) == "projected"
        r["after_projected"] = r["after"] == "pass" and after.get(r["code"]) == "projected"
    return rows


STATIC_SOURCES = ("static policy-order check", "static VLAN-path check")


def finding_class(kind: str, evidence: dict | None) -> str:
    """How much a finding proves. "concern": a static policy-order concern (a configuration reading, never an
    outcome). "static_gap": a VLAN gap found ONLY by the static trunk check (configuration, not confirmed by traffic).
    "recorded": a dated service/interface observation. "fault": everything the traffic analysis established."""
    ev = evidence or {}
    if kind == "policy_order_concern":
        return "concern"
    sources = [str(x) for x in (ev.get("sources") or ([ev["source"]] if ev.get("source") else []))]
    if kind == "missing_vlan" and sources and all(x in STATIC_SOURCES for x in sources):
        return "static_gap"
    if kind in ("service_stopped", "interface_recorded_down"):
        return "recorded"
    return "fault"


def _finding_keys(db: Session, run_id: int) -> dict[tuple, dict]:
    keys = {}
    for f in db.scalars(select(Finding).where(Finding.run_id == run_id)):
        codes = tuple(sorted(db.scalars(select(Requirement.code).join(
            FindingRequirement, FindingRequirement.requirement_id == Requirement.id)
            .where(FindingRequirement.finding_id == f.id))))
        keys[(f.type, f.grouping_key, codes)] = {"id": f.id, "type": f.type, "title": f.title, "summary": f.summary,
                                                 "requirement_codes": list(codes),
                                                 "class": finding_class(f.type, f.evidence)}
    return keys


def latest_candidate_run(db: Session, candidate: Candidate) -> AnalysisRun | None:
    return db.scalar(select(AnalysisRun).where(AnalysisRun.candidate_id == candidate.id)
                     .order_by(AnalysisRun.id.desc()))


# FLOW: The per-requirement comparison. Each requirement lands in exactly one of eight groups according to its
# status before and after the change, so a regression can never be hidden inside an overall count.
def categorize(before: dict[str, str], after: dict[str, str], target: list[str]) -> tuple[list[dict], dict[str, list[str]]]:
    """Compare requirement statuses of the base run and the candidate run, requirement by requirement."""
    # Every transition has its own group, so nothing is mislabelled or hidden:
    #   fail -> pass     fixed                       unknown -> pass  now_passing_was_unknown
    #   fail -> fail     still_failing               pass -> fail     newly_failing
    #   unknown -> fail  now_failing_was_unknown     pass -> unknown  newly_unknown
    #   fail -> unknown  now_unknown_was_failing     anything else    unchanged
    rows, groups = [], {g: [] for g in GROUPS}
    for code in sorted(set(before) | set(after)):
        b, a = before.get(code), after.get(code)
        group = TRANSITIONS.get((b, a), "unchanged")
        groups[group].append(code)
        rows.append({"code": code, "before": b, "after": a, "change": group, "target": code in target})
    return rows, groups


GROUPS = ("fixed", "now_passing_was_unknown", "still_failing", "newly_failing", "now_failing_was_unknown",
          "newly_unknown", "now_unknown_was_failing", "unchanged")
TRANSITIONS = {("fail", "pass"): "fixed", ("unknown", "pass"): "now_passing_was_unknown",
               ("fail", "fail"): "still_failing", ("pass", "fail"): "newly_failing",
               ("unknown", "fail"): "now_failing_was_unknown", ("pass", "unknown"): "newly_unknown",
               ("fail", "unknown"): "now_unknown_was_failing"}


# FLOW: The four verdicts, in the order assess() tests them: fix_incomplete (the target still does not pass),
# fix_has_side_effects (a proven regression or a new fault), fix_needs_review (a new configuration concern or
# a pass that rests on an assumption), and only otherwise fix_works.
VERDICTS = ("fix_works", "fix_needs_review", "fix_has_side_effects", "fix_incomplete")


def assess(groups: dict[str, list[str]], new_findings: list[dict], target: list[str], after: dict[str, str],
           after_coverage: dict[str, str | None]) -> dict[str, Any]:
    """The verdict and the target result, from the comparison alone (never from other candidates).

    - side effects are PROVEN regressions: pass -> fail, pass -> unknown, unknown -> fail, or a new finding the traffic
      analysis established (class "fault"); a recorded observation that is new counts too;
    - a new configuration concern or a VLAN gap found only by the static check is NOT a proven outcome: it does not
      make "side effects", but it stops "fix works" ("fix_needs_review" instead);
    - the target result is reported apart: pass / projected (every target passes, at least one only by an assumed
      service restart) / fail / unknown. A projected target is never "fix works"."""
    faults = [f for f in new_findings if f.get("class", "fault") in ("fault", "recorded")]
    concerns = [f for f in new_findings if f.get("class") in ("concern", "static_gap")]
    side_effects = bool(groups["newly_failing"] or groups["newly_unknown"] or groups["now_failing_was_unknown"] or faults)
    statuses = [after.get(c) for c in target]
    target_pass = bool(target) and all(st == "pass" for st in statuses)
    projected = sorted(c for c in target if after.get(c) == "pass" and after_coverage.get(c) == "projected")
    target_result = ("projected" if target_pass and projected else "pass" if target_pass
                     else "fail" if "fail" in statuses else "unknown" if statuses else "none")
    if not target_pass:
        verdict = "fix_incomplete"
    elif side_effects:
        verdict = "fix_has_side_effects"
    elif concerns or projected:
        verdict = "fix_needs_review"
    else:
        verdict = "fix_works"
    return {"verdict": verdict, "target_result": target_result, "target_projected": projected,
            "target_statuses": {c: after.get(c) for c in target},
            "new_faults": faults, "new_concerns": concerns}


def improvements_elsewhere(db: Session, candidate: Candidate, after: dict[str, str]) -> list[dict]:
    """Requirements this candidate leaves failing or unknown that ANOTHER candidate on the SAME base run improved.

    Only that other candidate's LATEST attempt counts, and only when it completed: a running or failed latest attempt
    never lets an older success stand in. Labels only: the caller's verdict is computed before this and never reads it."""
    out = []
    others = db.scalars(select(Candidate).where(Candidate.base_run_id == candidate.base_run_id, Candidate.id != candidate.id)
                        .order_by(Candidate.id))
    before = _results(db, candidate.base_run_id)
    for other in others:
        run = latest_candidate_run(db, other)
        if run is None or run.status != "done":
            continue
        theirs, coverage = _results(db, run.id), _coverages(db, run.id)
        for code in sorted(theirs):
            if after.get(code) == "pass" or theirs[code] != "pass" or before.get(code) == "pass":
                continue
            out.append({"code": code, "candidate_id": other.id, "run_id": run.id,
                        "change": "fixed" if before.get(code) == "fail" else "now_passing_was_unknown",
                        "projected": coverage.get(code) == "projected", "finding_id": other.finding_id,
                        "label": f"{'Projected pass' if coverage.get(code) == 'projected' else 'Fixed'} by candidate #{other.id}"
                                 " — not included here"})
    return out


def compare(db: Session, candidate: Candidate) -> dict[str, Any] | None:
    run = latest_candidate_run(db, candidate)
    if run is None or run.status != "done":
        return None
    before, after = _results(db, candidate.base_run_id), _results(db, run.id)
    target = sorted(db.scalars(select(Requirement.code).join(
        FindingRequirement, FindingRequirement.requirement_id == Requirement.id)
        .where(FindingRequirement.finding_id == candidate.finding_id)))
    rows, groups = categorize(before, after, target)
    before_cov, after_cov = _coverages(db, candidate.base_run_id), _coverages(db, run.id)
    rows = with_provenance(rows, before_cov, after_cov)
    base_keys, cand_keys = _finding_keys(db, candidate.base_run_id), _finding_keys(db, run.id)
    # FLOW: Findings are compared by what they are about (type, cause, requirements), not by database id. Only
    # findings that are NEW in the candidate run are reported here; whether an old issue counts as closed is decided
    # separately, on positive evidence, in issues.py.
    new_findings = [v for k, v in cand_keys.items() if k not in base_keys]
    assessed = assess(groups, new_findings, target, after, after_cov)
    result = {"candidate_run_id": run.id, "base_run_id": candidate.base_run_id, "verdict": assessed["verdict"],
              "target_result": assessed["target_result"], "target_projected": assessed["target_projected"],
              "target_statuses": assessed["target_statuses"],
              "result_state": candidate.result_state, "target_requirements": target, "groups": groups,
              "requirements": rows, "new_findings": new_findings,
              "new_faults": assessed["new_faults"], "new_concerns": assessed["new_concerns"],
              "note": NOTE + (" Results are PROJECTED: they assume a service restart that has not happened."
                              if candidate.result_state == "projected" else "")}
    # Other candidates' improvements are looked up AFTER the verdict, as labels only.
    result["elsewhere"] = improvements_elsewhere(db, candidate, after)
    return result


def export_diff(candidate: Candidate) -> str:
    return "".join(f["diff"] for f in candidate.changed_files) or "# No file changes.\n"


def export_report(db: Session, candidate: Candidate) -> str:
    finding = db.get(Finding, candidate.finding_id)
    comparison = compare(db, candidate)
    state_text = {"verified": "Tested in simulation", "projected": "Projected (assumed restart, pending fresh evidence)", "not_run": "Not simulated"}
    lines = [f"# TwinSight candidate {candidate.id}", "", f"> {NOTE}", "",
             f"**Finding:** {plain_text(finding.title)}  ", f"{plain_text(finding.summary)}", "",
             f"**Proposed by:** {'TwinSight AI' if candidate.proposed_by == 'ai' else 'an analyst'}  ",
             f"**Verification:** {'matches the uploaded configuration' if candidate.validation == 'valid' else 'rejected'}  ",
             f"**Result state:** {state_text.get(candidate.result_state, candidate.result_state)}  ", f"**Compared with run:** {candidate.base_run_id}", "",
             "## Proposed change", "", plain_change(candidate.change), ""]
    if candidate.validation_notes:
        lines += ["## Validation problems", "", *[f"- {plain_text(p)}" for p in candidate.validation_notes], ""]
    if comparison:
        status = {"pass": "Pass", "fail": "Fail", "unknown": "Unknown", None: "—"}
        lines += [f"## Result: {VERDICT_TEXT.get(comparison['verdict'], comparison['verdict'])}",
                  f"Target requirements: {TARGET_TEXT.get(comparison['target_result'], comparison['target_result'])}", "",
                  "| Requirement | Before | After | Change |", "|---|---|---|---|"]
        lines += [f"| {r['code']}{' (selected fault)' if r['target'] else ''} | {status.get(r['before'], r['before'])}"
                  f"{' (projected)' if r.get('before_projected') else ''} | {status.get(r['after'], r['after'])}"
                  f"{' (projected)' if r.get('after_projected') else ''} | {CHANGE_TEXT.get(r['change'], r['change'])} |"
                  for r in comparison["requirements"]]
        faults, concerns = comparison.get("new_faults") or [], comparison.get("new_concerns") or []
        if not faults and not concerns and comparison["new_findings"]:
            faults = comparison["new_findings"]
        if faults:
            lines += ["", "## New faults established by the simulated analysis", "", *[f"- {plain_text(f['summary'])}" for f in faults]]
        if concerns:
            lines += ["", "## New configuration concerns (readings of the configuration, not traffic outcomes)", "",
                      *[f"- {plain_text(f['summary'])}" for f in concerns]]
    else:
        lines += ["## Result", "", "Not simulated yet."]
    lines += ["", "## Configuration diff", "", "```diff", export_diff(candidate).rstrip(), "```", ""]
    return "\n".join(lines)
