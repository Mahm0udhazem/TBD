"""Headless mode: TBD on a server with no display and no Qt.

    tbd status                      what is running and what it has blocked
    tbd run                         protect the host until stopped
    tbd scan PATH [PATH ...]        static analysis, exit 1 on a malicious hit
    tbd firewall status|rules       firewall state
    tbd firewall add|delete|on|off  change TBD rules only
    tbd ban list|unban IP           brute-force bans
    tbd quarantine list|restore|delete
    tbd canary plant|clean
    tbd feed sync|status
    tbd vpn list|up|down|import|remove
    tbd vpn servers NAME | switch NAME [--server HOST] | ip
    tbd vpn killswitch on|off|status
    tbd doctor                      check this host before trusting it
    tbd bench                       measure idle cost and scan speed
    tbd update status|check|apply|rollback   signed definition bundles
    tbd service print               a systemd unit for `tbd run`

Nothing here imports Qt, which is why it starts in a fraction of a second and
fits on a 512 MB VPS.
"""

import argparse
import json
import os
import signal
import sys
import time
from collections import deque
from pathlib import Path

from core.engines import EngineHost
from core.feeds import Feeds
from core.firewall import Firewall, Runner, is_root
from core.intrusion import BruteForceGuard, detect_log_source
from core.quarantine import QuarantineManager
from core.rotating_log import RotatingLog
from core.settings_manager import SettingsManager
from core.status import build_state
from core.telegram import TelegramAlerter
from core.version import __version__

SYSTEMD_UNIT = """[Unit]
Description=TBD offline endpoint defense
After=network.target

[Service]
Type=simple
ExecStart={python} {script} run --log /var/log/tbd.log
Restart=on-failure
RestartSec=5
# The brute-force guard reads the authentication log and the firewall needs
# root, so this unit runs as root. Narrow it with User= if you only need the
# shields, and accept that bans will then fail.
User=root
NoNewPrivileges=false

[Install]
WantedBy=multi-user.target
"""


# ------------------------------------------------------------------ helpers ---

def _print_table(rows: list, headers: list):
    widths = [len(header) for header in headers]
    for row in rows:
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], len(str(cell)))
    line = "  ".join(header.ljust(widths[index]) for index, header in enumerate(headers))
    print(line)
    print("  ".join("-" * width for width in widths))
    for row in rows:
        print("  ".join(str(cell).ljust(widths[index]) for index, cell in enumerate(row)))


def _emit(payload, as_json: bool, text_lines: list):
    if as_json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        for line in text_lines:
            print(line)


def _settings(args) -> dict:
    manager = SettingsManager()
    settings = manager.settings
    if getattr(args, "lightweight", False):
        settings["lightweight"] = True
    return settings


# ----------------------------------------------------------------- commands ---

def cmd_status(args) -> int:
    settings = _settings(args)
    host = EngineHost(settings)
    firewall = Firewall()
    guard = BruteForceGuard(firewall, threshold=settings["brute_force"]["threshold"])
    state = build_state(host, firewall, guard)
    lines = [
        f"TBD {state['version']} on {state['hostname']}",
        f"  privileges : {state['privileges']}",
        f"  shields    : {state['shields_running']} running",
        f"  threats    : {state['threats']}",
        f"  canaries   : {state['canaries']}",
        f"  quarantined: {state['quarantine']}",
        f"  firewall   : {state['firewall'].get('backend', 'none')} "
        f"({'on' if state['firewall'].get('enabled') else 'off'})",
    ]
    _emit(state, args.json, lines)
    return 0


def cmd_run(args) -> int:
    settings = _settings(args)
    if getattr(args, "autokill", False):
        settings["auto_kill"] = True
    if getattr(args, "no_autokill", False):
        settings["auto_kill"] = False

    firewall = Firewall()
    log_handle = None
    if args.log:
        try:
            log_handle = RotatingLog(args.log,
                                     max_bytes=getattr(args, "log_max_bytes", 5000000))
        except Exception as exc:
            print(f"Could not open the log file: {exc}", file=sys.stderr)
            return 2

    # The phone shows the same lines the console does, so it cannot disagree
    # with the log about what happened.
    recent = deque(maxlen=15)

    def write(category: str, message: str):
        stamp = time.strftime("%Y-%m-%d %H:%M:%S")
        line = f"[{stamp}] [{category}] {message}"
        recent.appendleft(f"{stamp} {category} {message}")
        print(line, flush=True)
        if log_handle:
            log_handle.write(line + "\n")

    alerter = TelegramAlerter(
        token=settings["telegram"].get("token", ""),
        chat_id=settings["telegram"].get("chat_id", ""),
        enabled=bool(settings["telegram"].get("enabled")),
    )

    def on_alert(category, message, _detail):
        write(category, message)
        alerter.notify(f"[{category}] {message}")

    host = EngineHost(settings, on_alert=on_alert)
    guard = BruteForceGuard(
        firewall,
        on_alert=on_alert,
        threshold=settings["brute_force"]["threshold"],
        window_minutes=settings["brute_force"]["window_minutes"],
        ban_minutes=settings["brute_force"]["ban_minutes"],
        enabled=bool(settings["brute_force"].get("enabled", True)),
    )

    host.start()
    guard.start()
    write("START", f"TBD {__version__} protecting this host. Ctrl-C to stop.")
    write("MODE", "Detection only: a hit is reported, never killed. "
                  "Add --autokill to let TBD quarantine what it catches."
          if not settings.get("auto_kill")
          else "Autokill on: a hit is quarantined as soon as it is confirmed.")
    if guard.source["kind"] == "unsupported":
        write("BRUTEFORCE", "Disabled: " + guard.source["reason"])
    caps = firewall.capabilities()
    if not caps.get("available"):
        write("FIREWALL", "No firewall backend on this host, so bans and "
                          "per-program blocking are off. Run tbd doctor.")

    def apply_runtime(new_settings: dict) -> str:
        """Push settings the running shields can take, and say what could not."""
        try:
            host.apply_config(new_settings)
            guard.threshold = int(new_settings["brute_force"]["threshold"])
            guard.window_seconds = int(new_settings["brute_force"]["window_minutes"]) * 60
            guard.ban_seconds = int(new_settings["brute_force"]["ban_minutes"]) * 60
            alerter.configure(
                token=new_settings["telegram"].get("token", ""),
                chat_id=new_settings["telegram"].get("chat_id", ""),
                enabled=bool(new_settings["telegram"].get("enabled")),
            )
            return " The running shields picked it up."
        except Exception as exc:
            return f" Restart tbd run to apply it: {exc}"

    mobile_app = None
    if settings.get("mobile", {}).get("enabled"):
        mobile_app = _mobile_app(settings, host=host, guard=guard,
                                 events=lambda: list(recent),
                                 settings_manager=SettingsManager(),
                                 on_event=write, apply_runtime=apply_runtime)
        ok, message, url = mobile_app.start()
        if ok:
            write("MOBILE", f"Phone app listening at {url}")
            write("MOBILE", "Pair a phone in Settings, Phone app, or with `tbd mobile pair`." if not mobile_app.remote_enabled
                  else "Remote access is on: tunnel requests over https with a paired phone are served.")
        else:
            write("MOBILE", "Phone app did not start: " + message)
            mobile_app = None

    stopping = {"now": False}

    def handle(signum, _frame):
        stopping["now"] = True

    for name in ("SIGTERM", "SIGINT", "SIGHUP"):
        if hasattr(signal, name):
            try:
                signal.signal(getattr(signal, name), handle)
            except Exception:
                pass

    try:
        while not stopping["now"]:
            time.sleep(1.0)
    finally:
        if mobile_app is not None:
            mobile_app.stop()
        host.stop()
        guard.stop()
        alerter.stop()
        write("STOP", "Shields stopped.")
        if log_handle:
            log_handle.close()
    return 0


def _iter_files(root):
    """Walk a tree lazily, and hand back everything that is not a directory.

    Building the whole list first is what made `tbd scan /` on a server hold
    every path in memory before scanning one. Symlinks, FIFOs, sockets and
    devices are yielded rather than dropped: the scanner refuses them, and a
    refusal nobody hears about is how a scan reports full coverage of a folder
    it only half looked at.
    """
    stack = [str(root)]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                        else:
                            yield Path(entry.path)
                    except OSError:
                        continue
        except OSError:
            continue


def classify_refusal(path) -> str:
    """Why a path cannot be scanned, decided without opening it.

    lstat and the S_IS* tests read the directory entry only, so the "never
    follow a link, never read the file" guarantee holds: a scan cannot be
    walked into /dev/zero or outside the folder the user named.
    """
    import stat

    try:
        info = os.lstat(str(path))
    except PermissionError:
        return "unreadable"
    except OSError:
        return "not found"
    mode = info.st_mode
    if stat.S_ISLNK(mode):
        return "symbolic link"
    if stat.S_ISDIR(mode):
        return "directory"
    if not stat.S_ISREG(mode):
        return "not a regular file"
    if not os.access(str(path), os.R_OK):
        return "unreadable"
    return ""


def _excluded(path, patterns) -> bool:
    if not patterns:
        return False
    import fnmatch

    text = str(path)
    for pattern in patterns:
        if fnmatch.fnmatch(text, pattern) or fnmatch.fnmatch(path.name, pattern):
            return True
    return False


def _refusal_line(refused) -> str:
    """One line, grouped by reason, in a fixed order."""
    counts = {}
    for item in refused:
        counts[item["reason"]] = counts.get(item["reason"], 0) + 1
    order = ["symbolic link", "not a regular file", "unreadable", "not found", "directory"]
    parts = []
    for reason in order + [key for key in sorted(counts) if key not in order]:
        count = counts.get(reason)
        if not count:
            continue
        label = reason if count == 1 or not reason.endswith("link") else reason + "s"
        parts.append(f"{count} {label}")
    return f"{len(refused)} file(s) not scanned: " + ", ".join(parts)


VERDICT_RANK = {"CLEAN": 0, "SUSPICIOUS": 1, "MALICIOUS": 2}


def combined_verdict(score: int, heuristic_verdict: str, sensitivity: str) -> str:
    """One verdict from the highest score either layer produced.

    The heuristics and the signature engine score on the same 0-100 scale, so
    the larger number decides and the same thresholds apply. Without this a
    known-bad hash came back CLEAN with a score of 90 beside it, and the exit
    code stayed 0, so a pipeline could not see a hash match at all.
    """
    from core.heuristic_scanner import THRESHOLDS

    malicious_at, suspicious_at = THRESHOLDS.get(sensitivity, THRESHOLDS["Normal"])
    if score >= malicious_at:
        by_score = "MALICIOUS"
    elif score >= suspicious_at:
        by_score = "SUSPICIOUS"
    else:
        by_score = "CLEAN"
    if VERDICT_RANK[by_score] >= VERDICT_RANK.get(heuristic_verdict, 0):
        return by_score
    return heuristic_verdict


def cmd_scan(args) -> int:
    from core.heuristic_scanner import HeuristicScanner
    from core.signature_engine import check_file, load_signatures

    settings = SettingsManager().settings
    sensitivity = settings.get("sensitivity", "Normal")
    from core.ml import engine as ml_engine

    ml_engine.configure(settings)
    signatures = load_signatures() if settings.get("use_signatures") else None
    try:
        from core import yara_engine
        yara_rules = settings.get("use_signatures", True) and yara_engine.available()
    except Exception:
        yara_engine = None
        yara_rules = False
    excludes = list(getattr(args, "exclude", None) or [])

    def candidates():
        """Yield (path to open, path as the user typed it).

        The second is what goes into the report, so a scan of `src/` on two
        machines produces the same array instead of two absolute paths that
        differ at the home directory.
        """
        for item in args.paths:
            path = Path(item).expanduser()
            if path.is_dir():
                root = str(item).rstrip("/") or item
                for found in _iter_files(path):
                    if not _excluded(found, excludes):
                        try:
                            display = f"{root}/{found.relative_to(path)}"
                        except ValueError:
                            display = str(found)
                        yield found, display
            elif path.exists() or os.path.lexists(str(path)):
                # Anything else that exists is handed to the scanner, which
                # refuses it. A FIFO or a link named on the command line is a
                # refusal to report, not a path that went missing.
                if not _excluded(path, excludes):
                    yield path, item
            else:
                print(f"Not found: {item}", file=sys.stderr)

    results = []
    refused = []
    scanned = 0
    skipped = 0
    model_hits = 0
    for path, display in candidates():
        if scanned >= args.limit:
            skipped += 1
            continue
        report = HeuristicScanner.scan_file(str(path), sensitivity)
        if "error" in report:
            reason = classify_refusal(path) or str(report.get("error", "")).strip() or "refused"
            refused.append({"path": display, "reason": reason})
            continue
        scanned += 1
        if (report.get("ml") or {}).get("score", 0.0) >= ml_engine.ATTENTION_SCORE:
            model_hits += 1
        signature = check_file(path, signatures) if signatures else {
            "findings": [], "score": 0, "kinds": {"hash": 0, "pattern": 0}}
        # Both layers feed one evidence list, so the weights and the per-family
        # caps apply to the whole picture instead of to whichever layer scored
        # higher. A hash is a fact and decides alone; a pattern is one more
        # string hit, weighed like the rest of them.
        signals = {name: list(details) for name, details in (report.get("signals") or {}).items()}
        for finding in signature.get("findings", []):
            if finding.startswith("Known malicious"):
                signals.setdefault("hash", []).append(finding)
            elif finding.startswith("Signature pattern matched"):
                signals.setdefault("signature_pattern", []).append(finding)
        score, categories, findings = HeuristicScanner.score_signals(signals)
        verdict = HeuristicScanner.verdict_for(score, categories, signals, sensitivity)
        # YARA rules are a curated statement about a family, not a weak
        # heuristic, so a match sets a floor. A rule the set marks as
        # suspicious, generic or hacktool can only lift the verdict to
        # SUSPICIOUS. Every message carries the rule name and its author,
        # which the DRL requires.
        if yara_rules:
            yara_hits = yara_engine.match_file(str(path))
            for hit in yara_hits:
                line = f"YARA rule {hit['rule']}"
                if hit["author"]:
                    line += f" by {hit['author']}"
                if hit["description"]:
                    line += f": {hit['description']}"
                findings = findings + [line]
                if hit["level"] == "MALICIOUS":
                    score = max(score, 90)
                    verdict = "MALICIOUS"
                elif VERDICT_RANK.get(verdict, 0) < 1:
                    score = max(score, 40)
                    verdict = "SUSPICIOUS"
        if verdict != "CLEAN":
            entry = {
                "path": str(path),
                "verdict": verdict,
                "score": score,
                "entropy": report.get("overall_entropy", 0),
                "sha256": report.get("sha256", "") or signature.get("sha256", ""),
                "findings": findings,
            }
            if report.get("sampled") or signature.get("sampled"):
                entry["sampled"] = True
            if report.get("ml"):
                entry["ml"] = report["ml"]
            results.append(entry)

    payload = {"scanned": scanned, "flagged": results, "skipped": refused}
    if skipped:
        payload["not_scanned_due_to_limit"] = skipped
    if ml_engine.is_enabled():
        # The model is context, so it never adds a file to "flagged". This line
        # is how a person finds out it had something to say at all.
        payload["model"] = {
            "enabled": True,
            "attention_score": ml_engine.ATTENTION_SCORE,
            "at_or_above": model_hits,
        }
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"Scanned {scanned} file(s), {len(results)} flagged.")
        if signatures is not None:
            from core import definitions

            print(definitions.summary_line())
        if skipped:
            print(f"Stopped at --limit {args.limit}; {skipped} more file(s) were not scanned.")
        for item in results:
            mark = " (sampled)" if item.get("sampled") else ""
            print(f"  [{item['score']:>3}] {item['verdict']:<10} {item['path']}{mark}")
        if ml_engine.is_enabled():
            reason = ml_engine.unavailable_reason()
            if reason:
                # "Scored 0 of N" here would read as a clean result from a model
                # that never ran.
                print(f"Model score: not available for this scan - {reason}.")
            else:
                print(
                    f"Model scored {model_hits} of {scanned} file(s) at or above "
                    f"{ml_engine.ATTENTION_SCORE:.2f}. The score is context: it never "
                    "flags or quarantines a file on its own."
                )
    # The refusal line goes to stderr on both paths: a scan is not a clean
    # result, and the exit code has to stay 0 so a pipeline keeps working.
    # Thousands of paths would be noise here; --json carries every one of them.
    if refused:
        print(_refusal_line(refused), file=sys.stderr)
    return 1 if any(item["verdict"] == "MALICIOUS" for item in results) else 0


def cmd_firewall(args) -> int:
    firewall = Firewall(Runner(dry_run=bool(getattr(args, "dry_run", False))))
    action = args.action or "status"

    if action == "status":
        state = firewall.state(refresh=True)
        lines = [
            f"backend : {state['backend']}",
            f"state   : {'on' if state['enabled'] else 'off'}",
            f"editable: {'yes' if state['can_edit'] else 'no (needs root)'}",
            f"detail  : {state.get('detail', '')}",
        ]
        if state.get("warning"):
            lines.append(f"note    : {state['warning']}")
        _emit(state, args.json, lines)
        return 0

    if action == "rules":
        state = firewall.state(refresh=True)
        rows = [
            (rule["id"], rule["action"], rule["direction"],
             rule.get("port", "") or "-", rule.get("protocol", ""),
             rule.get("address", "") or "-", rule.get("program", "") or "-")
            for rule in state.get("rules", [])
        ]
        if args.json:
            print(json.dumps(state.get("rules", []), indent=2))
        elif rows:
            _print_table(rows, ["ID", "ACTION", "DIR", "PORT", "PROTO", "ADDRESS", "PROGRAM"])
        else:
            print("No TBD rules.")
        return 0

    if action == "add":
        ok, message, commands = firewall.add_rule(
            action=args.rule_action, direction=args.direction,
            program=args.program or "", port=args.port or "",
            protocol=args.protocol or "tcp", address=args.address or "",
            label=args.label or "",
        )
        for command in commands:
            print(Runner.preview(command))
        print(("ok: " if ok else "failed: ") + message)
        return 0 if ok else 1

    if action == "delete":
        ok, message, commands = firewall.delete_rule(args.id)
        for command in commands:
            print(Runner.preview(command))
        print(("ok: " if ok else "failed: ") + message)
        return 0 if ok else 1

    if action in ("on", "off"):
        ok, message, commands = firewall.set_enabled(action == "on")
        for command in commands:
            print(Runner.preview(command))
        print(("ok: " if ok else "failed: ") + message)
        return 0 if ok else 1

    if action == "block":
        ok, message, commands = firewall.block_program(args.program)
        print(("ok: " if ok else "failed: ") + message)
        return 0 if ok else 1

    if action == "unblock":
        ok, message, commands = firewall.unblock_program(args.program)
        print(("ok: " if ok else "failed: ") + message)
        return 0 if ok else 1

    print("Unknown firewall action.", file=sys.stderr)
    return 2


def cmd_ban(args) -> int:
    firewall = Firewall()
    settings = SettingsManager().settings
    guard = BruteForceGuard(firewall, threshold=settings["brute_force"]["threshold"])
    if args.action == "unban":
        if not args.ip:
            print("Give an address to unban.", file=sys.stderr)
            return 2
        ok, message = guard.unban(args.ip)
        print(message)
        return 0 if ok else 1
    snapshot = guard.snapshot()
    if args.json:
        print(json.dumps(snapshot, indent=2))
        return 0
    print(f"source: {snapshot['source']['label']} ({snapshot['source']['kind']})")
    if not snapshot["bans"]:
        print("No address is banned.")
        return 0
    _print_table(
        [(item["ip"], item["count"], f"{item['remaining']}s") for item in snapshot["bans"]],
        ["ADDRESS", "FAILURES", "EXPIRES IN"],
    )
    return 0


def cmd_quarantine(args) -> int:
    if args.action == "restore":
        ok, message = QuarantineManager.restore_file(args.id)
        print(message)
        return 0 if ok else 1
    if args.action == "delete":
        ok, message = QuarantineManager.delete_quarantined_file(args.id)
        print(message)
        return 0 if ok else 1
    items = QuarantineManager.get_all_quarantined()
    if args.json:
        print(json.dumps(items, indent=2))
        return 0
    if not items:
        print("The vault is empty.")
        return 0
    _print_table(
        [(item["id"], item["filename"], item.get("threat_name", ""), item.get("timestamp", ""))
         for item in items],
        ["ID", "FILE", "DETECTION", "QUARANTINED"],
    )
    return 0


def _count_outcomes(outcomes: list) -> dict:
    counts = {}
    for item in outcomes:
        counts[item["status"]] = counts.get(item["status"], 0) + 1
    return counts


def _outcome_line(item: dict) -> str:
    line = f"  {item['status']:<8} {item['dir']}"
    if item.get("error"):
        line += f"  {item['error']}"
    return line


def cmd_canary(args) -> int:
    from core.ransomware_shield import RansomwareShield

    settings = SettingsManager().settings
    shield = RansomwareShield(
        enabled_locations=settings["canary_locations"],
        extra_dirs=settings.get("canary_extra_dirs", []),
    )

    if args.action == "clean":
        running = shield.running_shield_processes()
        if running:
            # A running monitor reads a vanished decoy as tampering: it alerts
            # and writes the decoy back. Removing files under it would raise a
            # false alarm and race the re-plant, so say what to do instead.
            who = ", ".join(f"{item['name']} (PID {item['pid']})" for item in running)
            payload = {"action": "clean", "canary": shield.CANARY_NAME, "ok": False,
                       "refused": True, "reason": "a shield is running",
                       "shields": running, "directories": [], "counts": {}}
            _emit(payload, args.json, [
                f"Refusing to clean: a shield is running ({who}).",
                "Stop it first, then run this again. The shield removes its own "
                "decoys when it stops.",
            ])
            return 2
        outcomes = shield.remove_canaries()
        counts = _count_outcomes(outcomes)
        ok = not counts.get("failed")
        lines = [f"Canary {shield.CANARY_NAME}"]
        lines += [_outcome_line(item) for item in outcomes]
        summary = (f"{counts.get('removed', 0)} removed, "
                   f"{counts.get('absent', 0)} absent")
        if counts.get("failed"):
            summary += f", {counts['failed']} could not be removed"
        lines.append(summary)
        if not ok:
            lines.append("A decoy is still on disk in the folders marked failed.")
        _emit({"action": "clean", "canary": shield.CANARY_NAME, "ok": ok,
               "directories": outcomes, "counts": counts}, args.json, lines)
        return 0 if ok else 1

    outcomes = shield.plant_canaries()
    counts = _count_outcomes(outcomes)
    lines = [f"Planted {counts.get('planted', 0)} canary file(s)."]
    lines += ["  " + item["path"] for item in outcomes
              if item["status"] == RansomwareShield.CANARY_PLANTED]
    lines += [f"  could not plant  {item['dir']}  {item['error']}" for item in outcomes
              if item["status"] == RansomwareShield.CANARY_FAILED]
    _emit({"action": "plant", "canary": shield.CANARY_NAME,
           "ok": not counts.get("failed"), "directories": outcomes,
           "counts": counts}, args.json, lines)
    return 0 if not counts.get("failed") else 1


def cmd_feed(args) -> int:
    feeds = Feeds()
    if args.action == "sync":
        ok, message, count = feeds.sync()
        print(message)
        return 0 if ok else 1
    status = feeds.status()
    print(json.dumps(status, indent=2) if args.json else
          f"cached entries: {status['count']}\nlast sync: {status['last_sync'] or 'never'}\n"
          f"cache: {status['path']}")
    return 0


def _vpn_client(args):
    """A VPN client, or one that only prints what it would run."""
    from core.killswitch import KillSwitch
    from core.vpn import VPNClient

    settings = SettingsManager().settings
    if getattr(args, "dry_run", False):
        from core.firewall import Runner

        return VPNClient(settings, killswitch=KillSwitch(runner=Runner(dry_run=True)))
    return VPNClient(settings)


def _vpn_lines(snapshot: dict) -> list:
    lines = []
    for kind in ("wireguard", "openvpn"):
        info = (snapshot.get("backends") or {}).get(kind) or {}
        if info and not info.get("supported"):
            lines.append(f"{kind}: unavailable. {info.get('reason', '')}".rstrip())
    if not snapshot.get("tunnels"):
        lines.append("No tunnel profile has been imported yet. "
                     "`tbd vpn import FILE` takes a WireGuard .conf or an OpenVPN .ovpn.")
    for tunnel in snapshot.get("tunnels", []):
        state = "up" if tunnel.get("active") else "down"
        peers = ""
        if tunnel.get("peers_available"):
            peers = f", {len(tunnel.get('peers') or [])} peer(s)"
        note = tunnel.get("error") or ""
        line = f"{tunnel.get('kind', '?'):<9} {tunnel.get('name', '?'):<16} {state}{peers}"
        if note:
            line += "  " + note
        lines.append(line)
    killswitch = snapshot.get("killswitch") or {}
    if killswitch.get("available"):
        state = "armed" if killswitch.get("armed") else "off"
        if killswitch.get("armed") and killswitch.get("interface"):
            state += " on " + killswitch["interface"]
        if killswitch.get("armed") and not killswitch.get("verified"):
            state += " (not verified)"
        lines.append("kill switch: " + state)
    else:
        lines.append("kill switch: not available on this host")
    for item in snapshot.get("dns", []):
        lines.append(f"dns        : {item['server']} via {item['tunnel']}")
    return lines


def cmd_vpn(args) -> int:
    """Connect, disconnect, import, and arm the kill switch."""
    action = getattr(args, "action", None) or "list"
    name = (getattr(args, "name", "") or "").strip()
    client = _vpn_client(args)

    if action == "up":
        if not name:
            print("Give the tunnel name: tbd vpn up wg0", file=sys.stderr)
            return 2
        ok, message = client.up(name, server=(getattr(args, "server", "") or "").strip())
        print(message)
        return 0 if ok else 1

    if action == "down":
        if not name:
            print("Give the tunnel name: tbd vpn down wg0", file=sys.stderr)
            return 2
        ok, message = client.down(name)
        print(message)
        return 0 if ok else 1

    if action == "servers":
        if not name:
            print("Give the tunnel name: tbd vpn servers wg0", file=sys.stderr)
            return 2
        ok, message, rows = client.servers(name)
        if not ok:
            print(message, file=sys.stderr)
            return 1
        if not rows:
            print("That profile lists no server address, so there is nothing to choose.")
            return 1
        for row in rows:
            suffix = ("  " + row["proto"]) if row.get("proto") else ""
            print("  " + row["label"] + suffix)
        return 0

    if action == "switch":
        if not name:
            print("Give the tunnel name: tbd vpn switch wg0", file=sys.stderr)
            return 2
        ok, message = client.switch(name, to=(getattr(args, "server", "") or "").strip())
        print(message)
        return 0 if ok else 1

    if action == "ip":
        ok, message = client.public_ip()
        print(message)
        return 0 if ok else 1

    if action == "import":
        if not name:
            print("Give the profile to import: tbd vpn import ~/Downloads/office.ovpn",
                  file=sys.stderr)
            return 2
        ok, message, imported = client.import_config(
            name, kind=getattr(args, "kind", "auto"),
            overwrite=bool(getattr(args, "force", False)))
        print(message)
        if ok and imported:
            print(f"Connect it with `tbd vpn up {imported}`.")
        return 0 if ok else 1

    if action == "remove":
        if not name:
            print("Give the tunnel name: tbd vpn remove wg0 --yes", file=sys.stderr)
            return 2
        if not getattr(args, "yes", False):
            print("This deletes the imported profile. Add --yes to confirm.", file=sys.stderr)
            return 2
        ok, message = client.remove(name)
        print(message)
        return 0 if ok else 1

    if action == "credentials":
        import getpass

        if not name:
            print("Give the tunnel name: tbd vpn credentials office --user alice",
                  file=sys.stderr)
            return 2
        username = (getattr(args, "user", "") or "").strip()
        if not username:
            print("Give the username with --user.", file=sys.stderr)
            return 2
        password = getpass.getpass("OpenVPN password: ")
        if not password:
            print("No password given.", file=sys.stderr)
            return 1
        ok, message = client.credentials(name, username, password)
        print(message)
        return 0 if ok else 1

    if action == "killswitch":
        mode = name.lower() or "status"
        if mode == "on":
            ok, message = client.killswitch_set(
                True, tunnel=(getattr(args, "tunnel", "") or "").strip())
            print(message)
            return 0 if ok else 1
        if mode == "off":
            ok, message = client.killswitch_set(False)
            print(message)
            return 0 if ok else 1
        if mode not in ("status", ""):
            print("Use `tbd vpn killswitch on`, `off` or `status`.", file=sys.stderr)
            return 2
        state = client.killswitch.status()
        if getattr(args, "json", False):
            print(json.dumps(state, indent=2))
            return 0
        if not state["available"]:
            print("No firewall backend on this host can hold a kill switch.")
            return 1
        print("kill switch: " + ("armed" if state["armed"] else "off")
              + (" on " + state["interface"] if state["interface"] else ""))
        print("backend    : " + state["backend"])
        print("confirmed  : " + ("yes" if state["verified"] else "no"))
        print(state["detail"])
        return 0

    snapshot = client.snapshot()
    if getattr(args, "json", False):
        print(json.dumps(snapshot, indent=2))
        return 0
    protection = snapshot.get("protection") or {}
    if protection.get("tunnel") and not protection.get("armed"):
        print("  " + str(protection["tunnel"]) + " is up and the kill switch is off: if the "
              "tunnel drops, traffic goes out unprotected.")
    for line in _vpn_lines(snapshot):
        print(line)
    if not snapshot["supported"] and not snapshot["tunnels"]:
        return 1
    return 0


def cmd_panel(args) -> int:
    from core.panel import Panel

    settings = SettingsManager().settings
    panel_settings = settings["panel"]
    panel = Panel(port=panel_settings.get("port", 8787),
                  token=panel_settings.get("token", ""))
    if args.action == "token":
        print(panel.rotate_token())
        return 0
    if args.action == "start":
        if not is_root():
            print("Note: starting the panel does not need root, but binding a port "
                  "below 1024 does.", file=sys.stderr)
        ok, message, url = panel.start()
        print(f"{message}: {url}")
        try:
            while True:
                time.sleep(1.0)
        except KeyboardInterrupt:
            panel.stop()
        return 0 if ok else 1
    print(f"panel port: {panel_settings.get('port', 8787)}")
    print(f"token set : {'yes' if panel_settings.get('token') else 'no'}")
    return 0


def _mobile_app(settings: dict, host=None, guard=None, events=None,
                settings_manager=None, on_event=None, apply_runtime=None):
    """Build the phone app around whatever is already watching this host.

    When `tbd run` owns the shields they are passed in, so the phone shows the
    same numbers the console prints and can act on the same objects. On its own
    the app still reads live host state, and says plainly that the shields are
    not running.
    """
    from core.feeds import Feeds
    from core.mobile import MobileApp
    from core.mobile_actions import HostActions
    from core.wireguard import WireGuard

    mobile_settings = settings.get("mobile") or {}
    live_host = host if host is not None else EngineHost(settings)
    firewall = Firewall()
    live_guard = guard
    if live_guard is None:
        live_guard = BruteForceGuard(
            firewall,
            threshold=settings["brute_force"]["threshold"],
            window_minutes=settings["brute_force"]["window_minutes"],
            ban_minutes=settings["brute_force"]["ban_minutes"],
            enabled=bool(settings["brute_force"].get("enabled", True)),
        )
    manager = settings_manager or SettingsManager()

    from core.vpn import VPNClient

    vpn = VPNClient(settings)

    def state():
        shown = events() if callable(events) else events
        return build_state(live_host, firewall, live_guard, events=shown, vpn=vpn)

    actions = HostActions(
        firewall=firewall,
        guard=live_guard,
        settings_manager=manager,
        host=live_host,
        feeds=Feeds(),
        wireguard=WireGuard(),
        vpn=vpn,
        log_provider=events if callable(events) else None,
        on_event=on_event,
        apply_runtime=apply_runtime,
    )
    return MobileApp(
        state_provider=state,
        port=int(mobile_settings.get("port") or 8788),
        settings=settings,
        actions=actions,
        remote_enabled=bool(mobile_settings.get("remote_enabled")),
        tls_cert=mobile_settings.get("tls_cert", ""),
        tls_key=mobile_settings.get("tls_key", ""),
        on_event=on_event,
    )


def cmd_mobile(args) -> int:
    """The installable app for a phone, and the phones allowed to use it."""
    from core.mobile import PAIRING_TTL

    settings_manager = SettingsManager()
    settings = settings_manager.settings
    mobile_settings = settings.get("mobile") or {}
    action = getattr(args, "action", None) or "status"

    def console_event(category: str, message: str):
        print(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] [{category}] {message}", flush=True)

    app = _mobile_app(settings, settings_manager=settings_manager, on_event=console_event)

    if action == "pair":
        code = app.create_pairing_code()
        print(f"Pairing code: {code}")
        print(f"Open {app.url()} on the phone within {PAIRING_TTL // 60} minutes and type it.")
        print("The code works once. `tbd mobile devices` lists paired phones and "
              "`tbd mobile revoke ID` removes one.")
        return 0

    if action == "devices":
        devices = app.devices.list()
        if getattr(args, "json", False):
            print(json.dumps({"devices": devices}, indent=2))
            return 0
        if not devices:
            print("No phone is paired. Run `tbd mobile pair`.")
            return 0
        _print_table([[item["id"], item["label"], item["created"]] for item in devices],
                     ["id", "label", "paired"])
        return 0

    if action == "revoke":
        device_id = (getattr(args, "device", "") or "").strip()
        if not device_id:
            print("Give the id from `tbd mobile devices`.", file=sys.stderr)
            return 2
        ok = app.devices.revoke(device_id)
        print("Revoked." if ok else "No paired phone with that id.")
        return 0 if ok else 1

    if action == "start":
        if getattr(args, "remote", False):
            app.remote_enabled = True
            print("Remote access is on for this run only. Set mobile.remote_enabled "
                  "in settings to keep it.", file=sys.stderr)
        ok, message, url = app.start()
        if not ok:
            print(message, file=sys.stderr)
            return 1
        print(f"{message}: {url}")
        if app.remote_enabled:
            print("Tunnel requests are served only over https and only for a paired phone.")
        else:
            print("Local network only. Pair a phone here first; remote access is a "
                  "separate switch.")
        print("Ctrl-C to stop.")
        try:
            while True:
                time.sleep(1.0)
        except KeyboardInterrupt:
            app.stop()
        return 0

    payload = {
        "enabled": bool(mobile_settings.get("enabled")),
        "port": int(mobile_settings.get("port") or 8788),
        "url": app.url(),
        "scheme": app.scheme(),
        "remote": bool(app.remote_enabled),
        "paired_devices": app.devices.count(),
        "pairing_pending": app.pairing.pending(),
    }
    lines = [
        f"mobile app : {'enabled' if payload['enabled'] else 'off'} "
        f"(starts with `tbd run`)",
        f"address    : {payload['url']}",
        f"remote     : {'on' if payload['remote'] else 'off'}",
        f"phones     : {payload['paired_devices']} paired",
        f"pairing    : {'a code is waiting' if payload['pairing_pending'] else 'no code issued'}",
    ]
    _emit(payload, getattr(args, "json", False), lines)
    return 0


def cmd_service(args) -> int:
    script = Path(__file__).resolve().parent.parent / "TBD.py"
    print(SYSTEMD_UNIT.format(python=sys.executable, script=script))
    return 0


def cmd_doctor(args) -> int:
    """Check the things that decide whether TBD can protect this host at all.

    A wrong answer here is the difference between "running" and "protecting",
    so every check reports what it saw, not just pass or fail.
    """
    import shutil
    import socket

    from core.diagnostics import summary

    settings = _settings(args)
    payload = summary(settings)
    checks = payload["checks"]

    bundle_path = ""
    if getattr(args, "bundle", ""):
        from core import diagnostics

        bundle_path = diagnostics.build(args.bundle, log_path=getattr(args, "log", ""))

    failures = [item for item in checks if item["status"] == "fail"]
    payload = {
        "ok": not failures,
        "version": __version__,
        "checks": checks,
    }
    lines = [f"TBD {__version__} doctor", ""]
    for item in checks:
        lines.append(f"  {item['status'].upper():5} {item['check']:<14} {item['detail']}")
    lines.append("")
    if bundle_path:
        lines.append("")
        lines.append(f"Support bundle written to {bundle_path}")
        lines.append("Secrets are replaced with [removed]; it is safe to send.")
    if failures:
        lines.append(f"{len(failures)} blocking problem(s). Fix those before "
                     f"trusting this host to TBD.")
    else:
        lines.append("Nothing blocking. Warnings above are limits, not faults.")
    _emit(payload, args.json, lines)
    return 1 if failures else 0


def _bundle_source(args) -> bytes:
    import urllib.request

    if getattr(args, "url", ""):
        request = urllib.request.Request(args.url, headers={
            "User-Agent": "TBD/" + __version__,
            "Accept": "application/octet-stream",
        })
        with urllib.request.urlopen(request, timeout=60) as response:
            return response.read()
    if getattr(args, "source", ""):
        return Path(args.source).read_bytes()
    from core import definitions

    # Nobody should have to know a URL to receive definitions: a stock install
    # looks at the rolling bundle the daily workflow publishes.
    if not definitions.DEFAULT_BUNDLE_URL:
        raise ValueError("Give a bundle path, or --url for one on the network.")
    request = urllib.request.Request(definitions.DEFAULT_BUNDLE_URL, headers={
        "User-Agent": "TBD/" + __version__,
        "Accept": "application/octet-stream",
    })
    with urllib.request.urlopen(request, timeout=60) as response:
        return response.read()


def cmd_update(args) -> int:
    from core import definitions

    action = args.action or "status"
    if action == "status":
        state = definitions.status()
        lines = [
            f"installed : {'yes' if state['installed'] else 'no'}",
            f"version   : {state.get('version') or '-'}",
            f"built     : {state.get('built_at') or '-'}",
            f"key pinned: {'yes' if state.get('key_pinned') else 'no'}",
            f"previous  : {'available' if state.get('previous') else 'none'}",
        ]
        # What scans actually match against right now, which is not always the
        # same as what is installed: an offline machine keeps an older bundle
        # and must be able to see that it is older.
        described = definitions.describe()
        if described["source"] == "seed":
            lines.append("in use    : built-in seed set, nothing downloaded yet")
        else:
            age = described.get("age_days", -1)
            age_text = "built just now" if age == 0 else f"{age} day(s) old"
            lines.append(f"in use    : bundle {described.get('version') or '?'}, {age_text}")
        if state["counts"]:
            lines.append("counts    : " + ", ".join(
                f"{name}={value}" for name, value in state["counts"].items()))
        _emit(state, args.json, lines)
        return 0

    if action == "rollback":
        try:
            result = definitions.rollback()
        except definitions.BundleError as exc:
            print(f"Refused: {exc}", file=sys.stderr)
            return 1
        _emit(result, args.json, [f"Rolled back to {result['rolled_back_to']}."])
        return 0

    try:
        raw = _bundle_source(args)
    except Exception as exc:
        print(f"Could not read the bundle: {exc}", file=sys.stderr)
        return 2

    if action == "check":
        try:
            bundle = definitions.read_bundle(raw)
        except definitions.BundleError as exc:
            print(f"Refused: {exc}", file=sys.stderr)
            return 1
        counts = definitions.counts_from(bundle["files"])
        payload = {
            "verified": True,
            "version": bundle["manifest"].get("version", ""),
            "built_at": bundle["manifest"].get("built_at", ""),
            "counts": counts,
            "current": definitions.current_counts(),
        }
        lines = [
            "signature: verified",
            f"version  : {payload['version'] or '-'}",
            "counts   : " + ", ".join(f"{k}={v}" for k, v in counts.items()),
        ]
        if payload["current"]:
            lines.append("current  : " + ", ".join(
                f"{k}={v}" for k, v in payload["current"].items()))
        _emit(payload, args.json, lines)
        return 0

    if action == "apply":
        try:
            result = definitions.install(raw, force=bool(getattr(args, "force", False)))
        except definitions.BundleError as exc:
            print(f"Refused: {exc}", file=sys.stderr)
            return 1
        lines = [
            f"installed {result['version'] or result['installed']}",
            "counts   : " + ", ".join(f"{k}={v}" for k, v in result["counts"].items()),
        ]
        _emit(result, args.json, lines)
        return 0

    print(f"Unknown update action: {action}", file=sys.stderr)
    return 2


def cmd_bench(args) -> int:
    from core import bench

    metrics = bench.run(seconds=getattr(args, "seconds", 5),
                        megabytes=getattr(args, "megabytes", 8))
    limits = bench.THRESHOLDS
    lines = [
        f"TBD {__version__} bench on {metrics['cpu_count']} core(s)",
        f"  RSS        {metrics['rss_mb']:8.1f} MB   (limit {limits['rss_mb']:.0f})",
        f"  idle CPU   {metrics['idle_cpu_pct']:8.2f} %    (limit {limits['idle_cpu_pct']})",
        f"  scan       {metrics['scan_mb_s']:8.1f} MB/s (floor {limits['scan_mb_s']:.0f})",
        f"  one file   {metrics['inspect_ms']:8.1f} ms",
    ]
    if metrics["failures"]:
        lines.append("")
        lines.append("FAIL")
        lines.extend("  " + item for item in metrics["failures"])
    elif getattr(args, "gate", False):
        lines.append("")
        lines.append("PASS: every threshold held.")
    _emit(metrics, getattr(args, "json", False), lines)
    if getattr(args, "gate", False) and not metrics["ok"]:
        return 1
    return 0


# -------------------------------------------------------------------- entry ---

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tbd",
        description="TBD offline endpoint defense. Headless commands for servers.",
    )
    parser.add_argument("--version", action="version", version="TBD " + __version__)
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument("--lightweight", action="store_true",
                        help="slower polling, for small instances")
    sub = parser.add_subparsers(dest="command")

    status = sub.add_parser("status", help="show what is running")
    status.add_argument("--json", action="store_true")
    status.add_argument("--lightweight", action="store_true")
    status.set_defaults(func=cmd_status)

    run = sub.add_parser("run", help="protect this host until stopped")
    run.add_argument("--log", help="append events to this file")
    run.add_argument("--autokill", action="store_true",
                     help="quarantine a confirmed hit instead of only reporting it")
    run.add_argument("--no-autokill", action="store_true",
                     help="kept for compatibility; detection only is already the default")
    run.add_argument("--lightweight", action="store_true")
    run.add_argument("--log-max-bytes", dest="log_max_bytes", type=int, default=5000000,
                     help="rotate the log at this size (default 5 MB, 3 kept)")
    run.set_defaults(func=cmd_run)

    scan = sub.add_parser("scan", help="static analysis of files or folders")
    scan.add_argument("paths", nargs="+")
    scan.add_argument("--json", action="store_true")
    scan.add_argument("--limit", type=int, default=500)
    scan.add_argument("--exclude", action="append", default=[],
                      metavar="GLOB",
                      help="skip paths matching this glob (repeatable)")
    scan.set_defaults(func=cmd_scan)

    firewall = sub.add_parser("firewall", help="firewall rules owned by TBD")
    firewall.add_argument("action", nargs="?",
                          choices=["status", "rules", "add", "delete", "on", "off",
                                   "block", "unblock"])
    firewall.add_argument("--action", dest="rule_action", default="block",
                          choices=["block", "allow"])
    firewall.add_argument("--direction", default="out", choices=["in", "out"])
    firewall.add_argument("--program", default="")
    firewall.add_argument("--port", default="")
    firewall.add_argument("--protocol", default="tcp", choices=["tcp", "udp", "any"])
    firewall.add_argument("--address", default="")
    firewall.add_argument("--label", default="")
    firewall.add_argument("--id", default="")
    firewall.add_argument("--dry-run", action="store_true",
                          help="print the command without running it")
    firewall.add_argument("--json", action="store_true")
    firewall.set_defaults(func=cmd_firewall)

    ban = sub.add_parser("ban", help="brute-force bans")
    ban.add_argument("action", nargs="?", default="list", choices=["list", "unban"])
    ban.add_argument("ip", nargs="?", default="")
    ban.add_argument("--json", action="store_true")
    ban.set_defaults(func=cmd_ban)

    quarantine = sub.add_parser("quarantine", help="the quarantine vault")
    quarantine.add_argument("action", nargs="?", default="list",
                            choices=["list", "restore", "delete"])
    quarantine.add_argument("id", nargs="?", default="")
    quarantine.add_argument("--json", action="store_true")
    quarantine.set_defaults(func=cmd_quarantine)

    canary = sub.add_parser("canary", help="plant or remove decoy files")
    canary.add_argument("action", nargs="?", default="plant", choices=["plant", "clean"])
    canary.add_argument("--json", action="store_true")
    canary.set_defaults(func=cmd_canary)

    feed = sub.add_parser("feed", help="blocklist cache")
    feed.add_argument("action", nargs="?", default="status", choices=["status", "sync"])
    feed.add_argument("--json", action="store_true")
    feed.set_defaults(func=cmd_feed)

    vpn = sub.add_parser("vpn", help="tunnels you imported, and the kill switch")
    vpn.add_argument("action", nargs="?", default="list",
                     choices=["list", "status", "up", "down", "import", "remove",
                              "killswitch", "credentials", "servers", "switch", "ip"])
    vpn.add_argument("name", nargs="?", default="",
                     help="tunnel name; a file path for import; on, off or status "
                          "for killswitch")
    vpn.add_argument("--kind", default="auto", choices=["auto", "wireguard", "openvpn"],
                     help="what the imported file is (default: read it)")
    vpn.add_argument("--server", default="",
                     help="which of the servers the profile lists to use")
    vpn.add_argument("--tunnel", default="",
                     help="which running tunnel the kill switch allows")
    vpn.add_argument("--user", default="", help="username for an OpenVPN profile")
    vpn.add_argument("--force", action="store_true",
                     help="replace a profile that was already imported")
    vpn.add_argument("--yes", action="store_true",
                     help="confirm deleting an imported profile")
    vpn.add_argument("--dry-run", action="store_true",
                     help="print the firewall commands without running them")
    vpn.add_argument("--json", action="store_true")
    vpn.set_defaults(func=cmd_vpn)

    panel = sub.add_parser("panel", help="local web panel")
    panel.add_argument("action", nargs="?", default="status",
                       choices=["status", "start", "token"])
    panel.set_defaults(func=cmd_panel)

    mobile_parser = sub.add_parser("mobile", help="installable app for a phone")
    mobile_parser.add_argument("action", nargs="?", default="status",
                               choices=["status", "start", "pair", "devices", "revoke"])
    mobile_parser.add_argument("device", nargs="?", default="",
                               help="device id, for revoke")
    mobile_parser.add_argument("--remote", action="store_true",
                               help="serve tunnel requests for this run only")
    mobile_parser.add_argument("--json", action="store_true")
    mobile_parser.set_defaults(func=cmd_mobile)

    update = sub.add_parser("update", help="signed definition bundles")
    update.add_argument("action", nargs="?", default="status",
                        choices=["status", "check", "apply", "rollback"])
    update.add_argument("source", nargs="?", default="",
                        help="path to a bundle file")
    update.add_argument("--url", default="", help="download the bundle from here")
    update.add_argument("--force", action="store_true",
                        help="install even if the bundle looks like a bad build")
    update.add_argument("--json", action="store_true")
    update.set_defaults(func=cmd_update)

    bench = sub.add_parser("bench", help="measure idle cost and scan speed")
    bench.add_argument("--seconds", type=float, default=5.0,
                       help="how long to watch idle CPU (default 5)")
    bench.add_argument("--megabytes", type=int, default=8,
                       help="size of the scan sample (default 8)")
    bench.add_argument("--gate", action="store_true",
                       help="exit 1 when a threshold is missed")
    bench.add_argument("--json", action="store_true")
    bench.set_defaults(func=cmd_bench)

    doctor = sub.add_parser("doctor", help="check this host before trusting it")
    doctor.add_argument("--json", action="store_true")
    doctor.add_argument("--bundle", default="", metavar="PATH",
                        help="also write a redacted support bundle here")
    doctor.add_argument("--log", default="", help="include the tail of this log file")
    doctor.add_argument("--lightweight", action="store_true")
    doctor.set_defaults(func=cmd_doctor)

    service = sub.add_parser("service", help="systemd unit for this host")
    service.add_argument("action", nargs="?", default="print", choices=["print"])
    service.set_defaults(func=cmd_service)
    return parser


def main(argv: list = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        return 0
    return int(args.func(args) or 0)


if __name__ == "__main__":
    sys.exit(main())
