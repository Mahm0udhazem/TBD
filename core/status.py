"""One description of the host state, shared by the CLI, the web panel and the
desktop bridge. Keeping it in one place is what stops the three views from
disagreeing about how many threats were blocked.
"""

import socket
import time

from core.version import __version__


def _uptime(seconds: int) -> str:
    if seconds <= 0:
        return "0m"
    days, rest = divmod(int(seconds), 86400)
    hours, rest = divmod(rest, 3600)
    minutes = rest // 60
    parts = []
    if days:
        parts.append(f"{days}d")
    if hours or days:
        parts.append(f"{hours}h")
    parts.append(f"{minutes}m")
    return " ".join(parts)


def build_state(host=None, firewall=None, guard=None, events=None,
                quarantine: int = None, vpn=None) -> dict:
    shields = host.status() if host else {}
    running = sum(1 for value in shields.values() if value)
    threats = getattr(host, "threats", 0) if host else 0
    canaries = host.canary_count() if host else 0
    if quarantine is None:
        quarantine = host.quarantine_count() if host else 0
    state = {
        "version": __version__,
        "hostname": socket.gethostname(),
        "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
        "uptime": _uptime(host.uptime_seconds() if host else 0),
        "privileges": "administrator" if _is_root() else "standard user",
        "threats": threats,
        "canaries": canaries,
        "quarantine": quarantine,
        "shields": shields,
        "shields_running": f"{running}/{len(shields)}" if shields else "0/0",
        "status_text": "Threat detected" if threats else (
            ("Protected" if _acts_on_hits(host) else "Watching (detection only)")
            if running else "Protection paused"
        ),
        "events": list(events or [])[:15],
    }
    if firewall is not None:
        try:
            summary = firewall.state()
            state["firewall"] = {
                "backend": summary.get("backend", ""),
                "enabled": summary.get("enabled", False),
                "rules": summary.get("rules", []),
                "can_edit": summary.get("can_edit", False),
                "detail": summary.get("detail", ""),
            }
        except Exception:
            state["firewall"] = {}
    if vpn is not None:
        try:
            state["vpn"] = vpn.snapshot()
        except Exception as exc:
            state["vpn"] = {"supported": False, "tunnels": [], "killswitch": {},
                            "reason": "tunnel state could not be read: "
                                      + type(exc).__name__}
    if guard is not None:
        try:
            state["bans"] = guard.snapshot().get("bans", [])
        except Exception:
            state["bans"] = []
    return state


def _acts_on_hits(host) -> bool:
    """Whether a confirmed hit is actually handled, not only reported."""
    config = getattr(host, "config", None) or {}
    try:
        return bool(config.get("auto_kill", False))
    except Exception:
        return False


def _is_root() -> bool:
    try:
        from core.firewall import is_root

        return is_root()
    except Exception:
        return False
