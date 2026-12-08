"""Run a real feed sync and print what came back, without printing the key.

Used by the feeds workflow so the abuse.ch parsers are exercised against the
live APIs on every scheduled run. Counts and per-source outcomes only.
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.feeds import Feeds  # noqa: E402


def main() -> int:
    feeds = Feeds()
    if not feeds._auth_key():
        print("No TBD_ABUSE_KEY in the environment; skipping the live sync.")
        return 0
    ok, message, count = feeds.sync()
    status = feeds.status()
    print(f"ok: {ok}")
    print(f"entries: {count}")
    print(f"sources: {', '.join(status['sources']) or '-'}")
    for failure in status["failures"]:
        print(f"failed: {failure['url']}: {failure['error']}")
    print(json.dumps({"ok": ok, "entries": count}, indent=2))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
