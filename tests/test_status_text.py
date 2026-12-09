"""The status line has to match what the program actually does to a hit."""

from core.status import build_state


class _Host:
    def __init__(self, auto_kill=False, threats=0, shields=None):
        self.config = {"auto_kill": auto_kill}
        self.threats = threats
        self._shields = shields if shields is not None else {"live": True}

    def status(self):
        return dict(self._shields)

    def canary_count(self):
        return 1

    def quarantine_count(self):
        return 0

    def uptime_seconds(self):
        return 60


def test_a_default_install_does_not_claim_it_handled_anything():
    # Detection only: the file is reported and left where it is.
    assert build_state(_Host())["status_text"] == "Watching (detection only)"


def test_it_says_protected_only_when_it_acts_on_a_hit():
    assert build_state(_Host(auto_kill=True))["status_text"] == "Protected"


def test_a_threat_still_outranks_the_wording():
    assert build_state(_Host(threats=2))["status_text"] == "Threat detected"


def test_every_shield_off_is_paused_not_watching():
    assert build_state(_Host(shields={"live": False}))["status_text"] == "Protection paused"
