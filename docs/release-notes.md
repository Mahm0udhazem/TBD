A fresh install is protected before anyone opens Settings, and the first screen
now says what is on.

Everything protective that cannot hurt normal use is on from the first launch:
the rule engine with its bundled signature set, the real-time guard over
Desktop, Documents, Downloads and Pictures, canary files in those folders,
brute-force protection, feed sync, and the static model score. Downloads being
watched is what scans a new download as it lands.

Five things stay off, and the reason for each sits next to the switch in the
settings file:

- `auto_kill` never ends a process. One false positive would kill real work.
- `per_process_firewall` is off by default now. When the network sentinel saw a
  script host opening a connection on a non-standard port, TBD could write a
  firewall rule for that executable. On a legitimate updater that silently cuts
  an app off the network, which is not something a heuristic should do unasked.
  The alert still fires, and the block is one switch away.
- The VPN kill switch stays off, because with no profile armed it would cut all
  traffic.
- The public IP check stays off, because it asks a server what your address is.
  Turn it on if you want that.
- The phone app, the web panel and the Telegram bot stay off, because they need
  credentials or open a port.

Quarantine did not change: only a hash match or a named family rule may
quarantine a file. Nothing is killed, quarantined or cut off the network on a
guess.

The static model score is new. It adds one line to the evidence list, for
example "Model score 0.83 of 1.00 from the EMBER-2018 PE classifier (context
only: it cannot change the verdict and cannot quarantine)". It is context, in
the same list as the rule evidence, and it cannot raise a verdict by itself.

What it is: a tree model over 2381 static PE features, produced by our own
feature extractor, trained on 90,000 labelled vectors sampled from 120 of the
400 EMBER 2018 training shards, which are MIT licensed. On the EMBER test split
it scores 0.99146 ROC AUC, 89.8% recall at a 1% false-positive rate and 70.0% at
0.1%. On our own corpus of 821 known malware PE and 938 benign PE, at the
threshold that held 1% false positives on the EMBER split, it caught 59.0% of
the malware and none of the benign files. The rule engine alone catches 54.1% of
the same files at its malicious cut-off; the two together reach 74.8%.

Limits, plainly: it was trained on 2017-2018 samples, it only looks at PE files,
and it says nothing useful about malware it has never effectively seen. A low
score is not a clean bill of health. It needs the optional numpy and LIEF
packages; without them the line simply does not appear and the scan is
unchanged. It costs about 15 ms per PE file in the middle of the distribution
and about 105 ms on multi-megabyte binaries, and nothing at all when it is off.

Version string: 2.3.0 was tagged while `core/version.py` still said 2.2.1, so
that build reported the old number in About and in `tbd --version`, and the
release workflow refused to attach installers to it. That is fixed here. This
build reports 2.3.1, and the workflow's tag-versus-version check passes, which
is why this release has installers on it.
