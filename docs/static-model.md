# Static model score

An optional extra number on a scan, off by default.

When it is on, the scanner extracts static PE features, runs a small tree model
over them, and adds one line to the evidence list:

```
Model score 0.83 of 1.00 from the EMBER-2018 PE classifier (context only: it cannot change the verdict and cannot quarantine)
```

That is all it does. The score is context. It carries zero weight in the risk
score, it cannot raise a verdict, and it can never quarantine a file. Only a
hash match or a named family rule does that, exactly as before.

## Turning it on

Settings, Detection, "Static model score": the switch carries the sentence
above and the measured numbers next to it. Off on a new install, because it has
never run against a real machine's files. The same switch is `use_ml_model` in
the settings file. It needs optional
dependencies that a base install does not carry:

```
pip install numpy
```

LIEF is used when it is installed and skipped when it is not; on the files
measured below both paths produced the same score. Without numpy the scan is
unchanged: no model line, no error in the results, and
`core.ml.engine.unavailable_reason()` says why.

## What the model is

A LightGBM tree ensemble, exported to plain JSON trees so scoring needs no
LightGBM at run time. Trained on 90,000 labelled PE feature vectors sampled
from 120 of the 400 EMBER 2018 training shards (2017-2018 samples), using the
2381-dimension EMBER v2 static layout: byte histogram, byte/entropy histogram,
strings, general file info, header, sections, imports, exports, data
directories. The extractor in `core/ml/pefeatures.py` is ours; it implements
that published layout and contains no EMBER code.

## What the number does and does not mean

Measured 2026-12-09:

- EMBER test split, disjoint from training (80,016 rows, 40,131 benign): ROC AUC
  0.99146, recall 89.8% at a false-positive rate of 1%, 70.0% at 0.1%.
- This project's own corpus: 821 known malware PE and 938 benign PE. At the
  threshold that held 1% false positives on the EMBER test split, 59.0% of the
  malware scored at or above it and none of the benign files did.
- The rule engine alone catches 54.1% of the same 821 at its MALICIOUS cut-off.
  The two together reach 74.8% at that threshold.

Read that as: on known families, in this corpus, the model agrees with about
three in five samples, and adds files the rules miss, mostly older banking
trojans and one family of document droppers.

## Real files, first run

Measured 9 Dec 2026 on 304 real Windows PE files that were not in any training
set: everything inside this project's own portable Windows build, which is its
executable, the Qt libraries it loads, the Python extension modules and the
Windows API-set DLLs. All 304 scored; none was unreadable.

- mean 0.128, median 0.093, highest 0.668.
- none at or above the 0.91 attention threshold; five at or above 0.50, the
  highest being two Qt input-method plugins and TBD's own executable.
- 29 ms per file on this machine, single-threaded.

That is one vendor's build artifacts rather than a sample of what is on a
user's machine, and it is the first time the shipped model has been run against
real files at all. It says the threshold does not fire on ordinary signed
Windows software; it says nothing yet about a broad cross-section of a real
disk.

It is not protection against novel malware. It was trained on 2017-2018
samples, it looks only at PE files, and it says nothing useful about anything
it has not effectively seen. A score of 0.2 is not a clean bill of health and a
score of 0.9 is not proof: it is one more piece of context next to the rules,
which is exactly how it is displayed.

## There is no training script in this repository

The model file, `core/ml/model.json.gz`, is 220 trees over the 2381-dimension
EMBER v2 layout. It was trained outside this repository and only the result was
committed: `git log --all -- '*train*'` finds nothing, and no commit ever added
a trainer. That has two consequences worth stating plainly.

- The shipped model cannot be retrained from source, and its training cannot be
  re-run to check that the numbers above still hold.
- Nobody can extend it to a larger corpus, or replace it, without writing the
  pipeline first.

Rebuilding it needs four things: a labelled corpus of PE files with hashes and
family labels (EMBER 2018 needs registration, and its held-out shards are the
only way to reproduce the split used here); the same feature layout, which
`core/ml/pefeatures.py` already implements; a gradient-boosted tree trainer that
can export to the JSON tree format `core/ml/scorer.py` reads (a parallel list
per tree of split feature, threshold, left, right and leaf value); and a
held-out set disjoint by hash and by family from training, because a number
measured on training data is not a measurement.

## Version note

The figures above were measured with LIEF 0.11.5, the same parser the training
features came from. LIEF 1.x renames a few header and section flags, so the
hashed header features differ slightly: on 30 samples the score moved by at
most 0.03, and 26 of the 30 moved by less than 0.01. Pin `lief>=0.11,<1.1` if
you want the measured numbers exactly. `requirements-ml.txt` does that.
