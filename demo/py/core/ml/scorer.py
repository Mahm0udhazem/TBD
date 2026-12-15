"""Run the bundled tree model without a LightGBM dependency.

The model file is a gzipped JSON tree ensemble: for every tree, parallel lists
of split feature, threshold, left child, right child and node value. Leaves
carry ``feature = -1``. Scoring walks each tree and adds the leaf values, then
passes the sum through a logistic function, which is what the booster's binary
objective does at predict time.
"""

import gzip
import json
import math


class TreeModel(object):
    """A small additive tree ensemble, evaluated in plain Python."""

    def __init__(self, path):
        with gzip.open(path, "rb") as handle:
            payload = json.loads(handle.read().decode("utf-8"))
        self.dim = int(payload["dim"])
        self.trees = payload["trees"]
        if not self.trees:
            raise ValueError("model file has no trees")

    def margin(self, vector):
        total = 0.0
        for tree in self.trees:
            features = tree["f"]
            thresholds = tree["t"]
            left = tree["l"]
            right = tree["r"]
            values = tree["v"]
            node = 0
            while features[node] >= 0:
                if vector[features[node]] <= thresholds[node]:
                    node = left[node]
                else:
                    node = right[node]
            total += values[node]
        return total

    def score(self, vector):
        if len(vector) != self.dim:
            raise ValueError("expected %d features, got %d" % (self.dim, len(vector)))
        margin = self.margin(vector)
        if margin < -60.0:
            return 0.0
        if margin > 60.0:
            return 1.0
        return 1.0 / (1.0 + math.exp(-margin))
