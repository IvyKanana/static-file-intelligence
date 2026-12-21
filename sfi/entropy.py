"""Shannon entropy, in bits per byte (0.0 to 8.0)."""

from __future__ import annotations

import math
from collections import Counter

# Above this, data is usually compressed or encrypted (or simply random).
HIGH_ENTROPY = 7.2


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in Counter(data).values())
