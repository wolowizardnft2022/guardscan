"""Shannon entropy over bytes, sampled for large inputs."""

from __future__ import annotations

import math
from collections import Counter

SAMPLE_CHUNK = 16 * 1024
SAMPLE_LIMIT = 128 * 1024  # 8 x 16 KiB: plenty to tell >7.2 bits/byte apart
PACKED_THRESHOLD = 7.2


def shannon(data: bytes) -> float:
    """Entropy in bits per byte (0..8). Inputs over 128 KiB are sampled in 8 evenly spaced 16 KiB chunks."""
    if not data:
        return 0.0
    if len(data) > SAMPLE_LIMIT:
        step = len(data) // (SAMPLE_LIMIT // SAMPLE_CHUNK)
        data = b"".join(data[i : i + SAMPLE_CHUNK] for i in range(0, len(data), step))
    total = len(data)
    entropy = 0.0
    for count in Counter(data).values():
        p = count / total
        entropy -= p * math.log2(p)
    return entropy
