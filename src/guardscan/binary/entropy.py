"""Shannon entropy over bytes, sampled for large inputs."""

from __future__ import annotations

import math
from collections import Counter

SAMPLE_CHUNK = 64 * 1024
SAMPLE_LIMIT = 1024 * 1024
PACKED_THRESHOLD = 7.2


def shannon(data: bytes) -> float:
    """Entropy in bits per byte (0..8). Inputs over 1 MiB are sampled in evenly spaced 64 KiB chunks."""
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
