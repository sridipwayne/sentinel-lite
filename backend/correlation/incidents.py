"""Correlation boundary for grouped detection candidates."""

from backend.detection.rules import DetectionCandidate
from backend.detection.scoring import ScoredAlert, score_candidates
from backend.detection.thresholds import DetectionConfig


def correlate_candidates(
    candidates: list[DetectionCandidate], config: DetectionConfig
) -> list[ScoredAlert]:
    """Correlate overlapping rule evidence through the scoring layer."""
    return score_candidates(candidates, config)
