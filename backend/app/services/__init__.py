"""Domain services. ``register_pipeline()`` wires enrichment and detection into the pipeline."""

from __future__ import annotations

from app.pipeline import register_hook


def register_pipeline() -> None:
    from app.services.detection import detection_hook
    from app.services.enrichment import enrich_events

    register_hook(enrich_events)  # order matters: detection uses geo + attacker rows
    register_hook(detection_hook)


register_pipeline()
