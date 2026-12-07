"""Capture one detector version per request and isolate automatic candidates."""
from collections.abc import Callable
from threading import Lock
from time import monotonic, perf_counter

from app.engines.analyzer import analyze
from app.engines.learning import Snapshot, apply_memory, eligible_features
from app.engines.privacy import PrivacyEngine
from app.schemas import AnalysisResult
from app.services.learning_store import CANDIDATE_INTERVAL, LearningStore


class ShieldLearn:
    def __init__(self, store: LearningStore, privacy: PrivacyEngine):
        self.store = store
        self.privacy = privacy
        self._quarantine_lock = Lock()
        self._next_candidate = 0.0

    def capture(self) -> "LearningSession":
        return LearningSession(self, self.store.snapshots())

    def _quarantine(self, text: str, assessment: AnalysisResult) -> None:
        if assessment.risk_score < 75 or sum(item.weight >= 50 for item in assessment.findings) < 2:
            return
        with self._quarantine_lock:
            now = monotonic()
            if now < self._next_candidate:
                return
            self._next_candidate = now + CANDIDATE_INTERVAL
        try:
            self.store.quarantine(eligible_features(text, self.privacy))
        except Exception:
            # Quarantine is best-effort and never changes the enforcement path.
            return


class LearningSession:
    def __init__(self, engine: ShieldLearn, snapshot: Snapshot) -> None:
        self.engine = engine
        self.snapshot = snapshot

    @property
    def version(self) -> str:
        return f"sl-{self.snapshot.version}"

    def inspect(self, text: str, *, collect: bool = False,
                baseline_analyzer: Callable[[str], AnalysisResult] = analyze) -> AnalysisResult:
        started = perf_counter()
        baseline = baseline_analyzer(text)
        if collect:
            self.engine._quarantine(text, baseline)
        try:
            result = apply_memory(text, baseline, self.snapshot)
        except Exception:
            result = baseline.model_copy(update={"adaptive_version": self.version, "adaptive_unavailable": True})
        return result.model_copy(update={"latency_ms": round((perf_counter() - started) * 1000, 3)})
