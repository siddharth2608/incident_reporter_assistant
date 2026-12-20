import json
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path


class Tracer:
    """One JSONL file per run. Each line is a pipeline step with its input/output."""

    def __init__(self, report_id: str, out_dir: Path):
        self.run_id = f"{report_id}-{uuid.uuid4().hex[:8]}"
        self.path = out_dir / "traces" / f"{self.run_id}.jsonl"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._t0 = time.perf_counter()

    def __call__(self, step: str, data) -> None:
        if hasattr(data, "model_dump"):
            data = data.model_dump(mode="json")
        event = {
            "run_id": self.run_id,
            "ts": datetime.now(timezone.utc).isoformat(),
            "elapsed_ms": round((time.perf_counter() - self._t0) * 1000, 1),
            "step": step,
            "data": data,
        }
        with self.path.open("a") as f:
            f.write(json.dumps(event, default=str) + "\n")
