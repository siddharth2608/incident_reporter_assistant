import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"


def parse_ts(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


@dataclass
class KnowledgeBase:
    services: dict
    deployments: list[dict]
    health: list[dict]
    open_incidents: list[dict]
    prior_incidents: list[dict]
    runbooks: list[dict]

    def owner(self, service: str | None) -> str:
        if service and service in self.services:
            return self.services[service]["owner"]
        return "platform-oncall"

    def tier(self, service: str | None) -> int:
        return self.services.get(service or "", {}).get("tier", 3)

    def health_at(self, ts: datetime) -> dict[str, dict]:
        """Latest snapshot taken at or before ts. Services not listed are healthy."""
        snapshot = {}
        for snap in sorted(self.health, key=lambda s: s["at"]):
            if parse_ts(snap["at"]) <= ts:
                snapshot = snap["services"]
        return snapshot


def load(data_dir: Path = DATA_DIR) -> KnowledgeBase:
    def read(name):
        return json.loads((data_dir / name).read_text())

    runbooks = []
    for path in sorted((data_dir / "runbooks").glob("*.md")):
        text = path.read_text()
        title = text.splitlines()[0].lstrip("# ").strip()
        runbooks.append({"id": f"RB-{path.stem}", "title": title, "text": text})

    return KnowledgeBase(
        services=read("services.json"),
        deployments=read("deployments.json"),
        health=read("health.json"),
        open_incidents=read("open_incidents.json"),
        prior_incidents=read("prior_incidents.json"),
        runbooks=runbooks,
    )
