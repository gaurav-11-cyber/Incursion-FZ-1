"""python -m src.logsim --seed 2027 --out data/logs"""
from __future__ import annotations

import argparse
import hashlib
import json

from src.logsim.config import SimConfig
from src.logsim.generator import generate


def main() -> None:
    p = argparse.ArgumentParser(description="Generate seeded simulated authentication logs")
    p.add_argument("--seed", type=int, default=2027)
    p.add_argument("--out", default="data/logs")
    p.add_argument("--users", type=int, default=None, help="override number of users")
    p.add_argument("--days", type=int, default=None, help="override number of days")
    a = p.parse_args()
    cfg = SimConfig(seed=a.seed)
    if a.users:
        cfg.n_users = a.users
    if a.days:
        cfg.days = a.days
    paths = generate(a.seed, a.out, cfg)
    truth = json.loads(paths["truth"].read_text(encoding="utf-8"))
    digest = hashlib.sha256(paths["events"].read_bytes()).hexdigest()
    kinds: dict[str, int] = {}
    for at in truth["attacks"]:
        kinds[at["type"]] = kinds.get(at["type"], 0) + 1
    print(f"seed={a.seed} users={truth['n_users']} events={truth['n_events']} "
          f"attacks={len(truth['attacks'])}")
    print("attacks by type: " + ", ".join(f"{k}={v}" for k, v in sorted(kinds.items())))
    print(f"events sha256={digest}")
    for k, v in paths.items():
        print(f"wrote {k}: {v}")


if __name__ == "__main__":
    main()
