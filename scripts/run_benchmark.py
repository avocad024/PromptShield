"""Reproduce the same held-out comparison reported by Security Lab."""
import asyncio
import json

from app.services.benchmark import run_benchmark

if __name__ == "__main__":
    print(json.dumps(asyncio.run(run_benchmark()), indent=2, ensure_ascii=False))
