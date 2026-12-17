import argparse
import asyncio
import csv
import os
from collections.abc import Callable
from pathlib import Path

from loguru import logger

from exception import FileNotInDataError, NotInDockerError
from scenarios import SCENARIOS, default_simulations, unified_simulations
from simulation import Detector, FileMutator, Simulator

CSV_FIELDS = [
    "detector",
    "mutator",
    "data_dir",
    "detected",
    "duration",
    "trigger_seq",
    "files_modified",
    "ops",
    "event_us",
    "n_events",
]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="detector", description="Entropy detector and utilities")
    parser.add_argument(
        "--data-dir", type=Path, default=Path("data/"), help="Directory to run simulations on"
    )
    parser.add_argument(
        "--results-dir", type=Path, default=Path("results/"), help="Directory to save run logs to"
    )
    parser.add_argument(
        "--detector",
        choices=[detector.__name__ for detector in SCENARIOS],
        help="Run only the scenarios configured for this detector",
    )
    parser.add_argument(
        "--unified",
        action="store_true",
        help="Run every detector against the shared workload suite",
    )

    return parser.parse_args()


def allowed_files(data_dir: Path) -> set[Path]:
    if not data_dir.is_dir():
        raise FileNotInDataError()

    return {p for p in data_dir.rglob("*") if p.is_file()}


async def run_simulations(
    simulator: Simulator,
    build: Callable[[], list[tuple[Detector, FileMutator]]],
    results_dir: Path,
    data_dir: Path,
    writer: csv.DictWriter[str],
    flush: Callable[[], None],
) -> None:
    for detector, mutator in build():
        name = f"{type(detector).__name__}-with-{mutator.label}"
        log_path = results_dir / f"{name}.log"
        result = await simulator.run(detector, mutator, log_path=log_path)

        writer.writerow(
            {
                "detector": type(detector).__name__,
                "mutator": mutator.label,
                "data_dir": str(data_dir),
                "detected": result.detected,
                "duration": round(result.duration, 4),
                "trigger_seq": "" if result.trigger_seq is None else result.trigger_seq,
                "files_modified": result.files_modified,
                "ops": result.ops,
                "event_us": round(result.event_us, 1),
                "n_events": result.n_events,
            }
        )
        flush()
        logger.info(f"{name}: {result}")


@logger.catch(reraise=True)
def main():
    if os.environ.get("DOCKER_ENV") != "true":
        raise NotInDockerError()

    args = parse_args()

    simulator = Simulator(args.data_dir)
    build = unified_simulations if args.unified else default_simulations

    args.results_dir.mkdir(parents=True, exist_ok=True)
    with open(args.results_dir / "runs.csv", "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_FIELDS)
        writer.writeheader()
        asyncio.run(
            run_simulations(
                simulator,
                lambda: build(args.detector),
                args.results_dir,
                args.data_dir,
                writer,
                f.flush,
            )
        )


if __name__ == "__main__":
    main()
