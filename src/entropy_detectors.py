"""
Shannon entropy and DAA as runtime detectors, reusing the static scorers from entropy_analysis.

Both watch write buffers as they stream, so a buffer's score can differ from the whole-file
score. The default thresholds are the midterm's in-sample values and should be re-tuned on a
proper split.
"""

import asyncio
import math
import time
from pathlib import Path

from entropy_analysis import calculate_daa, calculate_shannon
from simulation import Detector, Log, Result
from syscall import Op, SysCall, TraceEvent


class ShannonDetector(Detector):
    "Flags the first write whose buffer entropy reaches the threshold"

    threshold = 7.95

    def setup(self, syscall: SysCall, safe_path: Path, log: Log) -> None:
        self.hit: asyncio.Future[tuple[TraceEvent, float]] = (
            asyncio.get_running_loop().create_future()
        )
        log(f"write-entropy threshold={self.threshold} bits per byte")

    def on_event(self, event: TraceEvent) -> None:
        if self.hit.done() or event.op != Op.WRITE or not event.ok or not event.data:
            return

        entropy = calculate_shannon(event.data)
        if entropy >= self.threshold:
            self.hit.set_result((event, entropy))

    async def start(self, syscall: SysCall, safe_path: Path, log: Log) -> Result:
        start = time.perf_counter()
        event, entropy = await self.hit
        return Result(
            detected=True,
            duration=time.perf_counter() - start,
            message=f"{event.path} write entropy {entropy:.4f} >= {self.threshold}",
        )


class DaaDetector(Detector):
    "Flags the first header write (offset 0) whose DAA falls to the threshold or below"

    threshold = 123.0

    def setup(self, syscall: SysCall, safe_path: Path, log: Log) -> None:
        self.hit: asyncio.Future[tuple[TraceEvent, float]] = (
            asyncio.get_running_loop().create_future()
        )
        log(f"header DAA threshold={self.threshold} bit-bytes")

    def on_event(self, event: TraceEvent) -> None:
        if self.hit.done() or event.op != Op.WRITE or event.offset != 0:
            return
        if not event.ok or not event.data:
            return

        score = calculate_daa(event.data)
        if not math.isnan(score) and score <= self.threshold:
            self.hit.set_result((event, score))

    async def start(self, syscall: SysCall, safe_path: Path, log: Log) -> Result:
        start = time.perf_counter()
        event, score = await self.hit
        return Result(
            detected=True,
            duration=time.perf_counter() - start,
            message=f"{event.path} header DAA {score:.2f} <= {self.threshold}",
        )
