"""
Implements the per-process entropy indicator from Scaife, Carter, Traynor & Butler (2016),
"CryptoLock (and Drop It): Stopping Ransomware Attacks on User Data",
https://www.cise.ufl.edu/~butler/pubs/icdcs16.pdf

Section III C describes how to measure Shannon entropy from the distribution of byte
values. Section IV C1 applies that measurement to individual reads and writes, then
tracks separate cumulative weighted averages for each process. The weighting gives
smaller, lower-entropy operations less influence on those averages.

The detector flags a process when its average write entropy exceeds its average read
entropy by at least the threshold. This asymmetry can indicate file encryption.
"""

import asyncio
import time
from dataclasses import dataclass, field
from pathlib import Path

from detectors import FileTypeChangeDetector
from entropy_analysis import calculate_shannon
from simulation import Detector, Log, Result
from syscall import Op, SysCall, TraceEvent


@dataclass
class EntropyTotals:
    weighted_sum: float = 0.0
    total_weight: float = 0.0


@dataclass
class ProcessEntropy:
    reads: EntropyTotals = field(default_factory=EntropyTotals)
    writes: EntropyTotals = field(default_factory=EntropyTotals)


class RunningEntropyDetector(Detector):
    """Detect a cumulative increase in entropy from reads to writes by the same PID."""

    threshold = 0.1

    def setup(self, syscall: SysCall, safe_path: Path, log: Log) -> None:
        self.processes: dict[int, ProcessEntropy] = {}
        self.hit: asyncio.Future[str] = asyncio.get_running_loop().create_future()
        log(f"write-minus-read entropy threshold={self.threshold} bits per byte")

    def on_event(self, event: TraceEvent) -> None:
        if self.hit.done() or not event.ok or not event.data or event.op not in (Op.READ, Op.WRITE):
            return

        process = self._process(event)
        entropy = calculate_shannon(event.data)
        weight = (round(entropy) / 8) * len(event.data)
        if weight == 0:
            return

        totals = process.reads if event.op == Op.READ else process.writes
        totals.weighted_sum += weight * entropy
        totals.total_weight += weight

        if not process.reads.total_weight or not process.writes.total_weight:
            return

        read_average = process.reads.weighted_sum / process.reads.total_weight
        write_average = process.writes.weighted_sum / process.writes.total_weight
        delta = write_average - read_average
        if delta >= self.threshold:
            self._alert(
                f"pid={event.pid} {event.op} seq={event.seq}: read={read_average:.4f}, "
                f"write={write_average:.4f}, delta={delta:.4f} bits per byte"
            )

    def _alert(self, message: str) -> None:
        self.hit.set_result(message)

    def _process(self, event: TraceEvent) -> ProcessEntropy:
        "The totals this event counts towards. Here each PID has its own"
        process = self.processes.get(event.pid)
        if process is None:
            process = self.processes[event.pid] = ProcessEntropy()
        return process

    async def start(self, syscall: SysCall, safe_path: Path, log: Log) -> Result:
        start = time.perf_counter()
        message = await self.hit
        return Result(detected=True, duration=time.perf_counter() - start, message=message)


class CorrelatedHybridDetector(RunningEntropyDetector):
    """
    Alerts when the entropy rise and a file type change have both been seen. PIDs that read and
    write the same path share their entropy averages.
    """

    def setup(self, syscall: SysCall, safe_path: Path, log: Log) -> None:
        super().setup(syscall, safe_path, log)
        self.file_type = FileTypeChangeDetector()
        self.file_type.setup(syscall, safe_path, log)
        self.entropy_message: str | None = None
        self.parent: dict[int, int] = {}
        self.readers: dict[str, set[int]] = {}
        self.writers: dict[str, set[int]] = {}

    def on_event(self, event: TraceEvent) -> None:
        super().on_event(event)
        self.file_type.on_event(event)
        if self.entropy_message and self.file_type.hit.is_set() and not self.hit.done():
            self.hit.set_result(f"{self.entropy_message}; file type: {self.file_type.reason()}")

    def _alert(self, message: str) -> None:
        self.entropy_message = self.entropy_message or message

    def _root(self, pid: int) -> int:
        self.parent.setdefault(pid, pid)
        while self.parent[pid] != pid:
            self.parent[pid] = self.parent[self.parent[pid]]
            pid = self.parent[pid]
        return pid

    def _union(self, a: int, b: int) -> None:
        root_a, root_b = self._root(a), self._root(b)
        if root_a == root_b:
            return

        self.parent[root_b] = root_a
        merged = self.processes.setdefault(root_a, ProcessEntropy())
        absorbed = self.processes.pop(root_b, None)
        if absorbed is not None:
            merged.reads.weighted_sum += absorbed.reads.weighted_sum
            merged.reads.total_weight += absorbed.reads.total_weight
            merged.writes.weighted_sum += absorbed.writes.weighted_sum
            merged.writes.total_weight += absorbed.writes.total_weight

    def _process(self, event: TraceEvent) -> ProcessEntropy:
        if event.path is not None:
            mine, theirs = (
                (self.readers, self.writers) if event.op == Op.READ else (self.writers, self.readers)
            )
            mine.setdefault(event.path, set()).add(event.pid)
            for pid in theirs.get(event.path, ()):
                self._union(event.pid, pid)

        root = self._root(event.pid)
        process = self.processes.get(root)
        if process is None:
            process = self.processes[root] = ProcessEntropy()
        return process
