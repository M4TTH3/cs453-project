"""
simulation.py runs a FileMutator against a Detector on a copy of the data
"""

import asyncio
import random
import shutil
import tempfile
import time
from abc import ABC, abstractmethod
from pathlib import Path

from pydantic import BaseModel

from syscall import Op, SysCall, TraceEvent

"Ops that destroy or move file contents. Reads and opens leave the data intact"
DESTRUCTIVE_OPS = frozenset({Op.WRITE, Op.TRUNCATE, Op.UNLINK, Op.RENAME})


def damage(events: list[TraceEvent], trigger_seq: int | None) -> tuple[int, int]:
    """
    Distinct files destroyed and operations traced up to and including `trigger_seq`, or over
    the whole trace when there was no trigger. An event's seq is its index in the trace.
    """
    upto = events if trigger_seq is None else events[: trigger_seq + 1]
    succeeded = [e for e in upto if e.ok]
    modified = {e.path for e in succeeded if e.op in DESTRUCTIVE_OPS and e.path is not None}

    return len(modified), len(succeeded)


class TriggerWatch:
    """
    Records where in the trace the detector reached its verdict, so damage can be counted up to
    that operation and no further.

    The detector resolves its verdict synchronously inside on_event but does not resume to
    return it until the mutator next yields, and the mutator keeps working in between. Watching
    for the verdict here keeps the detectors out of it: every one of them parks on a `hit` Event
    or Future that it resolves at the moment it decides, so that is what gets checked.
    """

    def __init__(self, detector: Detector) -> None:
        self.detector = detector
        self.seq: int | None = None

    def on_event(self, event: TraceEvent) -> None:
        if self.seq is None and self.__decided():
            self.seq = event.seq

    def __decided(self) -> bool:
        hit = getattr(self.detector, "hit", None)
        if isinstance(hit, asyncio.Event):
            return hit.is_set()
        if isinstance(hit, asyncio.Future):
            return hit.done()

        return False


class Result(BaseModel):
    detected: bool

    "Seconds"
    duration: float

    message: str

    "Index in the trace of the event that triggered the verdict, None if nothing did"
    trigger_seq: int | None = None

    "Distinct files the mutator had destroyed by the triggering event"
    files_modified: int = 0

    "Operations traced up to and including the triggering event"
    ops: int = 0

    "Total time spent in the detector's on_event, in microseconds"
    event_us: float = 0.0

    "Events the detector saw"
    n_events: int = 0


class RunLog:
    "Log lines of one run, in order"

    lines: list[str]

    def __init__(self) -> None:
        self.lines = []

    def bind(self, name: str) -> Log:
        "Log that prefixes its lines with `name: `"
        return Log(self, name)

    def save(self, fp: Path) -> None:
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_text("".join(line + "\n" for line in self.lines))


class Log:
    'log("msg") appends `name: msg` to the run log'

    __run: RunLog
    __name: str

    def __init__(self, run: RunLog, name: str) -> None:
        self.__run = run
        self.__name = name

    def __call__(self, msg: str) -> None:
        self.__run.lines.append(f"{self.__name}: {msg}")


class Detector(ABC):
    "Decides if file activity is an attack. Returns once it has a verdict"

    def setup(self, syscall: SysCall, safe_path: Path, log: Log) -> None:
        "Runs once before the mutator and detector start. Does nothing by default"

    def on_event(self, event: TraceEvent) -> None:
        "Called for every syscall as it happens. Does nothing by default"

    @abstractmethod
    async def start(self, syscall: SysCall, safe_path: Path, log: Log) -> Result:
        """
        Can wait on state set by on_event, poll safe_path, etc.

        With finish_mutator_first the mutator is already done, so on_event has seen the
        full trace and safe_path is the final state.
        """


class FileMutator(ABC):
    "Does file work in safe_path. Should go through syscall so it is traced"

    @property
    def label(self) -> str:
        "Name used for result logs. Overridden where the parameters matter to the result"
        return type(self).__name__

    @abstractmethod
    async def start(self, syscall: SysCall, safe_path: Path, log: Log) -> None: ...


class Simulator:
    data_path: Path

    "Seconds the detector gets once the mutator is done"
    grace: float

    "Keep the bytes of every read and write on its trace event. Off saves a lot of memory"
    capture: bool

    def __init__(self, data_path: Path, grace: float = 1.0, capture: bool = True) -> None:
        self.data_path = data_path
        self.grace = grace
        self.capture = capture

    async def run(
        self,
        detector: Detector,
        mutator: FileMutator,
        finish_mutator_first: bool = False,
        log_path: Path | None = None,
    ) -> Result:
        """
        Copies data_path to a tmpdir (safe_path) and runs both against it with a fresh SysCall
        using a random PID. The copy is deleted after.

        They run concurrently by default and the first detector Result wins. With
        finish_mutator_first the mutator completes before the detector starts, for static
        analysis. Either way the detector gets `grace` seconds once the mutator is done.

        The run log is saved to log_path if given.
        """
        runlog = RunLog()
        sim_log = runlog.bind("simulator")

        try:
            with tempfile.TemporaryDirectory(prefix="sim-") as tmp:
                safe_path = Path(tmp) / self.data_path.name
                shutil.copytree(self.data_path, safe_path)

                syscall = SysCall(pid=random.randint(2, 2**22), capture=self.capture)
                sim_log(f"safe_path={safe_path} pid={syscall.pid} grace={self.grace}")
                sim_log(f"finish_mutator_first={finish_mutator_first}")

                det_log = runlog.bind("detector")
                detector.setup(syscall, safe_path, det_log)

                timing = {"ns": 0, "n": 0}

                def timed(event: TraceEvent) -> None:
                    before = time.perf_counter_ns()
                    detector.on_event(event)
                    timing["ns"] += time.perf_counter_ns() - before
                    timing["n"] += 1

                syscall.subscribe(timed)

                # After the detector, so it sees the verdict on the operation that caused it
                watch = TriggerWatch(detector)
                syscall.subscribe(watch.on_event)

                det_coro = detector.start(syscall, safe_path, det_log)
                mut_coro = mutator.start(syscall, safe_path, runlog.bind("mutator"))
                start = time.perf_counter()

                if finish_mutator_first:
                    result = await self.__sequential(det_coro, mut_coro, start)
                else:
                    result = await self.__concurrent(det_coro, mut_coro, start)

                files_modified, ops = damage(syscall.events, watch.seq)
                result = result.model_copy(
                    update={
                        "trigger_seq": watch.seq,
                        "files_modified": files_modified,
                        "ops": ops,
                        "event_us": timing["ns"] / 1000,
                        "n_events": timing["n"],
                    }
                )
                sim_log(f"result: {result}")
                sim_log(f"{len(syscall.events)} syscalls traced")
                return result
        finally:
            if log_path is not None:
                runlog.save(log_path)

    # Private

    async def __concurrent(self, det_coro, mut_coro, start: float) -> Result:
        det = asyncio.create_task(det_coro)
        mut = asyncio.create_task(mut_coro)

        try:
            done, _ = await asyncio.wait({det, mut}, return_when=asyncio.FIRST_COMPLETED)
            if det in done:
                return det.result()

            mut.result()  # raise mutator errors
            return await self.__verdict(det, start)
        finally:
            for t in (det, mut):
                t.cancel()
            await asyncio.gather(det, mut, return_exceptions=True)

    async def __sequential(self, det_coro, mut_coro, start: float) -> Result:
        try:
            await mut_coro
        except BaseException:
            det_coro.close()  # was never started
            raise

        det = asyncio.create_task(det_coro)
        try:
            return await self.__verdict(det, start)
        finally:
            det.cancel()
            await asyncio.gather(det, return_exceptions=True)

    async def __verdict(self, det: asyncio.Task[Result], start: float) -> Result:
        "Detector Result, or not detected after `grace` seconds"
        try:
            return await asyncio.wait_for(det, self.grace)
        except TimeoutError:
            return Result(
                detected=False,
                duration=time.perf_counter() - start,
                message=f"no verdict within {self.grace}s after the mutator finished",
            )
