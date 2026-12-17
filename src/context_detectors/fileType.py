'''
Most current entropy analysis techniques assume nothing about the 
    file type or context, for the sake of generality
However, many of the human-created files that are seen as valuable
    to ransomware attackers (eg. files with text) do have patterns,
    which means there is a disconnect between analysis methods from
    practice
Is it possible to curate specific entropy analysis methods for
    every commonly-used file type, that are efficient enough to
    be run along with existing tools to bolster accuracy?
This would probably require fairly extensive research into human
    patterns and file types, but it may still be valuable to focus
    on a small subset
Minor accuracy improvements to file types that already have robust
    entropy detection methods are still valuable, so long as the
    efficiency is not hampered

One easy example to implement is English language detection for
    files that feature it (txt, MS docs)
Can use a language dictionary to determine which words are common,
    or more simply analyze how common characters are, which is what
    this program does

PDF Documentation:
https://opensource.adobe.com/dc-acrobat-sdk-docs/standards/pdfstandards/pdf/PDF32000_2008.pdf

Zip Documentation:
https://www.loc.gov/preservation/digital/formats/fdd/fdd000354.shtml
https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT

Aside: AI could be used to detect patterns in tricky file formats
If there exists a quick benchmark to identify possible problems,
    only a select few suspicious files need to be sent to
    extensive analysis
In theory, file compression should have noticeably less entropy
    than encryption since legibility is not a concern, nothing
    like a key is needed to unzip, and compression already relies
    on patterns and a well-defined format

'''
    
import asyncio
import os
import time
from typing import ClassVar
from pathlib import Path
from abc import ABC, abstractmethod

from simulation import Detector, Log, Result
from syscall import Op, SysCall, TraceEvent

from .englFreq import getCharWeight
from .englFreq import averageCharWeight

# TODO: Include more contexts and tune all tests

# create base class for all context detectors
#   and a director that tracks which files fit which contexts?

class ContextDetector(Detector, ABC):
    "Measures suspicious activity by tracking common patterns in things like language and file format"

    "Ratio of numerical score compared to normal deemed concerning"
    threshold: float

    contextDesc: str

    MUTATING_OPS: ClassVar[frozenset[Op]] = frozenset({Op.WRITE, Op.TRUNCATE, Op.UNLINK, Op.RENAME})

    trackedPaths: set[str]
    hit: asyncio.Future[TraceEvent]

    @abstractmethod
    def contextTest(self, path: str) -> bool: ...

    def setup(self, syscall: SysCall, safe_path: Path, log: Log) -> None:
        self.hit = asyncio.get_running_loop().create_future()
        self.trackedPaths = set()

        # scan directory for files that fit the context and watch only them
        self.getTargetFiles(safe_path)

        watched = ", ".join(sorted(self.MUTATING_OPS))
        log(f"threshold={self.threshold}, watching {watched}")

    def on_event(self, event: TraceEvent) -> None:
        # if event.op in self.MUTATING_OPS and type(event.path) == str:
        #     print(event.path)

        if event.op in self.MUTATING_OPS and event.path in self.trackedPaths and not self.hit.done():
            if type(event.path) == str and self.contextTest(event.path):
                self.hit.set_result(event)
        # Should track new files that are created, but unsure if such functionality currently exists
        # elif event.op == Op.OPEN and not(self.hit.done()) and not(event.path in self.englTxts) and type(event.path) == str:
        #     self.englTxts.add(str(event.path))

    async def start(self, syscall: SysCall, safe_path: Path, log: Log) -> Result:
            start = time.perf_counter()
            event = await self.hit

            return Result(
                detected=True,
                duration=time.perf_counter() - start,
                message=f"File {event.path} no longer seem to be a {self.contextDesc} after being modified by {event.op}",
            )

    def getTargetFiles(self, dir: Path) -> None:
        # not sure if this fits with the overall project's scheme on simulated syscalls
        # also probably not correct usage of pathlib Path objects
        for entry in os.scandir(dir):  
            if entry.is_file() and not(self.contextTest(entry.path)):
                self.trackedPaths.add(str(entry.path))
            elif entry.is_dir():
                self.getTargetFiles(Path(entry.path))

        return

class EnglTxtDetector(ContextDetector):
    def __init__(self, threshold: float = 0.25) -> None:
            self.threshold = threshold
            self.contextDesc = "English plaintext"

    def contextTest(self, path: str) -> bool:
        '''
        The general idea is to assign a weight to each English character
            where rarer characters are lighter, compare the file's total
            weight to the expected/average weight given its length
        Weights for special characters and numbers were assigned
            somewhat arbitrarily, nor was capitalization considered
        These could be accounted for fairly easily
        '''

        # filePath = "sample.zip"
        f = open(path, "rb")

        # first check to make sure no header
        # don't trust file extensions
        SIGNATURES = { b"\x37\x7a\xbc\xaf\x27\x1c", #7z
            b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", #doc
            b"PK\x03\x04", #docx
            b"%PDF", #pdf
            b"\x89PNG\r\n\x1a\n", #png
            b"PK\x03\x04", #zip
        }

        # should probably be calculated only once and stored as constant
        largestSigLength = 0
        for x in SIGNATURES:
            if len(x) > largestSigLength:
                largestSigLength = len(x)

        header = f.read(largestSigLength)
        txtHeader = True
        for x in SIGNATURES:
            if header.startswith(x):
                txtHeader = False
                break

        weight = 0
        length = 0
        f.seek(0)
        while txtHeader:
            c = f.read(1)
            if not c:
                break
            length += 1
            weight += getCharWeight(c)

        isEnglTxt = True
        if length == 0 or not txtHeader or weight / (length * averageCharWeight()) < 1 - self.threshold:
            isEnglTxt = False

        f.close()

        return not(isEnglTxt)