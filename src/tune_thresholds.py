"""
tune_thresholds.py picks the Shannon entropy and DAA thresholds that best tell encrypted files from
benign ones.

Every file in the data directory is a benign sample and gets encrypted copies made in memory,
modelled on the encrypting FileMutators. Everything is scored once. Then, over repeated random
train/test splits of the files, each threshold is picked for the best balanced accuracy on the
train set and measured on the test set.
"""

import argparse
import csv
import itertools
import math
import random
import statistics
from collections import Counter
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from loguru import logger

from entropy_analysis import calculate_daa, calculate_shannon

PARTIAL_RATIO = 0.5
"Leading fraction of a file the partial variant encrypts, as in PartialEncryption"

HEADER_BYTES = 64 * 1024
"Leading bytes the header variant encrypts, as ContiLikeEncryption does for mid-sized files"

PAD = 2
"Zero bytes the padded variant puts after each ciphertext byte, as in PaddedEncryption"

ORIGINAL = "original"
"Variant name of an unmodified file"

FIELDS = [
    "seed",
    "score",
    "threshold",
    "train_balanced_accuracy",
    "test_balanced_accuracy",
    "test_miss_rate",
    "test_false_alarm_rate",
]

type Encrypt = Callable[[bytes, random.Random], bytes]


def encrypt_full(data: bytes, rng: random.Random) -> bytes:
    "Nonce and AES-GCM ciphertext of all of data, as BasicSymmetricEncryptionOverwrite writes"
    nonce = rng.randbytes(12)
    return nonce + AESGCM(rng.randbytes(32)).encrypt(nonce, data, None)


def encrypt_head(data: bytes, n: int, rng: random.Random) -> bytes:
    "The first n bytes of data encrypted in place with AES-CTR, the rest unchanged"
    cipher = Cipher(algorithms.AES(rng.randbytes(32)), modes.CTR(rng.randbytes(16)))
    return cipher.encryptor().update(data[:n]) + data[n:]


def encrypt_partial(data: bytes, rng: random.Random) -> bytes:
    return encrypt_head(data, int(len(data) * PARTIAL_RATIO), rng)


def encrypt_header(data: bytes, rng: random.Random) -> bytes:
    return encrypt_head(data, HEADER_BYTES, rng)


def encrypt_padded(data: bytes, rng: random.Random) -> bytes:
    ciphertext = encrypt_full(data, rng)
    padded = bytearray(len(ciphertext) * (PAD + 1))
    padded[:: PAD + 1] = ciphertext
    return bytes(padded)


VARIANTS: dict[str, Encrypt] = {
    "full": encrypt_full,
    "partial": encrypt_partial,
    "header": encrypt_header,
    "padded": encrypt_padded,
}


@dataclass(frozen=True)
class Sample:
    "One scored file, original or encrypted"

    "Path relative to the data directory, shared by a file and its encrypted copies"
    file: str

    "Name of the directory the file is in"
    category: str

    "ORIGINAL or a key of VARIANTS"
    variant: str

    encrypted: bool
    size: int
    shannon: float
    daa: float


def score_files(
    data_dir: Path, encrypted_categories: frozenset[str], rng: random.Random
) -> list[Sample]:
    """
    Scores every file under data_dir and an encrypted copy of it for each of VARIANTS. Originals
    are benign unless their category is in encrypted_categories.

    Keys and nonces come from rng so the same seed gives the same scores. Not for real encryption.
    """
    files = sorted(p for p in data_dir.rglob("*") if p.is_file() and not p.name.startswith("."))
    logger.info(f"scoring {len(files)} files from {data_dir} and their encrypted copies")

    samples: list[Sample] = []
    for fp in files:
        data = fp.read_bytes()
        file = fp.relative_to(data_dir).as_posix()
        category = fp.parent.name
        samples.append(_score(file, category, ORIGINAL, category in encrypted_categories, data))
        for variant, encrypt in VARIANTS.items():
            samples.append(_score(file, category, variant, True, encrypt(data, rng)))

    return samples


def split_samples(
    samples: Sequence[Sample], train_fraction: float, rng: random.Random
) -> tuple[list[Sample], list[Sample]]:
    """
    Train and test samples. Each category's files are shuffled and the first train_fraction of
    them, rounded, go to train. A file and its encrypted copies always end up on the same side.

    Raises ValueError if train_fraction is not between 0 and 1.
    """
    if not 0 < train_fraction < 1:
        raise ValueError(f"train_fraction must be between 0 and 1, got {train_fraction}")

    by_category: dict[str, set[str]] = {}
    for s in samples:
        by_category.setdefault(s.category, set()).add(s.file)

    train_files: set[str] = set()
    for category in sorted(by_category):
        files = sorted(by_category[category])
        rng.shuffle(files)
        train_files.update(files[: round(len(files) * train_fraction)])

    train = [s for s in samples if s.file in train_files]
    test = [s for s in samples if s.file not in train_files]
    return train, test


@dataclass(frozen=True)
class Score:
    "A Sample field that is thresholded to call a file encrypted"

    name: str

    "Values at or above the threshold are flagged when True, at or below it when False"
    flag_high: bool

    def value(self, sample: Sample) -> float:
        return getattr(sample, self.name)

    def flags(self, value: float, threshold: float) -> bool:
        "Whether value counts as encrypted. NaN never does"
        return value >= threshold if self.flag_high else value <= threshold


SCORES = (Score("shannon", flag_high=True), Score("daa", flag_high=False))
"Shannon entropy is high for encrypted data, DAA is low"


def pick_threshold(samples: Sequence[Sample], score: Score) -> float:
    """
    Threshold on score with the best balanced accuracy over samples. Candidates sit halfway
    between neighbouring distinct values, so the threshold lands in the middle of a gap, and ties
    go to the widest gap. Samples scored NaN are left out.

    Raises ValueError unless there are both encrypted and benign samples with a score.
    """
    sign = 1 if score.flag_high else -1
    points = sorted(
        (sign * score.value(s), s.encrypted) for s in samples if not math.isnan(score.value(s))
    )
    positives = sum(encrypted for _, encrypted in points)
    negatives = len(points) - positives
    if not positives or not negatives:
        raise ValueError("need both encrypted and benign samples to pick a threshold")

    # (balanced accuracy, gap width, threshold), compared in that order
    best = (-1.0, -1.0, points[0][0])
    below_positives = below_negatives = 0
    for (prev, encrypted), (value, _) in itertools.pairwise(points):
        below_positives += encrypted
        below_negatives += not encrypted
        if value == prev:
            continue

        accuracy = ((positives - below_positives) / positives + below_negatives / negatives) / 2
        best = max(best, (accuracy, value - prev, (prev + value) / 2))

    return sign * best[2]


@dataclass(frozen=True)
class Metrics:
    "Confusion counts of a threshold over some samples, with encrypted as the positive class"

    true_positives: int
    false_negatives: int
    false_positives: int
    true_negatives: int

    @property
    def miss_rate(self) -> float:
        return _rate(self.false_negatives, self.true_positives + self.false_negatives)

    @property
    def false_alarm_rate(self) -> float:
        return _rate(self.false_positives, self.false_positives + self.true_negatives)

    @property
    def balanced_accuracy(self) -> float:
        "Mean of the share of encrypted samples flagged and the share of benign ones passed"
        return 1 - (self.miss_rate + self.false_alarm_rate) / 2


def evaluate(samples: Iterable[Sample], score: Score, threshold: float) -> Metrics:
    counts = Counter((s.encrypted, score.flags(score.value(s), threshold)) for s in samples)
    return Metrics(
        true_positives=counts[True, True],
        false_negatives=counts[True, False],
        false_positives=counts[False, True],
        true_negatives=counts[False, False],
    )


@dataclass(frozen=True)
class SplitResult:
    "A threshold picked on one split's train set and how it did there and on the test set"

    seed: int
    score: str
    threshold: float
    train: Metrics
    test: Metrics

    def row(self) -> dict[str, object]:
        return {
            "seed": self.seed,
            "score": self.score,
            "threshold": self.threshold,
            "train_balanced_accuracy": self.train.balanced_accuracy,
            "test_balanced_accuracy": self.test.balanced_accuracy,
            "test_miss_rate": self.test.miss_rate,
            "test_false_alarm_rate": self.test.false_alarm_rate,
        }


class ErrorTally:
    """
    Share of samples a score gets wrong, by category for benign samples and by variant for
    encrypted ones, pooled over every split added
    """

    wrong: Counter[tuple[str, bool, str]]
    seen: Counter[tuple[str, bool, str]]

    def __init__(self) -> None:
        self.wrong = Counter()
        self.seen = Counter()

    def add(self, samples: Iterable[Sample], score: Score, threshold: float) -> None:
        for s in samples:
            key = (score.name, s.encrypted, s.variant if s.encrypted else s.category)
            self.seen[key] += 1
            self.wrong[key] += score.flags(score.value(s), threshold) != s.encrypted

    def rates(self, score: Score, encrypted: bool) -> dict[str, float]:
        "Category or variant -> share wrong"
        return {
            key[2]: self.wrong[key] / n
            for key, n in sorted(self.seen.items())
            if key[0] == score.name and key[1] == encrypted
        }


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="tune_thresholds",
        description="Pick Shannon and DAA thresholds over repeated random train/test splits",
    )
    parser.add_argument(
        "--data-dir", type=Path, default=Path("data/"), help="Directory of benign files"
    )
    parser.add_argument(
        "--out", type=Path, default=Path("results/thresholds.csv"), help="CSV to write"
    )
    parser.add_argument("--splits", type=int, default=10, help="Random train/test splits to run")
    parser.add_argument(
        "--train-fraction",
        type=float,
        default=0.7,
        help="Share of each category's files used to pick the thresholds",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=0,
        help="Seeds the encryption and the first split, later splits count up from it",
    )
    parser.add_argument(
        "--encrypted-category",
        action="append",
        default=[],
        metavar="NAME",
        help="Directory whose original files count as encrypted, e.g. 7ZIP-ENCRYPTED-tiny. "
        "Can be repeated",
    )

    return parser.parse_args()


@logger.catch(reraise=True)
def main():
    args = parse_args()
    if not args.data_dir.is_dir():
        raise FileNotFoundError(f"no directory at {args.data_dir}")
    if args.splits < 1:
        raise ValueError(f"--splits must be at least 1, got {args.splits}")

    encrypted_categories = frozenset(args.encrypted_category)
    samples = score_files(args.data_dir, encrypted_categories, random.Random(args.seed))
    if unknown := encrypted_categories - {s.category for s in samples}:
        raise ValueError(f"no files in categories {sorted(unknown)}")

    results: list[SplitResult] = []
    tally = ErrorTally()
    for seed in range(args.seed, args.seed + args.splits):
        train, test = split_samples(samples, args.train_fraction, random.Random(seed))
        for score in SCORES:
            threshold = pick_threshold(train, score)
            results.append(
                SplitResult(
                    seed=seed,
                    score=score.name,
                    threshold=threshold,
                    train=evaluate(train, score, threshold),
                    test=evaluate(test, score, threshold),
                )
            )
            tally.add(test, score, threshold)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    with open(args.out, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(r.row() for r in results)

    for score in SCORES:
        _summarize(score, [r for r in results if r.score == score.name], tally)
    logger.info(f"wrote {len(results)} rows over {args.splits} splits to {args.out}")


# Private


def _score(file: str, category: str, variant: str, encrypted: bool, data: bytes) -> Sample:
    return Sample(
        file=file,
        category=category,
        variant=variant,
        encrypted=encrypted,
        size=len(data),
        shannon=calculate_shannon(data),
        daa=calculate_daa(data),
    )


def _rate(n: int, total: int) -> float:
    return n / total if total else math.nan


def _spread(values: list[float], fmt: str) -> str:
    "Mean ± sample standard deviation"
    sd = statistics.stdev(values) if len(values) > 1 else 0.0
    return f"{statistics.mean(values):{fmt}} ± {sd:{fmt}}"


def _summarize(score: Score, results: list[SplitResult], tally: ErrorTally) -> None:
    logger.info(
        f"{score.name}: threshold {_spread([r.threshold for r in results], '.4f')}, "
        f"test balanced accuracy {_spread([r.test.balanced_accuracy for r in results], '.3f')}, "
        f"missed {_spread([r.test.miss_rate for r in results], '.1%')}, "
        f"false alarms {_spread([r.test.false_alarm_rate for r in results], '.1%')}"
    )
    for encrypted, label in ((False, "false alarms by category"), (True, "misses by variant")):
        rates = tally.rates(score, encrypted)
        logger.info(f"{score.name} {label}: " + ", ".join(f"{k} {v:.1%}" for k, v in rates.items()))


if __name__ == "__main__":
    main()
