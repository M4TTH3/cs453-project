import math
import random
from pathlib import Path

import pytest

from entropy_analysis import calculate_shannon
from tune_thresholds import (
    HEADER_BYTES,
    ORIGINAL,
    PAD,
    SCORES,
    VARIANTS,
    Sample,
    encrypt_full,
    encrypt_header,
    encrypt_padded,
    encrypt_partial,
    evaluate,
    pick_threshold,
    score_files,
    split_samples,
)

SHANNON, DAA = SCORES

TEXT = b"the quick brown fox jumps over the lazy dog\n" * 2000
"88,000 bytes, longer than HEADER_BYTES"


def sample(value: float, encrypted: bool, file: str = "f", category: str = "c") -> Sample:
    "Sample with value as both its Shannon and DAA score"
    return Sample(
        file=file,
        category=category,
        variant="full" if encrypted else ORIGINAL,
        encrypted=encrypted,
        size=0,
        shannon=value,
        daa=value,
    )


def corpus() -> list[Sample]:
    "10 files in category a and 20 in b, each with a benign original and an encrypted copy"
    return [
        sample(0.0, encrypted, file=f"{category}/{i}", category=category)
        for category, n in (("a", 10), ("b", 20))
        for i in range(n)
        for encrypted in (False, True)
    ]


# Encrypted variants


def test_full_encryption_adds_a_nonce_and_tag():
    out = encrypt_full(TEXT, random.Random(0))
    assert len(out) == len(TEXT) + 28
    assert calculate_shannon(out) > 7.9


def test_partial_encryption_only_changes_the_first_half():
    out = encrypt_partial(TEXT, random.Random(0))
    half = len(TEXT) // 2
    assert len(out) == len(TEXT)
    assert out[:half] != TEXT[:half]
    assert out[half:] == TEXT[half:]


def test_header_encryption_only_changes_the_header():
    out = encrypt_header(TEXT, random.Random(0))
    assert len(out) == len(TEXT)
    assert out[:HEADER_BYTES] != TEXT[:HEADER_BYTES]
    assert out[HEADER_BYTES:] == TEXT[HEADER_BYTES:]


def test_header_encryption_covers_all_of_a_short_file():
    short = TEXT[:1000]
    out = encrypt_header(short, random.Random(0))
    assert len(out) == len(short)
    assert calculate_shannon(out) > 7


def test_padded_encryption_puts_zeros_after_each_ciphertext_byte():
    out = encrypt_padded(TEXT, random.Random(0))
    ciphertext = encrypt_full(TEXT, random.Random(0))
    assert out[:: PAD + 1] == ciphertext
    for k in range(1, PAD + 1):
        assert out[k :: PAD + 1] == bytes(len(ciphertext))


@pytest.mark.parametrize("variant", VARIANTS)
def test_variants_are_reproducible_from_the_seed(variant: str):
    encrypt = VARIANTS[variant]
    assert encrypt(TEXT, random.Random(1)) == encrypt(TEXT, random.Random(1))
    assert encrypt(TEXT, random.Random(1)) != encrypt(TEXT, random.Random(2))


# Scoring


def test_score_files_labels_originals_and_encrypted_copies(tmp_path: Path):
    for category in ("A", "B"):
        (tmp_path / category).mkdir()
        for i in range(2):
            (tmp_path / category / f"{i}.txt").write_bytes(TEXT[: 500 * (i + 1)])
    (tmp_path / "A" / ".DS_Store").write_bytes(b"ignored")

    samples = score_files(tmp_path, frozenset({"B"}), random.Random(0))

    assert len(samples) == 4 * (1 + len(VARIANTS))
    originals = {s.file: s for s in samples if s.variant == ORIGINAL}
    assert set(originals) == {"A/0.txt", "A/1.txt", "B/0.txt", "B/1.txt"}
    assert originals["A/1.txt"].category == "A"
    assert originals["A/1.txt"].size == 1000
    assert not originals["A/0.txt"].encrypted
    assert originals["B/0.txt"].encrypted
    assert all(s.encrypted for s in samples if s.variant != ORIGINAL)


# Splitting


def test_split_keeps_each_file_with_its_copies():
    train, test = split_samples(corpus(), 0.7, random.Random(0))
    assert len(train) + len(test) == len(corpus())
    assert not {s.file for s in train} & {s.file for s in test}


def test_split_is_stratified_by_category():
    train, _ = split_samples(corpus(), 0.7, random.Random(0))
    files = {(s.category, s.file) for s in train}
    assert sum(category == "a" for category, _ in files) == 7
    assert sum(category == "b" for category, _ in files) == 14


def test_split_depends_only_on_the_seed():
    def train_files(seed: int) -> set[str]:
        return {s.file for s in split_samples(corpus(), 0.7, random.Random(seed))[0]}

    assert train_files(0) == train_files(0)
    assert train_files(0) != train_files(1)


@pytest.mark.parametrize("fraction", [0, 1, 1.5])
def test_split_rejects_a_fraction_outside_zero_to_one(fraction: float):
    with pytest.raises(ValueError):
        split_samples(corpus(), fraction, random.Random(0))


# Thresholds


def test_threshold_lands_in_the_middle_of_a_clean_gap():
    samples = [sample(v, False) for v in (1, 2, 3)] + [sample(v, True) for v in (7, 8)]
    assert pick_threshold(samples, SHANNON) == 5.0


def test_low_score_threshold_flags_values_below_it():
    samples = [sample(v, True) for v in (1, 2)] + [sample(v, False) for v in (7, 8, 9)]
    threshold = pick_threshold(samples, DAA)
    assert threshold == 4.5

    metrics = evaluate(samples, DAA, threshold)
    assert (metrics.true_positives, metrics.false_positives) == (2, 0)


def test_threshold_weighs_a_miss_by_how_few_encrypted_samples_there_are():
    # Any threshold misses the encrypted 9.5 or flags the benign 10. Missing 1 of 2 encrypted
    # samples costs more balanced accuracy than flagging 1 of 10 benign ones
    benign = [sample(v, False) for v in range(1, 11)]
    encrypted = [sample(9.5, True), sample(20, True)]
    assert pick_threshold(benign + encrypted, SHANNON) == 9.25


def test_threshold_ties_go_to_the_widest_gap():
    # Flagging above 0.5 or above 6.5 both give a balanced accuracy of 0.75
    samples = [sample(0, False), sample(1, True), sample(3, False), sample(10, True)]
    assert pick_threshold(samples, SHANNON) == 6.5


def test_threshold_ignores_nan_scores():
    samples = [sample(v, False) for v in (1, 2, 3)] + [sample(v, True) for v in (7, 8)]
    assert pick_threshold(samples + [sample(math.nan, True)], SHANNON) == 5.0


def test_threshold_needs_both_classes():
    with pytest.raises(ValueError):
        pick_threshold([sample(v, False) for v in (1, 2, 3)], SHANNON)


def test_evaluate_counts_and_rates():
    samples = [sample(1, False), sample(6, False), sample(7, True), sample(2, True)]
    metrics = evaluate(samples, SHANNON, 5.0)
    assert (
        metrics.true_positives,
        metrics.false_negatives,
        metrics.false_positives,
        metrics.true_negatives,
    ) == (1, 1, 1, 1)
    assert metrics.miss_rate == metrics.false_alarm_rate == 0.5
    assert metrics.balanced_accuracy == 0.5


def test_evaluate_counts_a_nan_score_as_not_flagged():
    metrics = evaluate([sample(math.nan, True), sample(1, False)], SHANNON, 5.0)
    assert metrics.false_negatives == 1
