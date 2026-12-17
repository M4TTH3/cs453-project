import math
import random

import pytest

from entropy_analysis import calculate_daa, calculate_shannon
from entropy_analysis.daa import MAX_LENGTH, STEP, random_entropy

TEXT = b"the quick brown fox jumps over the lazy dog\n" * 10


def test_shannon_of_empty_or_constant_data_is_zero():
    assert calculate_shannon(b"") == 0.0
    assert calculate_shannon(b"a" * 100) == 0.0


def test_shannon_of_two_equally_common_values_is_one_bit():
    assert calculate_shannon(b"ab" * 50) == pytest.approx(1.0)


def test_shannon_of_every_byte_value_once_is_eight_bits():
    assert calculate_shannon(bytes(range(256))) == pytest.approx(8.0)


def test_shannon_ignores_byte_order():
    data = random.Random(0).randbytes(1000)
    assert calculate_shannon(data) == pytest.approx(calculate_shannon(data[::-1]))


def test_random_entropy_of_one_and_two_bytes():
    assert random_entropy(1) == 0.0
    # Two random bytes differ with probability 255/256, giving 1 bit, and are otherwise equal
    assert random_entropy(2) == pytest.approx(255 / 256)


def test_daa_of_constant_data_is_the_area_under_the_random_curve():
    reference = [random_entropy(n) for n in range(STEP, MAX_LENGTH + 1, STEP)]
    area = STEP / 2 * (reference[0] + 2 * sum(reference[1:-1]) + reference[-1])
    assert calculate_daa(bytes(MAX_LENGTH)) == pytest.approx(area)


def test_daa_is_lower_for_random_data_than_text():
    assert calculate_daa(random.Random(0).randbytes(MAX_LENGTH)) < calculate_daa(TEXT)


def test_daa_only_reads_the_first_max_length_bytes():
    data = random.Random(0).randbytes(MAX_LENGTH)
    assert calculate_daa(data + bytes(1000)) == calculate_daa(data)


def test_daa_is_nan_with_fewer_than_two_sample_points():
    assert math.isnan(calculate_daa(TEXT[: 2 * STEP - 1]))
    assert not math.isnan(calculate_daa(TEXT[: 2 * STEP]))


def test_daa_rejects_a_non_positive_step():
    with pytest.raises(ValueError):
        calculate_daa(TEXT, step=0)
