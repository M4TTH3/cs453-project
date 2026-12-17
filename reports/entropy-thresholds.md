# Choosing Shannon and DAA thresholds with train/test splits

December 16, 2026

## Summary

We now pick the per-file Shannon entropy and DAA thresholds from data instead of by eye. Every file
in `data/` is used as a benign sample and is encrypted four different ways to make ransomware-like
samples. Each threshold is then chosen on a training set and measured on a held-out test set,
repeated over 10 random splits.

DAA works far better than Shannon entropy. On the test sets, DAA wrongly flags 0.8% of benign files
and catches every encrypted file except the padded ones. Shannon entropy flags every PNG, every
encrypted 7z archive and about a fifth of DOC files. Padded encryption, which adds zero bytes to
lower entropy, gets past both scores every time.

| Score | Threshold (mean ± sd) | Test balanced accuracy | Encrypted files missed | Benign files flagged |
|---|---:|---:|---:|---:|
| Shannon entropy (flag at or above) | 5.86 ± 0.02 | 0.684 ± 0.007 | 26.4% | 36.7% |
| DAA (flag at or below) | 55.7 ± 3.3 | 0.871 ± 0.003 | 25.0% | 0.8% |

## What changed

| File | Change |
|---|---|
| `src/tune_thresholds.py` | New script: builds the encrypted samples, scores everything, runs the splits and picks the thresholds |
| `tests/test_entropy_analysis.py` | New unit tests for the existing Shannon and DAA functions |
| `tests/test_tune_thresholds.py` | New unit tests for the script |
| `pyproject.toml`, `uv.lock` | pytest added as a dev dependency, with a pytest config so tests can import from `src/` |

Nothing else was modified. The detectors, simulator, mutators and scenarios are unchanged, and
`RunningEntropyDetector` still uses its hardcoded 0.1 threshold. This work only covers the per-file
scores that `score_dataset.py` computes.

## Method

### Benign samples

All 440 files in `data/` are benign samples: 100 each of TXT, CSV, DOC and PNG, plus 40
password-protected 7z archives. We count the 7z archives as benign because the proposal treats
users encrypting their own files as legitimate activity that must not be flagged. It names the 7z
set as the hardest false-positive case. The effect of labelling them encrypted instead is covered
under [Alternative labelling](#alternative-labelling-7z-archives-as-encrypted).

### Encrypted samples

The dataset has no ransomware-encrypted files, so the script makes them. Each benign file gets four
encrypted copies, made in memory and modelled on our encrypting mutators:

| Variant | What is encrypted | Modelled on |
|---|---|---|
| Full | The whole file, AES-GCM, with the nonce and tag added (28 extra bytes) | `BasicSymmetricEncryptionOverwrite` |
| Partial | The first half of the file, AES-CTR, rest unchanged | `PartialEncryption` |
| Header | The first 64 KB, AES-CTR, rest unchanged | `ContiLikeEncryption` on mid-sized files |
| Padded | The whole file, AES-GCM, with two zero bytes after every encrypted byte | `PaddedEncryption` |

That gives 440 benign and 1,760 encrypted samples. All four variants are trained on together.

### Scores

- **Shannon entropy** is measured over the whole file, in bits per byte. It is 8 for random data
  and lower for structured data, so a file is flagged when its entropy is **at or above** the
  threshold.
- **DAA** (Differential Area Analysis, Davies et al. 2021) only looks at the first 192 bytes. It
  measures the entropy of the first 8, 16, …, 192 bytes and adds up how far each value falls below
  what random bytes of that length would give. A random header scores near 0 and a structured one
  scores high, so a file is flagged when its DAA is **at or below** the threshold.

### Splits and threshold selection

For each of 10 random seeds:

1. Within each category, 70% of the files go to training and 30% to testing (28 and 12 of the 7z
   files, 70 and 30 of the others). A file and its four encrypted copies always land on the same
   side, so the test set never contains a copy of a training file.
2. Each threshold is set to maximize **balanced accuracy** on the training set. Balanced accuracy is
   the average of the share of encrypted samples flagged and the share of benign samples passed.
   It's used because encrypted samples outnumber benign ones four to one, and plain accuracy would
   mostly reward catching encrypted files.
3. Candidate thresholds sit halfway between neighbouring scores, so the threshold lands in the
   middle of a gap. When two candidates tie, the one in the wider gap wins.
4. The threshold is measured on the test set: balanced accuracy, the share of encrypted files
   missed, and the share of benign files flagged.

Each test set holds 132 benign files and their 528 encrypted copies. A single wrongly flagged benign
file is therefore 0.8% of a test set.

The script is deterministic. Encryption keys come from a random generator seeded with `--seed`, and
split *i* uses seed `--seed + i`, so a rerun produces an identical CSV.

## Results

All results below use seeds 0 to 9 and the default settings, unless stated otherwise.

### Where the errors come from

Share of benign test files flagged, by category (pooled over all 10 splits):

| Category | Shannon entropy | DAA |
|---|---:|---:|
| 7z (encrypted archives) | 100% | 0% |
| CSV | 0% | 0% |
| DOC | 21.3% | 0% |
| PNG | 100% | 0% |
| TXT | 0% | 3.3% |

Share of encrypted test files missed, by variant:

| Variant | Shannon entropy | DAA |
|---|---:|---:|
| Full | 0% | 0% |
| Partial | 2.8% | 0% |
| Header | 3.0% | 0% |
| Padded | 100% | 100% |

Padded copies are a quarter of the encrypted samples, so they account for almost all of the
"missed" figure for both scores. DAA's 25.0% is the padded copies and nothing else.

### Score ranges

Minimum, median and maximum score of each group over all files. This explains the tables above.

| Group | Shannon entropy | DAA |
|---|---|---|
| Benign 7z | 8.00 / 8.00 / 8.00 | 77.5 / 91.1 / 122.4 |
| Benign CSV | 4.24 / 5.24 / 5.47 | 91.1 / 292.0 / 451.0 |
| Benign DOC | 2.31 / 4.96 / 7.96 | 632.9 / 706.4 / 715.6 |
| Benign PNG | 7.96 / 7.98 / 8.00 | 147.1 / 159.7 / 271.9 |
| Benign TXT | 2.12 / 4.64 / 5.12 | 16.6 / 303.8 / 933.8 |
| Encrypted, full | 5.89 / 8.00 / 8.00 | −24.3 / −0.8 / 21.6 |
| Encrypted, partial | 4.79 / 7.12 / 8.00 | −26.1 / 0.2 / 48.0 |
| Encrypted, header | 3.16 / 7.98 / 8.00 | −31.6 / −1.1 / 25.3 |
| Encrypted, padded | 2.89 / 3.57 / 3.57 | 635.2 / 642.5 / 669.4 |

- **Shannon entropy can't separate the high-entropy formats.** PNGs and 7z archives score 7.96 to
  8.00, the same as fully encrypted files. Partially encrypted files score as low as 4.79, so
  catching them pulls the threshold down to about 5.86. That is low enough to flag the
  higher-entropy DOC files, which reach 7.96.
- **DAA leaves a wide gap.** Every full and header-only copy scores 25.3 or less, and every benign
  file except three tiny text files scores 77.5 or more.
- **Padded encryption looks benign to both scores.** Its Shannon entropy (3.57) is in the range of
  ordinary text, and its DAA (635 to 669) is in the range of DOC files.

### Stability

- **Thresholds across splits.** The Shannon threshold stays between 5.82 and 5.88. The DAA
  threshold ranges from 48.7 to 62.8 because it lands halfway between the highest encrypted score
  in the training set (up to 48.0, a half-encrypted small file) and the lowest benign score above it.
  That benign score is 63.7 when a 73-byte text file is in the training set, and 77.5 (a 7z archive)
  when it isn't. The test results barely move either way.
- **Training and test agree.** On every split, test balanced accuracy is within 0.022 of training
  balanced accuracy (Shannon 0.673 to 0.693 on test, DAA 0.867 to 0.875), so the thresholds are not
  overfitting.
- **Different seeds give the same picture.** Rerunning with seeds 100 to 109, which also uses new
  encryption keys, gives a Shannon threshold of 5.80 ± 0.07 (test balanced accuracy 0.681) and a DAA
  threshold of 53.8 ± 5.2 (test balanced accuracy 0.873, 0.5% of benign files flagged).

### Alternative labelling: 7z archives as encrypted

If the 7z archives count as encrypted (`--encrypted-category 7ZIP-ENCRYPTED-tiny`):

| Score | Threshold (mean ± sd) | Test balanced accuracy | Encrypted files missed | Benign files flagged |
|---|---:|---:|---:|---:|
| Shannon entropy | 5.86 ± 0.02 | 0.719 ± 0.008 | 25.9% | 30.3% |
| DAA | 123.4 ± 3.6 | 0.868 ± 0.005 | 24.5% | 1.8% |

Shannon entropy looks slightly better, because its 7z "false alarms" now count as correct, but it
still flags every PNG. DAA's threshold has to more than double to reach the 7z headers. That brings
it within about 24 points of the PNGs (lowest 147.1) and adds false alarms on some CSV and TXT
files. Since the proposal treats user-encrypted archives as legitimate, we keep them benign.

## Discussion

**DAA works because of headers, not intent.** Legitimate encryption tools such as 7z wrap the
ciphertext in a file format with a readable header, while ransomware overwrites the file from the
first byte. DAA only looks at the header, so it catches exactly that difference. Whole-file Shannon
entropy can't: an encrypted archive, a compressed image and a ransomware-encrypted file all score
about 8.

**Padded encryption beats both scores.** Adding two zero bytes after each encrypted byte brings
entropy down to the level of ordinary files, both across the whole file and in the header. Catching
it would need a different measure, such as ignoring the padding bytes or checking whether bytes
follow a regular pattern. Changing the threshold can't fix it.

**Small files are the main weakness of DAA.** DAA's only false alarms are the 39-byte and 63-byte
text files (DAA 16.6 and 24.2). These are scored over fewer than 192 bytes, as the `daa.py`
docstring warns, and fall inside the encrypted range. A separate threshold for files under 192 bytes
would remove them. We left that out because it affects 2 of 440 files.

## Limitations

- **Simulated ransomware.** The encrypted files are idealized: random from the first byte, with
  nothing appended. Real ransomware families sometimes leave the header intact, append key material
  or ransom data, or leave blocks of zeros (Phobos, per the DAA paper).
- **No header-preserving variant.** Ransomware that skips the first few hundred bytes would beat
  DAA. None of our variants test this.
- **Small dataset.** There are 440 files in five formats, and only 40 7z archives. Thresholds may
  not carry over to other formats, for example ZIP-based Office files or JPEGs.
- **Variants trained together.** One threshold covers all four variants. A threshold tuned only on
  fully encrypted files would sit higher for Shannon entropy and flag fewer DOC files.
- **Per-file scores only.** This does not tune `RunningEntropyDetector`, which compares entropy
  between a process's reads and writes during a simulation.

## Reproducing

Inside the Docker container (`just up` first):

```bash
# Main results: seeds 0-9, written to results/thresholds.csv
just run 'python src/tune_thresholds.py'

# Different seeds
just run 'python src/tune_thresholds.py --seed 100 --out results/thresholds-seed100.csv'

# 7z archives labelled encrypted
just run 'python src/tune_thresholds.py --encrypted-category 7ZIP-ENCRYPTED-tiny --out results/thresholds-7z-encrypted.csv'

# Unit tests
just run pytest
```

Each run takes about 10 seconds. The CSV has one row per split and score (`seed`, `score`,
`threshold`, training and test balanced accuracy, test miss rate, test false-alarm rate). The
averages and breakdowns above are printed to the terminal. `results/` is gitignored, so the CSVs are
not committed.

## Unit tests

There are 34 unit tests, all passing:

- **Shannon entropy:** zero for empty or constant data, 1 bit for two equally common values, 8 bits
  when all 256 byte values appear once, and unaffected by byte order.
- **DAA:** the expected entropy of one and two random bytes, constant data scoring the full area
  under the random curve, random data scoring lower than text, only the first 192 bytes counting,
  NaN for input too short to score, and an error for an invalid step size.
- **Encrypted variants:** each one changes exactly the part of the file it should and is
  reproducible from its seed.
- **Labelling:** originals and copies get the right labels, and hidden files such as `.DS_Store` are
  skipped.
- **Splitting:** a file and its copies always stay together, each category keeps its 70/30 share,
  the result depends only on the seed, and invalid fractions are rejected.
- **Threshold selection:** the threshold lands in the middle of a clean gap, works in both
  directions, weighs misses and false alarms by balanced accuracy, breaks ties toward the wider gap,
  ignores NaN scores, and needs both classes present.
- **Metrics:** the counts and rates are correct, and a NaN score counts as not flagged.
