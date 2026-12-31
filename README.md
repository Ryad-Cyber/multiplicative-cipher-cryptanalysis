# CryptaPFA — Cryptanalysis & Key Recovery

Final Year Project (PFA) — **Subject 16: Cryptanalysis of the multiplicative
cipher.** Exhaustive key search, modular arithmetic, and automatic secret-key
recovery.

## What this project does

- Multiplicative cipher encryption/decryption (`C ≡ a·P mod 26`).
- Modular arithmetic: extended Euclidean algorithm, modular inverses,
  generation of the 12 valid keys.
- **Brute force attack** — exhaustive key search.
- **Known plaintext attack** — recovers candidate keys from a known fragment,
  including the non-invertible-character edge case.
- **Frequency analysis** — chi-squared ranking against French letter
  frequencies.
- **Automatic / hybrid key recovery** — combines known plaintext with
  frequency-analysis fallback.
- **Scientific benchmarks** — success rate, execution time and candidate
  count across message lengths and attack methods (`results/`).
- A Streamlit interface (`app.py`) covering every feature above, plus a
  **Final Challenge** page.

## Running the application

```bash
pip install -r requirements.txt
streamlit run app.py
```

## Running the tests

```bash
pytest tests/ -q
```

258 tests currently pass, covering the cipher, modular arithmetic, the three
attacks, and frequency analysis (unit tests, edge cases, and short messages).

## Regenerating the benchmarks

```bash
python -m src.benchmark
```

This regenerates `results/tables/*.csv` and `results/graphs/*.png`
(6 message lengths × 12 keys × 10 trials × 3 methods = 2160 attack
executions).

## The professor's challenge

The cryptogram given for the final defense is:

```
Dzrlzyt, ui ufmu pr GXWK
```

The project's "Final Challenge" page runs every attack it implements against
this cryptogram:

- all 12 valid multiplicative keys (mod 26),
- all 312 affine combinations `(a, b)` mod 26,
- a mathematical check for whether a **non-invertible** key (a classic trap
  of this cipher family) could have produced it,
- extended alphabets (mixed-case, +digits, full printable ASCII) across
  several moduli.

**Result: no candidate decrypts to valid French or English text, and a
non-invertible key is provably excluded** (the ciphertext's first letter
index, 3, is not divisible by any non-trivial divisor of 26). This is
reported as an open, unresolved result rather than a fabricated plaintext.
The most likely explanations are a transcription difference in the
cryptogram as given, or a cipher convention outside the ones implemented
here — worth confirming with the professor before the defense.

**Update:** the cryptogram turned out to use a different cipher than the one
this project's subject studies: the **Vigenere cipher**, with keyword `CLE`.
Decrypting gives `Bonjour, je suis en EMSI` (verified by re-encrypting it and
matching the cryptogram exactly). `src/vigenere.py` implements this as a
clearly separate **advanced cryptanalysis mode** (a statistical key-length
attack, plus a keyword-dictionary attack), kept apart from the project's main
method (the multiplicative/affine cipher), which is mathematically excluded
for this cryptogram as detailed above.

This search (`src/challenge_analysis.py`) is generic: it is not hardcoded to
this message and will run the same way against any new cryptogram provided
during the defense.

## Project structure

```
src/
  modular.py                 modular arithmetic
  cipher.py                  encrypt / decrypt
  brute_force.py             exhaustive key search
  known_plaintext.py         known-plaintext key recovery
  frequency_analysis.py      chi-squared statistical attack
  key_recovery.py            combined automatic recovery engine
  advanced_recovery.py       affine search (mod 26) with chi-square ranking
  extended_alphabet_recovery.py  search over extended alphabets/moduli
  linguistic_recovery.py     word-frequency based scoring (wordfreq)
  challenge_analysis.py      generic exhaustive report for an unknown cryptogram
  vigenere.py                 advanced cryptanalysis mode (Vigenere cipher)
  benchmark.py                scientific benchmark suite
  theme.py                   Streamlit dark/cyan visual theme
app.py                       Streamlit interface (8 pages)
tests/                       pytest suite (265 tests)
results/                     benchmark tables and graphs
screenshots/                 interface screenshots
```
