# 🔐 Password Strength & Breach Checker

[![tests](https://github.com/ShoabShakib007/password-checker/actions/workflows/tests.yml/badge.svg)](https://github.com/ShoabShakib007/password-checker/actions/workflows/tests.yml) ![Python](https://img.shields.io/badge/python-3.10%2B-blue) ![License: MIT](https://img.shields.io/badge/license-MIT-green)

A command-line tool that rates password strength, estimates how long it would take to crack, and checks whether the password has appeared in real-world data breaches, **without ever sending the password over the internet**.

## Features
- Entropy-based strength rating (Very Weak to Very Strong)
- Estimated brute-force crack time
- Detection of common words, **including leetspeak** (`P@ssw0rd` is caught as `password`)
- Penalties for repeated characters (`aaaa`) and sequences (`1234`, `abcd`)
- Breach lookup using the [Have I Been Pwned](https://haveibeenpwned.com/Passwords) Pwned Passwords API
- Privacy-preserving **k-anonymity** lookup
- Hidden input so the password isn't shown on screen
- Practical tips for improving the password

## Usage
```bash
python password_checker.py
```

### Example output (numbers will vary)
```
Enter a password to check (input hidden):

Length:          11
Entropy:         56.9 bits
Time to crack:   instantly (it's already in attackers' wordlists)
Breach check:    seen 251,682 times in data breaches - never use this password!
Rating:          VERY WEAK

How to improve:
  - Use at least 12 characters (a passphrase is easiest).
  - Add uppercase letters.
  - Add symbols like ! @ # $.
  - Contains a common word (even with @ or 0 swapped in) - attackers try these first.
```

## How the breach check stays private (k-anonymity)
1. The password is hashed locally with SHA-1, e.g. `CBFDAC6008F9CAB4083784CBD1874F76618D2A97`.
2. Only the **first 5 characters** (`CBFDA`) are sent to the API.
3. The API returns hundreds of leaked hash suffixes that start with that prefix.
4. The tool compares the rest of the hash **on your machine**.

The server never learns the password, or even its full hash.

## How strength is calculated
`Entropy = length × log2(character set size)`

The character set grows with lowercase (26), uppercase (26), digits (10) and symbols (~33). Crack time assumes an attacker making 10 billion guesses per second.

Plain entropy is easy to fool (`aaaaaaaaaaaaaaaaaaaa` would score 94 bits!), so the checker adjusts for how real attackers work:
- **Repeats and sequences** count as one or two characters, not twenty.
- **Common words** (after undoing leetspeak like `@`→`a`, `0`→`o`) are worth ~13 bits total, since cracking tools try wordlists first.
- **Passwords with only 2-3 distinct characters** are capped as very weak.
- **Leaked passwords** are always rated Very Weak, whatever their entropy.

This is still a simplified model. Production tools like [zxcvbn](https://github.com/dropbox/zxcvbn) use much bigger dictionaries and keyboard-pattern detection.

## Running the tests
```bash
python -m unittest discover -s tests -v
```
The tests use a fake version of the breach API, so they run offline.

## What I learned
- Password entropy and brute-force vs. dictionary attacks
- Cryptographic hashing (SHA-1) and why hashes are one-way
- Privacy-preserving API design (k-anonymity)
- Working with REST APIs using Python's standard library

## Requirements
Python 3.10+ (no external libraries). Internet access is needed for the breach check.
