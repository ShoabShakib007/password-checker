#!/usr/bin/env python3
"""
Password strength checker + data breach lookup.

1. Estimates strength from length and character variety (entropy), with
   penalties for the shortcuts attackers exploit: common words (including
   leetspeak like P@ssw0rd), repeated characters (aaaa) and sequences (1234).
2. Checks whether the password has appeared in known data breaches using
   the Have I Been Pwned "Pwned Passwords" API.

Privacy: the password is NEVER sent anywhere. We SHA-1 hash it locally and
send only the first 5 characters of the hash (k-anonymity). The API returns
every leaked hash starting with those 5 characters, and we compare the rest
on our own machine.

Usage:
    python password_checker.py          (prompts with hidden input)
"""

import getpass
import hashlib
import math
import re
import sys
import urllib.request

COMMON_WORDS = [
    "password", "passw0rd", "qwerty", "asdf", "letmein", "welcome", "admin",
    "iloveyou", "abc123", "monkey", "dragon", "football", "baseball",
    "sunshine", "princess", "master", "shadow", "superman", "trustno1",
    "login", "hello", "freedom", "whatever", "starwars",
]

# Leetspeak substitutions attackers' tools undo automatically.
LEET = str.maketrans({"@": "a", "4": "a", "0": "o", "1": "i", "!": "i",
                      "3": "e", "$": "s", "5": "s", "7": "t", "+": "t"})

# Bits we give a common word: attackers try a few thousand of these first,
# so the whole word is worth about log2(10,000) ~ 13 bits, not 7 per letter.
COMMON_WORD_BITS = 13

# Rough guess: 10 billion guesses/second (a decent GPU rig vs. a fast hash).
GUESSES_PER_SECOND = 1e10


def charset_size(pw: str) -> int:
    size = 0
    if re.search(r"[a-z]", pw):
        size += 26
    if re.search(r"[A-Z]", pw):
        size += 26
    if re.search(r"[0-9]", pw):
        size += 10
    if re.search(r"[^a-zA-Z0-9]", pw):
        size += 33
    return size


def find_common_words(pw: str) -> list[tuple[int, int]]:
    """Return (start, end) spans of common words, also catching leetspeak."""
    normal = pw.lower().translate(LEET)
    spans = []
    # Longest words first so "password" wins over "pass"-like overlaps.
    for word in sorted(COMMON_WORDS, key=len, reverse=True):
        # Normalise the word the same way, so 'abc123' and 'trustno1' match.
        for m in re.finditer(re.escape(word.translate(LEET)), normal):
            if not any(s < m.end() and m.start() < e for s, e in spans):
                spans.append((m.start(), m.end()))
    return sorted(spans)


def effective_length(chars: str) -> int:
    """
    Count characters, but don't reward lazy patterns:
    'aaaa' counts as 1 char, 'abcdef' / '123456' / '9876' as 2.
    """
    count = 0
    prev_diff = None
    for i, ch in enumerate(chars):
        if i == 0:
            count += 1
            continue
        diff = ord(ch) - ord(chars[i - 1])
        repeated = diff == 0
        continues_sequence = abs(diff) == 1 and diff == prev_diff
        if not (repeated or continues_sequence):
            count += 1
        prev_diff = diff
    return count


def entropy_bits(pw: str) -> float:
    """
    Entropy = effective length x log2(possible characters), plus a small
    fixed amount for each common word found. Higher is better.
    """
    spans = find_common_words(pw)
    # Split the password into the parts that are NOT common words.
    pieces, last = [], 0
    for start, end in spans:
        pieces.append(pw[last:start])
        last = end
    pieces.append(pw[last:])
    rest = "".join(pieces)

    size = charset_size(rest)
    bits = sum(effective_length(p) for p in pieces) * math.log2(size) if size else 0.0
    bits += COMMON_WORD_BITS * len(spans)

    # A password made of only a couple of distinct characters is weak however
    # long it is (e.g. 'abababab'), so cap it by how many unique chars it uses.
    unique = len(set(pw))
    if unique <= 3:
        bits = min(bits, unique * 2 * math.log2(max(charset_size(pw), 2)))
    return bits


def human_time(seconds: float) -> str:
    units = [("years", 31_536_000), ("days", 86_400), ("hours", 3_600),
             ("minutes", 60), ("seconds", 1)]
    if seconds < 1:
        return "instantly"
    if seconds > 31_536_000 * 1e6:
        return "millions of years+"
    for name, size in units:
        if seconds >= size:
            return f"about {seconds / size:,.0f} {name}"
    return "instantly"


def crack_seconds(bits: float) -> float:
    """Average brute-force time. Capped so huge passwords can't overflow."""
    return (2 ** min(bits, 1000)) / 2 / GUESSES_PER_SECOND


def weaknesses(pw: str) -> list[str]:
    tips = []
    if len(pw) < 12:
        tips.append("Use at least 12 characters (a passphrase is easiest).")
    if not re.search(r"[A-Z]", pw):
        tips.append("Add uppercase letters.")
    if not re.search(r"[a-z]", pw):
        tips.append("Add lowercase letters.")
    if not re.search(r"[0-9]", pw):
        tips.append("Add numbers.")
    if not re.search(r"[^a-zA-Z0-9]", pw):
        tips.append("Add symbols like ! @ # $.")
    if re.search(r"(.)\1\1", pw):
        tips.append("Avoid repeating the same character 3+ times.")
    if effective_length(pw) < len(pw) - 2:
        tips.append("Avoid sequences like 1234 or abcd.")
    if find_common_words(pw):
        tips.append("Contains a common word (even with @ or 0 swapped in) - "
                    "attackers try these first.")
    return tips


def rating(bits: float, breached: bool) -> str:
    if breached or bits < 28:
        return "VERY WEAK"
    if bits < 40:
        return "WEAK"
    if bits < 60:
        return "OK"
    if bits < 80:
        return "STRONG"
    return "VERY STRONG"


def breach_count(pw: str):
    """
    Return how many times pw has been seen in data breaches,
    or None if the breach database couldn't be reached.
    """
    sha1 = hashlib.sha1(pw.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    req = urllib.request.Request(
        f"https://api.pwnedpasswords.com/range/{prefix}",
        headers={"User-Agent": "password-checker-student-project"},
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            body = resp.read().decode()
    except OSError:  # covers no internet, timeouts, resets, HTTP errors
        return None
    for line in body.splitlines():
        hash_suffix, _, count = line.strip().partition(":")
        if hash_suffix == suffix:
            try:
                return int(count)
            except ValueError:
                return None
    return 0


def check(pw: str) -> None:
    bits = entropy_bits(pw)
    count = breach_count(pw)
    breached = bool(count)

    print(f"\nLength:          {len(pw)}")
    print(f"Entropy:         {bits:.1f} bits")
    if breached:
        print("Time to crack:   instantly (it's already in attackers' wordlists)")
    else:
        print(f"Time to crack:   {human_time(crack_seconds(bits))}"
              " (brute force estimate)")

    if count is None:
        print("Breach check:    skipped (couldn't reach the breach database)")
    elif breached:
        print(f"Breach check:    seen {count:,} times in data breaches - "
              "never use this password!")
    else:
        print("Breach check:    not found in known breaches")

    print(f"Rating:          {rating(bits, breached)}")

    tips = weaknesses(pw)
    if tips:
        print("\nHow to improve:")
        for t in tips:
            print(f"  - {t}")


def main() -> int:
    try:
        pw = getpass.getpass("Enter a password to check (input hidden): ")
    except (KeyboardInterrupt, EOFError):
        print()
        return 1
    if not pw:
        print("[!] No password entered.")
        return 1
    check(pw)
    return 0


if __name__ == "__main__":
    sys.exit(main())
