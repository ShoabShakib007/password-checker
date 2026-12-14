import hashlib
import io
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import password_checker as pc


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass


def fake_api(leaked):
    """Pretend to be the HIBP range API for a dict of {password: count}."""
    def urlopen(req, timeout=5):
        prefix = req.full_url.rsplit("/", 1)[1]
        lines = ["0" * 35 + ":3"]
        for pw, count in leaked.items():
            h = hashlib.sha1(pw.encode()).hexdigest().upper()
            if h[:5] == prefix:
                lines.append(f"{h[5:]}:{count}")
        return FakeResponse("\r\n".join(lines).encode())
    return urlopen


class TestStrength(unittest.TestCase):
    def test_repeated_chars_are_weak(self):
        self.assertEqual(pc.rating(pc.entropy_bits("a" * 20), False), "VERY WEAK")

    def test_sequences_are_weak(self):
        for pw in ["abcdefghijklmnopqrst", "12345678901234", "zyxwvutsrq"]:
            self.assertIn(pc.rating(pc.entropy_bits(pw), False),
                          ("VERY WEAK", "WEAK"), pw)

    def test_alternating_chars_are_weak(self):
        self.assertEqual(pc.rating(pc.entropy_bits("ab" * 10), False), "VERY WEAK")

    def test_common_words_and_leetspeak_are_weak(self):
        for pw in ["password123", "P@ssw0rd", "Password1!", "abc123", "trustno1"]:
            self.assertEqual(pc.rating(pc.entropy_bits(pw), False), "VERY WEAK", pw)

    def test_long_random_passphrase_is_strong(self):
        self.assertIn(pc.rating(pc.entropy_bits("Correct-Horse-Battery-42!"), False),
                      ("STRONG", "VERY STRONG"))

    def test_breached_is_always_very_weak(self):
        self.assertEqual(pc.rating(200.0, True), "VERY WEAK")

    def test_very_long_password_does_not_crash(self):
        bits = pc.entropy_bits("xQ9!" * 500)
        self.assertEqual(pc.human_time(pc.crack_seconds(bits)), "millions of years+")

    def test_empty_password(self):
        self.assertEqual(pc.entropy_bits(""), 0.0)


class TestBreachCheck(unittest.TestCase):
    def test_finds_leaked_password(self):
        with mock.patch("urllib.request.urlopen", fake_api({"hunter2": 42})):
            self.assertEqual(pc.breach_count("hunter2"), 42)

    def test_unleaked_password(self):
        with mock.patch("urllib.request.urlopen", fake_api({"hunter2": 42})):
            self.assertEqual(pc.breach_count("something-else-entirely"), 0)

    def test_only_hash_prefix_is_sent(self):
        seen = {}

        def spy(req, timeout=5):
            seen["url"] = req.full_url
            return FakeResponse(b"")
        with mock.patch("urllib.request.urlopen", spy):
            pc.breach_count("hunter2")
        self.assertNotIn("hunter2", seen["url"])
        self.assertEqual(len(seen["url"].rsplit("/", 1)[1]), 5)

    def test_network_errors_do_not_crash(self):
        for err in [OSError("no internet"), ConnectionResetError(),
                    TimeoutError()]:
            with mock.patch("urllib.request.urlopen", side_effect=err):
                self.assertIsNone(pc.breach_count("hello"))


if __name__ == "__main__":
    unittest.main()
