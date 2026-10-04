import socket
import unittest

from security import ResponseTooLarge, UnsafeTarget, read_limited, validate_public_target


PUBLIC_IP = "93.184.216.34"


def public_resolver(host, port, type=socket.SOCK_STREAM):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (PUBLIC_IP, port))]


def private_resolver(host, port, type=socket.SOCK_STREAM):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]


class TargetValidationTests(unittest.TestCase):
    def test_accepts_allowlisted_public_host(self):
        validate_public_target(
            "https://www.instagram.com/example/",
            frozenset({"instagram.com"}),
            public_resolver,
        )

    def test_rejects_host_outside_allowlist(self):
        with self.assertRaises(UnsafeTarget):
            validate_public_target(
                "https://attacker.example/",
                frozenset({"instagram.com"}),
                public_resolver,
            )

    def test_rejects_private_resolution(self):
        with self.assertRaises(UnsafeTarget):
            validate_public_target(
                "https://www.instagram.com/example/",
                frozenset({"instagram.com"}),
                private_resolver,
            )

    def test_rejects_credentials_and_non_http_schemes(self):
        for target in ("file:///etc/passwd", "https://user:pass@www.instagram.com/"):
            with self.subTest(target=target), self.assertRaises(UnsafeTarget):
                validate_public_target(target, frozenset({"instagram.com"}), public_resolver)

    def test_response_limit_is_enforced(self):
        with self.assertRaises(ResponseTooLarge):
            read_limited([b"1234", b"5678"], 7)


if __name__ == "__main__":
    unittest.main()
