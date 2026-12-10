"""
Unit tests for QM-5 - Customer Registration with Email Verification.
Run with:  python -m unittest -v test_auth.py
"""

import time
import unittest

from auth_service import AuthService, RegistrationError, TOKEN_TTL_SECONDS


class TestRegistration(unittest.TestCase):
    def setUp(self):
        self.sent = []
        self.service = AuthService(email_sender=lambda to, t: self.sent.append((to, t)))

    def test_successful_registration_sends_verification_email(self):
        token = self.service.register("Ali@Example.com", "Str0ngPass!")
        self.assertEqual(self.sent, [("ali@example.com", token)])
        self.assertFalse(self.service.get_customer("ali@example.com").is_verified)

    def test_password_is_hashed_not_stored_in_plaintext(self):
        self.service.register("sara@example.com", "Str0ngPass!")
        customer = self.service.get_customer("sara@example.com")
        self.assertNotEqual(customer.password_hash, "Str0ngPass!")
        self.assertEqual(len(customer.password_hash), 64)  # SHA-256 hex digest

    def test_duplicate_email_rejected(self):
        self.service.register("dup@example.com", "Str0ngPass!")
        with self.assertRaises(RegistrationError):
            self.service.register("DUP@example.com", "AnotherPass1")

    def test_invalid_email_rejected(self):
        with self.assertRaises(RegistrationError):
            self.service.register("not-an-email", "Str0ngPass!")

    def test_weak_password_rejected(self):
        with self.assertRaises(RegistrationError):
            self.service.register("weak@example.com", "short")


class TestEmailVerification(unittest.TestCase):
    def setUp(self):
        self.service = AuthService()
        self.token = self.service.register("user@example.com", "Str0ngPass!")

    def test_valid_token_activates_account(self):
        self.assertTrue(self.service.verify_email(self.token))
        self.assertTrue(self.service.login("user@example.com", "Str0ngPass!"))

    def test_token_is_single_use(self):
        self.service.verify_email(self.token)
        with self.assertRaises(RegistrationError):
            self.service.verify_email(self.token)

    def test_expired_token_rejected(self):
        with self.assertRaises(RegistrationError):
            self.service.verify_email(self.token, now=time.time() + TOKEN_TTL_SECONDS + 1)

    def test_login_blocked_until_verified(self):
        with self.assertRaises(RegistrationError):
            self.service.login("user@example.com", "Str0ngPass!")

    def test_wrong_password_fails_login(self):
        self.service.verify_email(self.token)
        self.assertFalse(self.service.login("user@example.com", "WrongPass!"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
