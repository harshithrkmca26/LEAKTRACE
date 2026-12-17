import unittest

from fastapi import HTTPException

from sentinel.config import Settings
from sentinel.security import require_device_writer, require_roles


class RoleAndDeviceAuthorizationTests(unittest.TestCase):
    def test_device_identity_cannot_use_human_admin_role(self) -> None:
        guard = require_roles("security_admin")
        with self.assertRaises(HTTPException) as raised:
            guard({"client_type": "device", "roles": ["security_admin"]})
        self.assertEqual(raised.exception.status_code, 403)

    def test_human_role_must_be_explicitly_allowed(self) -> None:
        guard = require_roles("security_admin")
        self.assertEqual(guard({"client_type": "user", "roles": ["security_admin"]})["client_type"], "user")
        with self.assertRaises(HTTPException):
            guard({"client_type": "user", "roles": ["department_manager"]})

    def test_device_ingest_requires_device_type_and_scope(self) -> None:
        guard = require_device_writer
        accepted = guard({"client_type": "device", "scope": "endpoint:write alerts:read"})
        self.assertEqual(accepted["client_type"], "device")
        with self.assertRaises(HTTPException):
            guard({"client_type": "user", "scope": "endpoint:write"})
        with self.assertRaises(HTTPException):
            guard({"client_type": "device", "scope": None})

    def test_session_lifetime_is_bounded_and_https_is_required_for_oidc(self) -> None:
        settings = Settings(
            database_url=None,
            oidc_jwks_url="https://id.example.test/jwks",
            oidc_issuer="https://id.example.test/",
            oidc_audience="sentinel-api",
            oidc_mfa_amr=frozenset({"mfa"}),
            session_max_hours=8,
        )
        self.assertTrue(settings.oidc_configured)
        self.assertFalse(
            Settings(
                database_url=None,
                oidc_jwks_url="http://id.example.test/jwks",
                oidc_issuer="https://id.example.test/",
                oidc_audience="sentinel-api",
                oidc_mfa_amr=frozenset({"mfa"}),
                session_max_hours=8,
            ).oidc_configured
        )
        with self.assertRaises(ValueError):
            Settings(
                database_url=None,
                oidc_jwks_url=None,
                oidc_issuer=None,
                oidc_audience=None,
                oidc_mfa_amr=frozenset({"mfa"}),
                session_max_hours=0,
            )


if __name__ == "__main__":
    unittest.main()
