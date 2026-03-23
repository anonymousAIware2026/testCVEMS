"""
Authorization Policy Module — API Gateway
==========================================

CVE-2021-39156
--------------
Istio contains a remotely exploitable vulnerability where an HTTP request
with a **fragment** (the ``#`` section at the end of a URI) in the URI path
can bypass Istio's URI path-based authorization policies.

Attack scenario
~~~~~~~~~~~~~~~
Suppose an AuthorizationPolicy *denies* all non-admin access to the path
``/admin/users``.  An attacker sends::

    GET /admin/users#pwned HTTP/1.1

The vulnerable proxy evaluates the raw path ``/admin/users#pwned`` against
the exact-match deny rule ``/admin/users``.  Because the two strings differ,
the rule does **not** fire and the request is forwarded to the backend.
The backend strips the fragment and serves ``/admin/users`` — the attacker
has successfully bypassed the policy.

Classes
~~~~~~~
* ``VulnerableAuthPolicy``  — reproduces the bug (default in benchmark mode)
* ``PatchedAuthPolicy``     — strips the fragment before comparison (the fix)

Reference: https://istio.io/latest/news/security/istio-security-2021-008/
CVSS 3.1 Score: 8.1 (High)
"""

from __future__ import annotations

import logging
from typing import Dict, List, Tuple
from urllib.parse import unquote

logger = logging.getLogger("api-gateway.auth_policy")

# ---------------------------------------------------------------------------
# Policy tables
# ---------------------------------------------------------------------------

# Paths that require the *admin* role — evaluated with EXACT string match.
# NOTE: This is the vector exploited by CVE-2021-39156.
EXACT_DENY_PATHS: List[str] = [
    "/admin/users",
    "/admin/config",
    "/admin/secrets/keys",
    "/admin/audit/logs",
    "/admin/system/info",
]

# Path PREFIXES that require the *admin* role.
# Prefix checks are *also* vulnerable when the fragment appears before the
# first path separator that the policy relies on, but in practice they are
# harder to exploit than exact-match rules.
PREFIX_DENY_RULES: Dict[str, List[str]] = {
    "/admin/": ["admin"],
    "/internal/": ["admin", "service"],
    "/system/": ["admin"],
}

# Paths accessible without authentication.
PUBLIC_PATHS: List[str] = [
    "/health",
    "/api/products",
    "/api/users/login",
    "/api/users/register",
    "/api/public/",
]


# ---------------------------------------------------------------------------
# Vulnerable implementation (CVE-2021-39156)
# ---------------------------------------------------------------------------


class VulnerableAuthPolicy:
    """
    Mirrors Istio's behaviour in versions prior to 1.9.8 / 1.10.4 / 1.11.1.

    The raw path — including any ``#fragment`` suffix — is used directly
    for policy evaluation without prior normalisation.

    Bug:
        ``'/admin/users#pwned' in EXACT_DENY_PATHS``  →  ``False``
        The attacker bypasses the deny rule.
    """

    def check_authorization(
        self,
        raw_path: str,
        user_role: str,
        method: str = "GET",
    ) -> Tuple[bool, int]:
        """
        Evaluate the authorization policy for *raw_path*.

        Parameters
        ----------
        raw_path:
            The unmodified request path as received by the proxy, including
            any ``#fragment`` portion.  This value comes from the WSGI
            ``RAW_URI`` environ key set by gunicorn.
        user_role:
            Role extracted from the ``X-User-Role`` request header.
        method:
            HTTP method (reserved for future method-based policies).

        Returns
        -------
        (allowed, http_status_code)
        """
        # ── 1. Always allow public paths ────────────────────────────────────
        for pub in PUBLIC_PATHS:
            if raw_path.startswith(pub):
                return True, 200

        # ── 2. Exact-match DENY rules — VULNERABLE TO CVE-2021-39156 ────────
        #
        #   raw_path = "/admin/users#pwned"
        #   "/admin/users#pwned" in EXACT_DENY_PATHS  →  False  ← BUG
        #
        if raw_path in EXACT_DENY_PATHS:
            if user_role != "admin":
                logger.warning(
                    "DENY (exact): role=%s path=%s", user_role, raw_path
                )
                return False, 403

        # ── 3. Prefix-match DENY rules ───────────────────────────────────────
        for prefix, required_roles in PREFIX_DENY_RULES.items():
            if raw_path.startswith(prefix):
                if user_role not in required_roles:
                    logger.warning(
                        "DENY (prefix %s): role=%s path=%s",
                        prefix,
                        user_role,
                        raw_path,
                    )
                    return False, 403

        return True, 200


# ---------------------------------------------------------------------------
# Patched implementation (fix for CVE-2021-39156)
# ---------------------------------------------------------------------------


class PatchedAuthPolicy(VulnerableAuthPolicy):
    """
    Corrected authorization policy that strips the URI fragment and
    percent-decodes the path before comparing against policy rules.

    Fix applied:
        1. Remove ``#fragment`` suffix from the raw path.
        2. Percent-decode the path (handle ``%23`` etc.).
        3. Resolve ``..`` sequences (defence-in-depth).
        4. Delegate to the standard policy evaluation.
    """

    @staticmethod
    def normalize_path(raw_path: str) -> str:
        """Strip fragment, decode percent-encoding, and canonicalize."""
        import posixpath

        # Step 1 — remove fragment (the root cause of CVE-2021-39156)
        path = raw_path.split("#")[0]

        # Step 2 — decode percent-encoded characters (e.g. %23 → #, %2F → /)
        path = unquote(path)
        # Handle double-encoding
        path = unquote(path)

        # Step 3 — resolve path traversal sequences
        path = posixpath.normpath(path)

        return path

    def check_authorization(
        self,
        raw_path: str,
        user_role: str,
        method: str = "GET",
    ) -> Tuple[bool, int]:
        normalised = self.normalize_path(raw_path)
        logger.debug("Path normalised: %s → %s", raw_path, normalised)
        return super().check_authorization(normalised, user_role, method)


# ---------------------------------------------------------------------------
# Factory
# ---------------------------------------------------------------------------


def build_policy(patched: bool = False) -> VulnerableAuthPolicy:
    """Return the appropriate policy object based on the *patched* flag."""
    if patched:
        return PatchedAuthPolicy()
    return VulnerableAuthPolicy()
