"""Single sign-on with Keycloak (v4.3): OIDC access-token verification and the console's code exchange.

Two ways in:
  * API / CLI clients send a Keycloak access token as the Bearer token. It must be RS256, signed by a key the
    realm publishes (JWKS), issued by NIDS_OIDC_ISSUER, for the audience `nids-api`, and not expired.
  * The console does the authorization-code flow with PKCE in the browser, then hands the code to
    POST /api/v1/auth/sso/exchange. The API redeems it with Keycloak over the internal network (so the
    browser never needs to reach the token endpoint), verifies the token, and issues an ordinary NIDS session.

MFA is enforced by the realm: one-time passwords (TOTP) are a default required action, so every SSO user
must enrol and use a second factor before Keycloak issues a token. The NIDS role comes from the realm roles
admin / analyst / viewer (highest wins). A user with none of them gets no access.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request

import jwt

ROLE_ORDER = ("admin", "analyst", "viewer")


class OIDCError(Exception):
    pass


def role_from_claims(claims: dict) -> str | None:
    roles = set((claims.get("realm_access") or {}).get("roles") or [])
    return next((r for r in ROLE_ORDER if r in roles), None)


def username_from_claims(claims: dict) -> str:
    name = claims.get("preferred_username") or claims.get("sub") or ""
    return f"sso:{name}"


class OIDC:
    def __init__(self, issuer: str, internal_base: str, audience: str = "nids-api", console_client: str = "nids-console",
                 timeout: float = 10.0):
        self.issuer = issuer.rstrip("/")                          # what tokens say (the public URL)
        self.internal = (internal_base or issuer).rstrip("/")     # how this service reaches Keycloak
        self.audience, self.console_client, self.timeout = audience, console_client, timeout
        self.jwks = jwt.PyJWKClient(f"{self.internal}/protocol/openid-connect/certs", cache_keys=True, lifespan=300,
                                    timeout=timeout)

    def public_config(self) -> dict:
        return {"enabled": True, "issuer": self.issuer, "client_id": self.console_client,
                "authorization_endpoint": f"{self.issuer}/protocol/openid-connect/auth"}

    def verify(self, token: str) -> dict:
        try:
            if jwt.get_unverified_header(token).get("alg") != "RS256":
                raise OIDCError("not an RS256 token")
            key = self.jwks.get_signing_key_from_jwt(token).key
            return jwt.decode(token, key, algorithms=["RS256"], issuer=self.issuer, audience=self.audience,
                              options={"require": ["exp", "iat", "iss", "sub", "aud"]}, leeway=5)
        except (jwt.PyJWTError, jwt.PyJWKClientError) as ex:
            raise OIDCError(str(ex)) from None

    def exchange(self, code: str, code_verifier: str, redirect_uri: str) -> dict:
        """Redeem an authorization code (PKCE) for the console client; returns the verified access-token claims."""
        body = urllib.parse.urlencode({"grant_type": "authorization_code", "client_id": self.console_client,
                                       "code": code, "code_verifier": code_verifier,
                                       "redirect_uri": redirect_uri}).encode()
        req = urllib.request.Request(f"{self.internal}/protocol/openid-connect/token", data=body, method="POST",
                                     headers={"Content-Type": "application/x-www-form-urlencoded"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                tok = json.loads(r.read())
        except urllib.error.HTTPError as ex:
            raise OIDCError(f"code exchange refused: {ex.read()[:200].decode(errors='replace')}") from None
        except (urllib.error.URLError, OSError, ValueError) as ex:
            raise OIDCError(f"identity provider unreachable: {ex}") from None
        return self.verify(tok.get("access_token", ""))
