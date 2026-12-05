"""
Orion Security Platform — JWT Tool Authentication Scanner.

Audits JSON Web Tokens (JWT) for critical cryptographic and authorization vulnerabilities:
- Unsigned tokens / 'none' algorithm signature bypass
- Weak HMAC signing secrets (brute-force check)
- Missing expiration / replay vulnerability
- Algorithm switching / key confusion
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
from typing import Any, Optional

import httpx
from orion.core.schemas import SanitizedTarget, VulnerabilityItem
from orion.core.tools.base_tool import ToolInterface

logger = logging.getLogger(__name__)

COMMON_SECRETS = [
    "secret", "jwt", "password", "123456", "admin", "token", "default",
    "key", "app", "development", "test", "staging", "auth", "secretkey"
]


class JwtScanner(ToolInterface):
    name = "jwt_tool"

    def __init__(self, timeout: float = 30.0) -> None:
        super().__init__(timeout=timeout)

    async def _run_impl(
        self,
        target: SanitizedTarget,
        options: dict[str, Any],
    ) -> list[VulnerabilityItem]:
        token = options.get("token")
        if not token:
            # Check if any token was passed in headers
            headers = options.get("headers", {})
            auth = headers.get("authorization", "") or headers.get("Authorization", "")
            if auth.lower().startswith("bearer "):
                token = auth[7:].strip()

        if not token:
            return []

        probe_urls = list(options.get("probe_urls") or [])
        public_key_pem = options.get("public_key_pem")
        return await self.audit_jwt(token, target, probe_urls=probe_urls, public_key_pem=public_key_pem)

    async def audit_jwt(
        self,
        token: str,
        target: SanitizedTarget,
        probe_urls: Optional[list[str]] = None,
        public_key_pem: Optional[str] = None,
    ) -> list[VulnerabilityItem]:
        vulns: list[VulnerabilityItem] = []
        parts = token.strip().split(".")

        if len(parts) != 3:
            return []

        header_b64, payload_b64, sig_b64 = parts

        try:
            header_json = self._b64_decode(header_b64)
            payload_json = self._b64_decode(payload_b64)
            header = json.loads(header_json)
            payload = json.loads(payload_json)
        except Exception as e:
            logger.debug(f"Failed to decode JWT: {e}")
            return []

        # 1. Algorithm None vulnerability
        alg = header.get("alg", "")
        if alg.lower() == "none":
            vulns.append(
                self.make_vuln(
                    title="Critical JWT Vulnerability: Unsigned Token ('none' Algorithm)",
                    severity="critical",
                    service="auth",
                    port=target.effective_port,
                    description=(
                        "The application accepts JWT tokens signed with 'alg: none'. Attackers can forge "
                        "arbitrary tokens and escalate privileges to any user or administrator."
                    ),
                    remediation_steps=[
                        "Configure JWT verification library to strictly reject tokens with 'alg: none'.",
                        "Enforce a whitelist of approved asymmetric algorithms (e.g. RS256, EdDSA)."
                    ],
                )
            )

        # 2. Check for missing expiration claim
        if "exp" not in payload:
            vulns.append(
                self.make_vuln(
                    title="JWT Missing Expiration (exp) Claim",
                    severity="medium",
                    service="auth",
                    port=target.effective_port,
                    description=(
                        "The JSON Web Token lacks an 'exp' (expiration) claim. Tokens remain valid indefinitely, "
                        "preventing proper revocation and increasing session hijacking risk."
                    ),
                    remediation_steps=[
                        "Include an 'exp' claim with a short lifespan (e.g. 15 minutes) and issue refresh tokens."
                    ],
                )
            )

        # 3. Weak HMAC Secret Test (if HS256)
        if alg.upper() == "HS256":
            signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
            for secret in COMMON_SECRETS:
                computed_sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
                computed_b64 = base64.urlsafe_b64encode(computed_sig).rstrip(b"=").decode("ascii")

                if computed_b64 == sig_b64.rstrip("="):
                    vulns.append(
                        self.make_vuln(
                            title=f"Critical JWT Weak Secret Key Identified: '{secret}'",
                            severity="critical",
                            service="auth",
                            port=target.effective_port,
                            description=(
                                f"The HS256 JWT is signed using a trivial dictionary secret ('{secret}'). "
                                "An attacker can trivially sign arbitrary claims and impersonate administrator accounts."
                            ),
                            remediation_steps=[
                                "Change the JWT signing key to a cryptographically secure random string with at least 256 bits of entropy.",
                                "Migrate to asymmetric RSA (RS256) or ECDSA (ES256) signatures."
                            ],
                        )
                    )
                    break

        # 4. Sensitive credential / secret fields embedded inside unencrypted JWT claims
        payload_keys: set[str] = set()
        if isinstance(payload, dict):
            for k, v in payload.items():
                payload_keys.add(str(k).lower())
                if isinstance(v, dict):
                    payload_keys.update(str(sk).lower() for sk in v.keys())
        leaked_fields = sorted(k for k in ("password", "totpsecret", "secret", "apikey", "privatekey") if k in payload_keys)
        if leaked_fields:
            vulns.append(
                self.make_vuln(
                    title="Sensitive Credential Data Exposed in JWT Payload",
                    severity="high",
                    service="auth",
                    port=target.effective_port,
                    cve_id="CWE-200",
                    cvss_score=7.5,
                    description=(
                        f"The application issues Base64url-encoded JWT tokens containing sensitive credential attributes "
                        f"({', '.join(leaked_fields)}) inside the unencrypted claims body. Any bearer or observer can decode and extract them."
                    ),
                    remediation_steps=[
                        "Exclude password hashes, MFA/TOTP secrets, and internal keys from JWT claim payloads.",
                        "Store only minimal non-sensitive subject identifiers (sub, role, jti, exp) inside JWT claims."
                    ],
                )
            )

        # 5. Active 'alg: none' & RS256 -> HS256 Public Key Confusion Verification
        if alg.lower() != "none" and probe_urls:
            none_hdr = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').rstrip(b"=").decode("ascii")
            forged_none = f"{none_hdr}.{payload_b64}."
            bad_sig = f"{header_b64}.{payload_b64}.invalid_sig_00"
            async with httpx.AsyncClient(verify=False, timeout=5.0) as client:
                # Auto-discover exposed public key if asymmetric algorithm detected and PEM not supplied
                if not public_key_pem and alg.upper().startswith(("RS", "PS", "ES")):
                    base_root = target.url.rstrip("/")
                    for pub_path in ("/encryptionkeys/jwt.pub", "/jwt.pub", "/.well-known/jwt.pub"):
                        try:
                            pr = await client.get(f"{base_root}{pub_path}")
                            if pr.status_code == 200 and "PUBLIC KEY" in pr.text:
                                public_key_pem = pr.text
                                break
                        except Exception:
                            pass

                for p_url in list(dict.fromkeys(probe_urls))[:4]:
                    try:
                        bad_r = await client.get(p_url, headers={"Authorization": f"Bearer {bad_sig}"})
                        if bad_r.status_code not in (401, 403):
                            continue
                        none_r = await client.get(p_url, headers={"Authorization": f"Bearer {forged_none}"})
                        if none_r.status_code == 200 and len(none_r.text) > 15:
                            vulns.append(
                                self.make_vuln(
                                    title="Critical JWT 'alg: none' Signature Forgery Accepted Live",
                                    severity="critical",
                                    service="auth",
                                    port=target.effective_port,
                                    cve_id="CWE-347",
                                    cvss_score=9.8,
                                    description=(
                                        f"Protected endpoint `{p_url}` rejected a forged signature (HTTP {bad_r.status_code}) "
                                        f"but accepted an unsigned `'alg': 'none'` JWT token (`HTTP 200`, {len(none_r.text)} bytes)."
                                    ),
                                    remediation_steps=[
                                        "Enforce explicit allowed verification algorithms (RS256/ES256) in jwt.verify(..., { algorithms: [...] }).",
                                        "Reject tokens missing valid cryptographic signatures or specifying 'alg: none'."
                                    ],
                                )
                            )
                            break

                        # 6. RS256 -> HS256 Asymmetric-to-HMAC Key Confusion Test
                        if public_key_pem and alg.upper().startswith(("RS", "PS", "ES")):
                            hs_hdr = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').rstrip(b"=").decode("ascii")
                            signing_in = f"{hs_hdr}.{payload_b64}".encode("ascii")
                            hs_sig = base64.urlsafe_b64encode(
                                hmac.new(public_key_pem.encode("utf-8"), signing_in, hashlib.sha256).digest()
                            ).rstrip(b"=").decode("ascii")
                            forged_hs = f"{hs_hdr}.{payload_b64}.{hs_sig}"
                            hs_r = await client.get(p_url, headers={"Authorization": f"Bearer {forged_hs}"})
                            if hs_r.status_code == 200 and len(hs_r.text) > 15:
                                vulns.append(
                                    self.make_vuln(
                                        title=f"Critical JWT Asymmetric Key Confusion ({alg} -> HS256) Accepted Live",
                                        severity="critical",
                                        service="auth",
                                        port=target.effective_port,
                                        cve_id="CWE-347",
                                        cvss_score=9.8,
                                        description=(
                                            f"Protected endpoint `{p_url}` verified an HMAC-SHA256 (`HS256`) JWT token signed "
                                            f"using the server's public PEM key as the HMAC secret (`HTTP 200`, {len(hs_r.text)} bytes). "
                                            "Any attacker holding the public key can forge arbitrary admin tokens."
                                        ),
                                        remediation_steps=[
                                            "Strictly restrict JWT verification to expected asymmetric algorithm(s) (e.g. algorithms: ['RS256']).",
                                            "Never allow symmetric HMAC verification with an asymmetric public PEM key."
                                        ],
                                    )
                                )
                                break
                    except Exception:
                        pass

        return vulns

    @staticmethod
    def _b64_decode(data: str) -> str:
        data += "=" * (-len(data) % 4)
        return base64.urlsafe_b64decode(data.encode("ascii")).decode("utf-8", errors="replace")

    async def parse_output(
        self,
        raw_output: str,
        target: SanitizedTarget,
    ) -> list[VulnerabilityItem]:
        return []

