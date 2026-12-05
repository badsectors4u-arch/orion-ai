"""
Orion Security Platform — Deterministic Target Authentication Helper.

PURPOSE:
Authenticates safely against an authorized web target before Phase 4/4.5 hunting
using pure-Python SSRF-guarded HTTP form/JSON submission.
SECURITY:
- Never passes user-supplied credentials through any LLM prompt or shell command.
- Enforces strict same-origin hostname pinning + SSRF redirect guards.
- Registers username/password/token with DataMasker immediately so nothing leaks to Cloud AI.
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urljoin, urlparse

import httpx

from orion.ai.data_masker import DataMasker
from orion.core.schemas import SanitizedTarget
from orion.core.ssrf_guard import allow_private_for_target, async_ssrf_event_hooks

logger = logging.getLogger(__name__)

_JWT_RE = re.compile(r"(eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})")
_FORM_RE = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.I | re.S)
_INPUT_RE = re.compile(r"<input\b([^>]+)>", re.I)
_ATTR_RE = re.compile(r'([a-zA-Z0-9_-]+)\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s>]+))')


@dataclass
class AuthenticatedTargetSession:
    token: Optional[str] = None
    cookies: Optional[dict[str, str]] = None
    authenticated: bool = False
    login_url: str = ""


def _parse_attrs(tag_attrs: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for m in _ATTR_RE.finditer(tag_attrs or ""):
        k = m.group(1).lower()
        v = m.group(2) if m.group(2) is not None else (m.group(3) if m.group(3) is not None else (m.group(4) or ""))
        out[k] = v
    return out


async def perform_target_login(
    target: SanitizedTarget,
    username: str,
    password: str,
    login_path: str = "",
    masker: Optional[DataMasker] = None,
) -> AuthenticatedTargetSession:
    """Deterministically attempts login against the authorized target (HTML form or JSON REST)."""
    clean_user = (username or "").strip()
    clean_pass = password or ""
    if not clean_user or not clean_pass:
        return AuthenticatedTargetSession()

    if masker is not None:
        masker.add_known(clean_user, "AUTH_USER")
        masker.add_known(clean_pass, "AUTH_PASS")

    base = target.url.rstrip("/")
    candidates: list[str] = []
    if login_path and login_path.strip().startswith("/"):
        candidates.append(urljoin(base + "/", login_path.strip().lstrip("/")))
    for p in ("/rest/user/login", "/api/auth/login", "/api/login", "/login", "/signin"):
        u = urljoin(base + "/", p.lstrip("/"))
        if u not in candidates:
            candidates.append(u)

    def _same_origin(u: str) -> bool:
        pu = urlparse(u)
        th = (target.hostname or "").lower()
        t_root = th[4:] if th.startswith("www.") else th
        h = (pu.hostname or "").lower()
        return h in {th, t_root, f"www.{t_root}"}

    async with httpx.AsyncClient(
        verify=False,
        timeout=8.0,
        follow_redirects=True,
        event_hooks=async_ssrf_event_hooks(allow_private=allow_private_for_target(target)),
    ) as client:
        for cand_url in candidates[:6]:
            if not _same_origin(cand_url):
                continue

            # 1. Try inspecting HTML login form first (for traditional CSRF/form login pages)
            try:
                page_r = await client.get(cand_url)
                if page_r.status_code == 200 and "<form" in page_r.text.lower() and "password" in page_r.text.lower():
                    for fm in _FORM_RE.finditer(page_r.text):
                        f_attrs = _parse_attrs(fm.group(1))
                        f_body = fm.group(2)
                        form_data: dict[str, str] = {}
                        user_field = None
                        pass_field = None
                        for im in _INPUT_RE.finditer(f_body):
                            ia = _parse_attrs(im.group(1))
                            iname = ia.get("name")
                            itype = ia.get("type", "text").lower()
                            if not iname:
                                continue
                            if itype == "password":
                                pass_field = iname
                            elif itype in ("email", "text") and any(k in iname.lower() for k in ("user", "email", "login", "account")):
                                user_field = user_field or iname
                            elif itype == "hidden":
                                form_data[iname] = ia.get("value", "")
                        if user_field and pass_field:
                            form_data[user_field] = clean_user
                            form_data[pass_field] = clean_pass
                            action = urljoin(str(page_r.url), f_attrs.get("action") or cand_url)
                            if _same_origin(action):
                                submit_r = await client.post(action, data=form_data)
                                m_jwt = _JWT_RE.search(submit_r.text)
                                cookie_dict = dict(client.cookies)
                                if submit_r.status_code in (200, 201, 302) and (m_jwt or cookie_dict):
                                    tok = m_jwt.group(1) if m_jwt else None
                                    if masker and tok:
                                        masker.add_known(tok, "AUTH_TOKEN")
                                    return AuthenticatedTargetSession(
                                        token=tok,
                                        cookies=cookie_dict or None,
                                        authenticated=True,
                                        login_url=action,
                                    )
            except Exception:
                pass

            # 2. Try standard JSON login payloads (using strict JSON serialization)
            for json_body in (
                {"email": clean_user, "password": clean_pass},
                {"username": clean_user, "password": clean_pass},
                {"account": clean_user, "password": clean_pass},
            ):
                try:
                    jr = await client.post(cand_url, json=json_body)
                    if jr.status_code in (200, 201):
                        m_jwt = _JWT_RE.search(jr.text)
                        cookie_dict = dict(client.cookies)
                        if m_jwt or cookie_dict:
                            tok = m_jwt.group(1) if m_jwt else None
                            if masker and tok:
                                masker.add_known(tok, "AUTH_TOKEN")
                            return AuthenticatedTargetSession(
                                token=tok,
                                cookies=cookie_dict or None,
                                authenticated=True,
                                login_url=cand_url,
                            )
                except Exception:
                    continue

    return AuthenticatedTargetSession()
