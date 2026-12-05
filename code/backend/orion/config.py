import os


class ConfigError(RuntimeError):
    pass


def get_secret_key() -> str:
    key = os.environ.get("SECRET_KEY", "")
    if len(key) < 32 or "CHANGE_ME" in key.upper():
        raise ConfigError("SECRET_KEY must be set to a random value of 32+ characters.")
    return key


def database_url() -> str:
    url = os.environ.get("DATABASE_URL", "")
    if not url:
        raise ConfigError("DATABASE_URL is not set.")
    return url


def get_setup_token() -> str:
    """Empty string = first-run setup is disabled."""
    token = os.environ.get("SETUP_TOKEN", "")
    return "" if "CHANGE_ME" in token.upper() else token


def token_minutes() -> int:
    return int(os.environ.get("ACCESS_TOKEN_EXPIRE_MINUTES", "60"))


def bcrypt_rounds() -> int:
    return int(os.environ.get("BCRYPT_ROUNDS", "12"))


def cors_origins() -> list[str]:
    return [o.strip() for o in os.environ.get("CORS_ORIGINS", "").split(",") if o.strip()]


def webauthn_rp_id() -> str:
    return os.environ.get("WEBAUTHN_RP_ID", "localhost")


def webauthn_rp_name() -> str:
    return os.environ.get("WEBAUTHN_RP_NAME", "Orion")


def webauthn_origins() -> list[str]:
    raw = os.environ.get("WEBAUTHN_ORIGINS", "http://localhost")
    return [o.strip() for o in raw.split(",") if o.strip()]


def is_dev_mode() -> bool:
    """Fail-closed: only explicit dev/local/test enables Swagger/OpenAPI docs."""
    return os.environ.get("APP_ENV", "production").strip().lower() in ("dev", "development", "local", "test")


def allow_local_ollama() -> bool:
    """In SaaS deployments, local loopback Ollama access is disabled unless explicitly opted in."""
    return os.environ.get("ALLOW_LOCAL_OLLAMA", "false").strip().lower() == "true"


def allow_private_scans() -> bool:
    """Allows scanning authorized private RFC1918 networks when enabled (disable in public SaaS)."""
    return os.environ.get("ALLOW_PRIVATE_SCANS", "true").strip().lower() != "false"


def trusted_proxy_ips() -> set[str]:
    raw = os.environ.get("TRUSTED_PROXY_IPS", "127.0.0.1,::1")
    return {ip.strip() for ip in raw.split(",") if ip.strip()}
