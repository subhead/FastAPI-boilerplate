import re
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from fastapi import HTTPException
from fastcrud.exceptions.http_exceptions import NotFoundException, UnprocessableEntityException
from pydantic import SecretStr
from sqlalchemy.ext.asyncio import AsyncSession

from ..crud.crud_users import crud_users
from ..schemas.user import UserCreateInternal, UserRead
from .config import Settings, settings
from .security import get_password_hash


@dataclass(frozen=True)
class ProviderCredentials:
    client_id: str
    client_secret: str


@dataclass(frozen=True)
class SSOUserInfo:
    provider: str
    provider_id: str | None
    email: str
    display_name: str | None
    first_name: str | None
    last_name: str | None
    picture: str | None


ProviderFactory = Callable[..., Any]


def _optional_provider(import_path: str, class_name: str) -> ProviderFactory | None:
    module_path = import_path
    try:
        module = __import__(module_path, fromlist=[class_name])
    except ImportError:
        return None
    return getattr(module, class_name, None)


def _build_provider_registry() -> dict[str, ProviderFactory]:
    candidates = {
        "google": ("fastapi_sso.sso.google", "GoogleSSO"),
        "microsoft": ("fastapi_sso.sso.microsoft", "MicrosoftSSO"),
        "facebook": ("fastapi_sso.sso.facebook", "FacebookSSO"),
        "spotify": ("fastapi_sso.sso.spotify", "SpotifySSO"),
        "fitbit": ("fastapi_sso.sso.fitbit", "FitbitSSO"),
        "github": ("fastapi_sso.sso.github", "GithubSSO"),
        "notion": ("fastapi_sso.sso.notion", "NotionSSO"),
        "twitter": ("fastapi_sso.sso.twitter", "TwitterSSO"),
        "kakao": ("fastapi_sso.sso.kakao", "KakaoSSO"),
        "naver": ("fastapi_sso.sso.naver", "NaverSSO"),
        "gitlab": ("fastapi_sso.sso.gitlab", "GitLabSSO"),
        "line": ("fastapi_sso.sso.line", "LineSSO"),
        "linkedin": ("fastapi_sso.sso.linkedin", "LinkedInSSO"),
        "yandex": ("fastapi_sso.sso.yandex", "YandexSSO"),
        "seznam": ("fastapi_sso.sso.seznam", "SeznamSSO"),
        "discord": ("fastapi_sso.sso.discord", "DiscordSSO"),
        "bitbucket": ("fastapi_sso.sso.bitbucket", "BitbucketSSO"),
        "soundcloud": ("fastapi_sso.sso.soundcloud", "SoundCloudSSO"),
        "apple": ("fastapi_sso.sso.apple", "AppleSSO"),
        "tidal": ("fastapi_sso.sso.tidal", "TidalSSO"),
    }
    registry: dict[str, ProviderFactory] = {}
    for provider_key, (module_path, class_name) in candidates.items():
        provider_class = _optional_provider(module_path, class_name)
        if provider_class is not None:
            registry[provider_key] = provider_class
    return registry


PROVIDER_REGISTRY: dict[str, ProviderFactory] = _build_provider_registry()


def normalize_provider_key(provider: str) -> str:
    return provider.strip().lower().replace("_", "-")


def get_supported_provider_keys() -> set[str]:
    return set(PROVIDER_REGISTRY)


def get_enabled_provider_keys(app_settings: Settings = settings) -> set[str]:
    if not app_settings.SSO_ENABLED:
        return set()
    return {normalize_provider_key(provider) for provider in app_settings.SSO_ENABLED_PROVIDERS}


def _get_secret_value(secret: SecretStr | str | None) -> str | None:
    if secret is None:
        return None
    if isinstance(secret, SecretStr):
        return secret.get_secret_value()
    return secret


def get_provider_credentials(provider: str, app_settings: Settings = settings) -> ProviderCredentials:
    provider_key = normalize_provider_key(provider)
    if provider_key not in get_supported_provider_keys():
        raise NotFoundException("SSO provider is not supported")
    if provider_key not in get_enabled_provider_keys(app_settings):
        raise NotFoundException("SSO provider is not enabled")

    env_key = provider_key.replace("-", "_").upper()
    client_id = getattr(app_settings, f"SSO_{env_key}_CLIENT_ID", None)
    client_secret = _get_secret_value(getattr(app_settings, f"SSO_{env_key}_CLIENT_SECRET", None))
    if not client_id or not client_secret:
        raise HTTPException(status_code=500, detail="SSO provider credentials are not configured")
    return ProviderCredentials(client_id=client_id, client_secret=client_secret)


def build_redirect_uri(provider: str, app_settings: Settings = settings) -> str:
    provider_key = normalize_provider_key(provider)
    return f"{app_settings.SSO_CALLBACK_BASE_URL.rstrip('/')}/sso/{provider_key}/callback"


def build_sso_provider(provider: str, app_settings: Settings = settings) -> Any:
    provider_key = normalize_provider_key(provider)
    credentials = get_provider_credentials(provider_key, app_settings)
    provider_class = PROVIDER_REGISTRY[provider_key]
    return provider_class(
        client_id=credentials.client_id,
        client_secret=credentials.client_secret,
        redirect_uri=build_redirect_uri(provider_key, app_settings),
    )


def normalize_openid(provider: str, openid: Any) -> SSOUserInfo:
    email = getattr(openid, "email", None)
    if not email:
        raise UnprocessableEntityException("SSO provider did not return an email address")
    return SSOUserInfo(
        provider=normalize_provider_key(provider),
        provider_id=getattr(openid, "id", None),
        email=email,
        display_name=getattr(openid, "display_name", None),
        first_name=getattr(openid, "first_name", None),
        last_name=getattr(openid, "last_name", None),
        picture=getattr(openid, "picture", None),
    )


def _user_display_name(user_info: SSOUserInfo) -> str:
    display_name = user_info.display_name if user_info.display_name else ""
    if display_name:
        name = display_name.strip()
        if len(name) >= 2:
            return name[:30]
    full_name = " ".join(part for part in [user_info.first_name, user_info.last_name] if part).strip()
    if full_name and len(full_name) >= 2:
        return full_name[:30]
    local = user_info.email.split("@", maxsplit=1)[0]
    if len(local) >= 2:
        return local[:30]
    return "User"


def _base_username_from_email(email: str) -> str:
    local_part = email.split("@", maxsplit=1)[0].lower()
    username = re.sub(r"[^a-z0-9]", "", local_part)
    if len(username) < 2:
        username = f"user{username}"
    return username[:20]


async def build_sso_username(email: str, db: AsyncSession) -> str:
    base_username = _base_username_from_email(email)
    candidate = base_username
    suffix = 0
    while await crud_users.exists(db=db, username=candidate):
        suffix += 1
        suffix_text = str(suffix)
        candidate = f"{base_username[: 20 - len(suffix_text)]}{suffix_text}"
    return candidate


async def get_or_create_sso_user(user_info: SSOUserInfo, db: AsyncSession) -> dict[str, Any]:
    existing_user = await crud_users.get(db=db, email=user_info.email, is_deleted=False)
    if existing_user:
        return existing_user

    username = await build_sso_username(user_info.email, db)
    random_password = secrets.token_urlsafe(32)
    user_internal = UserCreateInternal(
        name=_user_display_name(user_info),
        username=username,
        email=user_info.email,
        hashed_password=get_password_hash(random_password),
        profile_image_url=user_info.picture or "https://www.profileimageurl.com",
    )
    created_user = await crud_users.create(db=db, object=user_internal, schema_to_select=UserRead)
    if created_user is None:
        raise HTTPException(status_code=500, detail="Failed to create SSO user")
    return created_user
