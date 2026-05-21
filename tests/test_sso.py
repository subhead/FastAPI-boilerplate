"""Unit tests for SSO integration."""

from unittest.mock import AsyncMock, Mock, patch

import pytest
from fastapi import HTTPException
from fastcrud.exceptions.http_exceptions import NotFoundException, UnprocessableEntityException
from pydantic import SecretStr

from src.app.api.v1.sso import sso_callback, sso_login
from src.app.core.config import Settings
from src.app.core.sso import (
    SSOUserInfo,
    build_sso_username,
    get_enabled_provider_keys,
    get_or_create_sso_user,
    get_provider_credentials,
    get_supported_provider_keys,
    normalize_openid,
)


def test_sso_settings_default_disabled() -> None:
    settings = Settings()

    assert settings.SSO_ENABLED is False
    assert settings.SSO_ENABLED_PROVIDERS == []
    assert settings.SSO_CALLBACK_BASE_URL == "http://localhost:8000/api/v1"


def test_sso_enabled_providers_can_be_configured() -> None:
    settings = Settings(
        SSO_ENABLED=True,
        SSO_ENABLED_PROVIDERS=["google", "github"],
        SSO_CALLBACK_BASE_URL="https://api.example.com/api/v1",
        SSO_GOOGLE_CLIENT_ID="g-id",
        SSO_GOOGLE_CLIENT_SECRET=SecretStr("g-secret"),
    )

    assert settings.SSO_ENABLED is True
    assert settings.SSO_ENABLED_PROVIDERS == ["google", "github"]
    assert settings.SSO_CALLBACK_BASE_URL == "https://api.example.com/api/v1"
    assert settings.SSO_GOOGLE_CLIENT_ID == "g-id"
    assert settings.SSO_GOOGLE_CLIENT_SECRET.get_secret_value() == "g-secret"


def test_supported_provider_keys_include_official_providers() -> None:
    supported = get_supported_provider_keys()

    assert "google" in supported
    assert "github" in supported


def test_enabled_provider_keys_normalize_case() -> None:
    settings = Settings(SSO_ENABLED=True, SSO_ENABLED_PROVIDERS=["Google", " github "])

    assert get_enabled_provider_keys(settings) == {"google", "github"}


def test_disabled_provider_raises_not_found() -> None:
    settings = Settings(SSO_ENABLED=True, SSO_ENABLED_PROVIDERS=["google"])

    with pytest.raises(NotFoundException, match="SSO provider is not enabled"):
        get_provider_credentials("github", settings)


def test_missing_credentials_raise_configuration_error() -> None:
    settings = Settings(SSO_ENABLED=True, SSO_ENABLED_PROVIDERS=["google"])

    with pytest.raises(HTTPException, match="SSO provider credentials are not configured"):
        get_provider_credentials("google", settings)


def test_provider_credentials_return_secret_value() -> None:
    settings = Settings(
        SSO_ENABLED=True,
        SSO_ENABLED_PROVIDERS=["google"],
        SSO_GOOGLE_CLIENT_ID="client-id",
        SSO_GOOGLE_CLIENT_SECRET=SecretStr("client-secret"),
    )

    credentials = get_provider_credentials("google", settings)

    assert credentials.client_id == "client-id"
    assert credentials.client_secret == "client-secret"


@pytest.mark.asyncio
async def test_build_sso_username_normalizes_invalid_characters(mock_db) -> None:
    with patch("src.app.core.sso.crud_users") as mock_crud:
        mock_crud.exists = AsyncMock(return_value=False)

        username = await build_sso_username("First.Last+SSO@example.com", mock_db)

        assert username == "firstlastsso"
        mock_crud.exists.assert_called_once_with(db=mock_db, username="firstlastsso")


@pytest.mark.asyncio
async def test_build_sso_username_handles_collisions(mock_db) -> None:
    with patch("src.app.core.sso.crud_users") as mock_crud:
        mock_crud.exists = AsyncMock(side_effect=[True, True, False])

        username = await build_sso_username("person@example.com", mock_db)

        assert username == "person2"


@pytest.mark.asyncio
async def test_get_or_create_sso_user_returns_existing_user(mock_db) -> None:
    existing_user = {"id": 1, "username": "alice", "email": "alice@example.com", "name": "Alice"}
    user_info = SSOUserInfo(
        provider="google",
        provider_id="provider-1",
        email="alice@example.com",
        display_name="Alice Example",
        first_name="Alice",
        last_name="Example",
        picture="https://example.com/alice.png",
    )

    with patch("src.app.core.sso.crud_users") as mock_crud:
        mock_crud.get = AsyncMock(return_value=existing_user)

        result = await get_or_create_sso_user(user_info, mock_db)

        assert result == existing_user
        mock_crud.get.assert_called_once_with(db=mock_db, email="alice@example.com", is_deleted=False)
        mock_crud.create.assert_not_called()


@pytest.mark.asyncio
async def test_get_or_create_sso_user_creates_new_user(mock_db) -> None:
    created_user = {"id": 2, "username": "bob", "email": "bob@example.com", "name": "Bob Example"}
    user_info = SSOUserInfo(
        provider="github",
        provider_id="provider-2",
        email="bob@example.com",
        display_name="Bob Example",
        first_name="Bob",
        last_name="Example",
        picture="https://example.com/bob.png",
    )

    with patch("src.app.core.sso.crud_users") as mock_crud:
        mock_crud.get = AsyncMock(return_value=None)
        mock_crud.exists = AsyncMock(return_value=False)
        mock_crud.create = AsyncMock(return_value=created_user)
        with patch("src.app.core.sso.get_password_hash", return_value="hashed-random-password"):
            result = await get_or_create_sso_user(user_info, mock_db)

    assert result == created_user
    created_object = mock_crud.create.call_args.kwargs["object"]
    assert created_object.email == "bob@example.com"
    assert created_object.username == "bob"
    assert created_object.name == "Bob Example"
    assert created_object.hashed_password == "hashed-random-password"


@pytest.mark.asyncio
async def test_sso_login_returns_provider_redirect() -> None:
    redirect_response = Mock(status_code=307)
    sso_instance = Mock()
    sso_instance.get_login_redirect = AsyncMock(return_value=redirect_response)

    with patch("src.app.api.v1.sso.build_sso_provider", return_value=sso_instance):
        result = await sso_login("google")

    assert result == redirect_response
    sso_instance.get_login_redirect.assert_awaited_once()


@pytest.mark.asyncio
async def test_sso_callback_returns_token_and_sets_refresh_cookie(mock_db) -> None:
    request = Mock()
    response = Mock()
    openid = Mock(
        id="provider-1",
        email="alice@example.com",
        display_name="Alice Example",
        first_name="Alice",
        last_name="Example",
        picture="https://example.com/alice.png",
    )
    user = {"id": 1, "username": "alice", "email": "alice@example.com", "name": "Alice Example"}

    class FakeSSO:
        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, traceback):
            return None

        async def verify_and_process(self, request):
            return openid

    with (
        patch("src.app.api.v1.sso.build_sso_provider", return_value=FakeSSO()),
        patch("src.app.api.v1.sso.get_or_create_sso_user", new_callable=AsyncMock, return_value=user),
        patch("src.app.api.v1.sso.create_access_token", new_callable=AsyncMock, return_value="access-token"),
        patch("src.app.api.v1.sso.create_refresh_token", new_callable=AsyncMock, return_value="refresh-token"),
    ):
        result = await sso_callback("google", request, response, mock_db)

    assert result == {"access_token": "access-token", "token_type": "bearer"}
    response.set_cookie.assert_called_once()
    cookie_kwargs = response.set_cookie.call_args.kwargs
    assert cookie_kwargs["key"] == "refresh_token"
    assert cookie_kwargs["value"] == "refresh-token"
    assert cookie_kwargs["httponly"] is True
    assert cookie_kwargs["secure"] is True
    assert cookie_kwargs["samesite"] == "lax"


def test_normalize_openid_rejects_missing_email():
    openid = Mock(
        id="provider-1",
        email=None,
        display_name="No Email",
        first_name="No",
        last_name="Email",
        picture=None,
    )

    with pytest.raises(UnprocessableEntityException, match="SSO provider did not return an email address"):
        normalize_openid("google", openid)
