from datetime import timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy.ext.asyncio import AsyncSession

from ...core.config import settings
from ...core.db.database import async_get_db
from ...core.schemas import Token
from ...core.security import ACCESS_TOKEN_EXPIRE_MINUTES, create_access_token, create_refresh_token
from ...core.sso import build_sso_provider, get_or_create_sso_user, normalize_openid

router = APIRouter(prefix="/sso", tags=["sso"])


@router.get("/{provider}/login")
async def sso_login(provider: str) -> Any:
    sso = build_sso_provider(provider)
    return await sso.get_login_redirect()


@router.get("/{provider}/callback", response_model=Token)
async def sso_callback(
    provider: str,
    request: Request,
    response: Response,
    db: Annotated[AsyncSession, Depends(async_get_db)],
) -> dict[str, str]:
    sso = build_sso_provider(provider)
    async with sso:
        openid = await sso.verify_and_process(request)

    user_info = normalize_openid(provider, openid)
    user = await get_or_create_sso_user(user_info, db)

    access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = await create_access_token(data={"sub": user["username"]}, expires_delta=access_token_expires)
    refresh_token = await create_refresh_token(data={"sub": user["username"]})
    max_age = settings.REFRESH_TOKEN_EXPIRE_DAYS * 24 * 60 * 60

    response.set_cookie(
        key="refresh_token", value=refresh_token, httponly=True, secure=True, samesite="lax", max_age=max_age
    )
    return {"access_token": access_token, "token_type": "bearer"}
