from datetime import datetime

from pydantic import BaseModel


class RegisterIn(BaseModel):
    email: str
    password: str


class LoginIn(BaseModel):
    email: str
    password: str


class LoginTotpIn(BaseModel):
    pending_token: str
    code: str


class TotpVerifyIn(BaseModel):
    code: str


class TotpDisableIn(BaseModel):
    password: str
    code: str


class SessionOut(BaseModel):
    """로그인 성공 — 바로 세션 발급."""

    token: str
    user: "UserOut"


class LoginChallengeOut(BaseModel):
    """비밀번호는 맞았지만 TOTP가 켜져 있어 세션을 아직 못 주는 상태."""

    requires_totp: bool = True
    pending_token: str


class TotpSetupOut(BaseModel):
    secret: str
    provisioning_uri: str


class GitHubLinkOut(BaseModel):
    github_login: str
    avatar_url: str | None
    connected_at: datetime


class UserOut(BaseModel):
    id: int
    email: str
    totp_enabled: bool
    github_link: GitHubLinkOut | None = None


class GithubLoginUrlOut(BaseModel):
    authorization_url: str
