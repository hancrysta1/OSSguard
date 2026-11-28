from pydantic import BaseModel


class GithubLoginUrlOut(BaseModel):
    authorization_url: str


class GithubRepoOut(BaseModel):
    full_name: str
    private: bool
    html_url: str
    ci_connected: bool  # DB(ConnectedRepo) 또는 GitHub 워크플로 파일 중 하나라도 있으면 True


class RepoPickerOut(BaseModel):
    repos: list[GithubRepoOut]


class AutoConnectLoginIn(BaseModel):
    full_name: str
