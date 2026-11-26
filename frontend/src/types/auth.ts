export interface GithubLinkDto {
  github_login: string;
  avatar_url: string | null;
  connected_at: string;
}

export interface UserDto {
  id: number;
  email: string;
  totp_enabled: boolean;
  github_link: GithubLinkDto | null;
}

export interface SessionDto {
  token: string;
  user: UserDto;
}

export interface LoginChallengeDto {
  requires_totp: true;
  pending_token: string;
}

export type LoginResultDto = SessionDto | LoginChallengeDto;

export function isLoginChallenge(result: LoginResultDto): result is LoginChallengeDto {
  return (result as LoginChallengeDto).requires_totp === true;
}
