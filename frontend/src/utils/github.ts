// "owner/repo" 형태의 full_name에서 owner의 실제 GitHub 프로필 이미지를 가져온다.
// github.com은 사용자/조직 프로필에 .png를 붙이면 아바타로 리다이렉트해주는 공개 엔드포인트를
// 제공한다 — 토큰/API 호출 없이 바로 <img src>로 쓸 수 있다.
export function githubAvatarUrl(fullName: string, size = 64): string {
  const owner = fullName.split("/")[0];
  return `https://github.com/${owner}.png?size=${size}`;
}
