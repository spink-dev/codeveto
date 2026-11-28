const apiBase = import.meta.env.VITE_API_URL ?? "https://api.acme.io";
const apiKey = process.env.ACME_API_KEY;
const tokenUrl = `${apiBase}/oauth/token`;

export interface Session {
  accessToken: string;
  refreshToken: string;
  expiresAt: number;
}

export async function refresh(session: Session): Promise<Session> {
  const response = await fetch(tokenUrl, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${session.refreshToken}`,
      "X-Api-Key": apiKey ?? "",
    },
    body: JSON.stringify({ grant_type: "refresh_token" }),
  });
  if (!response.ok) {
    throw new Error(`token refresh failed: ${response.status}`);
  }
  return (await response.json()) as Session;
}

export const passwordRules = {
  minLength: 12,
  requireDigit: true,
  placeholder: "Enter your password",
};

export const secretFieldName = "client_secret";
