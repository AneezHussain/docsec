import { api } from "./client";

type LoginResponse = {
  accessToken: string;
  tokenType: string;
  expiresAt: string;
};

export async function loginWithPassword(username: string, password: string): Promise<LoginResponse> {
  const { data } = await api.post<LoginResponse>("/api/auth/login", { username, password });
  return data;
}
