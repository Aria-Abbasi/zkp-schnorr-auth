/** Wire types shared with the FastAPI service. */

export interface GroupParameters {
  id: string;
  name: string;
  bits: number;
  field_bytes: number;
  p: string;
  q: string;
  g: string;
  encoding: string;
  hash: string;
  nonce_bytes: number;
}

export interface UserProfile {
  username: string;
  fingerprint: string;
  created_at: string;
  last_login_at: string | null;
  login_count: number;
}

export interface ChallengeResponse {
  username: string;
  fingerprint: string;
  nonce: string;
  context: string;
  issued_at: string;
  expires_at: string;
  expires_in: number;
  group: GroupParameters;
}

export interface VerifyRequest {
  username: string;
  commitment: string;
  response: string;
  nonce: string;
}

export interface VerifyResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
  expires_at: string;
  session_id: string;
  user: UserProfile;
}

export interface MeResponse extends UserProfile {
  session_id: string;
  token_expires_at: string;
}

export interface SessionItem {
  id: string;
  issued_at: string;
  expires_at: string;
  revoked_at: string | null;
  client_ip: string | null;
  user_agent: string | null;
  current: boolean;
}

export interface SessionListResponse {
  sessions: SessionItem[];
  count: number;
}

export interface LogoutResponse {
  revoked: boolean;
  session_id: string;
}
