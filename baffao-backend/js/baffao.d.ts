export interface ClientOptions {
  /** URL of Baffao, including `base_path`. Default: `/baffao` on the origin of the page. */
  baseUrl?: string;
  /** `proxy.path` of the server configuration, or `null` outside BFF mode. Default: `/api`. */
  apiPath?: string | null;
  /** `csrf` section of the server configuration. */
  csrf?: {
    mode?: 'header' | 'token' | 'double_submit';
    headerName?: string;
    headerValue?: string;
    cookieName?: string;
  };
}

export type Session =
  | { authenticated: false }
  | {
      authenticated: true;
      /** Claims listed in `oauth.session_claims`. */
      claims: Record<string, unknown>;
      /** End of the session, in seconds since the Unix epoch. */
      expires_at: number;
    };

/** Parameters accepted when listed in `oauth.allowed_login_params`. */
export interface LoginParams {
  prompt?: string;
  max_age?: number;
  login_hint?: string;
  acr_values?: string;
  ui_locales?: string;
}

export interface TokenRequest {
  /** Space-separated scopes, among `tmb.allowed_scopes`. */
  scope?: string;
  /** Resource indicator, among `tmb.allowed_resources`. */
  resource?: string;
}

export interface Client {
  /** Whether the user is signed in, and who they are. */
  checkSession(): Promise<Session>;
  /** URL that starts the login, for a link. */
  loginUrl(returnTo?: string, params?: LoginParams): string;
  /** Leaves the page to sign the user in, then comes back to `returnTo`. */
  login(returnTo?: string, params?: LoginParams): void;
  /** Ends the session, then leaves the page for the post-logout URL. */
  logout(): Promise<void>;
  /** BFF mode: calls an API through the proxy, e.g. `/orders/42`. Resolves like `fetch`, whatever the status. */
  fetch(path: string, init?: RequestInit): Promise<Response>;
  /** TMB mode: access token, cached in memory until it is about to expire. Do not store it. */
  getToken(request?: TokenRequest): Promise<string>;
}

/** Error answered by Baffao. */
export class BaffaoError extends Error {
  readonly status: number;
  /** Error code, e.g. `unauthenticated`, `session_expired` or `rate_limited`. */
  readonly code?: string;
}

export function createClient(options?: ClientOptions): Client;
