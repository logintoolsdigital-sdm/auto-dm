import "server-only";
import { createHmac } from "node:crypto";
import { z } from "zod";
import { appUrl } from "@/env";
import { deriveKey, randomToken, safeEqual } from "@/server/crypto";
import type { InstagramAccount } from "@/server/db/schema";
import type { SubscriptionStatus } from "@/lib/webhook-diagnostics";
import { logger } from "@/server/log";
import { getSettings, setSetting } from "@/server/settings";
import { getActiveAccount, tokenResponseSchema, upsertAccount } from "./account";
import { FB_AUTHORIZE_URL, FB_TOKEN_URL, IG_PERMISSIONS } from "./constants";
import { GraphApiError, graphId, graphRequest, safeErrorMessage } from "./graph";

const log = logger("oauth");

export const OAUTH_STATE_COOKIE = "ig_oauth_state";
export const OAUTH_STATE_MAX_AGE_S = 10 * 60;
export const OAUTH_CALLBACK_PATH = "/api/instagram/oauth/callback";

/** Machine-readable failure reasons surfaced to the settings page as `?error=<code>`. */
export type OAuthErrorCode =
  | "missing_app_credentials"
  | "access_denied"
  | "invalid_state"
  | "missing_code"
  | "missing_permissions"
  | "token_exchange_failed"
  | "no_instagram_account"
  | "multiple_instagram_accounts"
  | "profile_fetch_failed";

export class OAuthFlowError extends Error {
  override readonly name = "OAuthFlowError";
  constructor(
    readonly code: OAuthErrorCode,
    readonly cause?: unknown,
  ) {
    super(code);
  }
}

/** The redirect URI registered in the Meta app dashboard. */
export function oauthRedirectUri(): string {
  return `${appUrl()}${OAUTH_CALLBACK_PATH}`;
}

/* ---------------------------------- state ---------------------------------- */

function signState(state: string): string {
  return createHmac("sha256", deriveKey("session")).update(`ig-oauth:${state}`).digest("base64url");
}

/** New CSRF state: `state` goes to Meta, `cookieValue` into an httpOnly cookie. */
export function createOAuthState(): { state: string; cookieValue: string } {
  const state = randomToken(32);
  return { state, cookieValue: `${state}.${signState(state)}` };
}

/** Timing-safe check that the returned `state` matches the signed cookie. */
export function verifyOAuthState(returnedState: string | null, cookieValue: string | undefined): boolean {
  if (!returnedState || !cookieValue) return false;
  const dot = cookieValue.lastIndexOf(".");
  if (dot <= 0) return false;
  const state = cookieValue.slice(0, dot);
  const sig = cookieValue.slice(dot + 1);
  return safeEqual(sig, signState(state)) && safeEqual(state, returnedState);
}

/* ---------------------------------- flow ----------------------------------- */

interface AppCredentials {
  appId: string;
  appSecret: string;
  configId: string;
}

async function getAppCredentials(): Promise<AppCredentials> {
  const s = await getSettings(["meta.appId", "meta.appSecret", "meta.configId"]);
  const appId = s["meta.appId"];
  const appSecret = s["meta.appSecret"];
  const configId = s["meta.configId"];
  if (!appId || !appSecret || !configId) throw new OAuthFlowError("missing_app_credentials");
  return { appId, appSecret, configId };
}

/**
 * Builds the Unified Login (Facebook Login for Business) authorization URL. The dashboard
 * configuration selected by `config_id` carries the permissions and assets, so no `scope`
 * parameter is sent. `prompt=login` shows both the Instagram and Facebook sign-in choices;
 * `override_default_response_type=true` makes the configuration return a `code`. Pure.
 */
export function buildUnifiedAuthorizeUrl(params: {
  appId: string;
  configId: string;
  redirectUri: string;
  state: string;
}): string {
  const url = new URL(FB_AUTHORIZE_URL);
  url.searchParams.set("client_id", params.appId);
  url.searchParams.set("config_id", params.configId);
  url.searchParams.set("redirect_uri", params.redirectUri);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("override_default_response_type", "true");
  url.searchParams.set("prompt", "login");
  url.searchParams.set("state", params.state);
  return url.toString();
}

/** Builds the authorization URL from the saved Meta app settings. */
export async function buildAuthorizeUrl(state: string): Promise<string> {
  const { appId, configId } = await getAppCredentials();
  return buildUnifiedAuthorizeUrl({ appId, configId, redirectUri: oauthRedirectUri(), state });
}

/** An Instagram professional account shared with the app, from account discovery. */
export interface DiscoveredAccount {
  id: string;
  username: string | null;
}

/**
 * Picks the account to connect from the discovered (shared) accounts. This instance serves one
 * Instagram account: zero shared accounts and several shared accounts are both hard errors
 * (never silently pick the first), except that reconnecting keeps the already-connected account
 * when it is among the shared ones. Pure.
 */
export function selectInstagramAccount(
  accounts: readonly DiscoveredAccount[],
  existingIgUserId: string | null | undefined,
): DiscoveredAccount {
  const unique = [...new Map(accounts.map((a) => [a.id, a])).values()];
  if (unique.length === 0) {
    throw new OAuthFlowError(
      "no_instagram_account",
      new Error(
        "Meta returned no Instagram account for this login (assigned_instagram_accounts was empty). " +
          "Share a professional (Business/Creator) Instagram account that belongs to the selected " +
          "business portfolio during the login, then try again.",
      ),
    );
  }
  if (existingIgUserId) {
    const existing = unique.find((a) => a.id === existingIgUserId);
    if (existing) return existing;
  }
  if (unique.length > 1) {
    throw new OAuthFlowError(
      "multiple_instagram_accounts",
      new Error(
        `Meta shared ${unique.length} Instagram accounts (${unique
          .map((a) => (a.username ? `@${a.username}` : a.id))
          .join(", ")}); this instance serves one. Share only the intended account and try again.`,
      ),
    );
  }
  return unique[0]!;
}

const permissionsSchema = z.object({
  data: z.array(z.object({ permission: z.string(), status: z.string() })).optional(),
});

const assignedAccountsSchema = z.object({
  data: z.array(z.object({ id: graphId, username: z.string().optional() })),
  paging: z
    .object({ cursors: z.object({ after: z.string().optional() }).optional(), next: z.string().optional() })
    .optional(),
});

/** Safety cap for discovery pagination; a portfolio sharing more accounts than this is a setup error. */
const DISCOVERY_MAX_PAGES = 20;

/**
 * Discovers the Instagram accounts the system-user token can access
 * (`GET /me/assigned_instagram_accounts?fields=id,username`, cursor-paginated).
 * `/me` is the system user under Unified Login, not the Instagram account.
 */
async function discoverInstagramAccounts(accessToken: string): Promise<DiscoveredAccount[]> {
  const accounts = new Map<string, DiscoveredAccount>();
  let after: string | undefined;
  for (let page = 0; page < DISCOVERY_MAX_PAGES; page++) {
    const res = await graphRequest({
      path: "/me/assigned_instagram_accounts",
      query: { fields: "id,username", after },
      accessToken,
      schema: assignedAccountsSchema,
    });
    for (const a of res.data) accounts.set(a.id, { id: a.id, username: a.username ?? null });
    const next = res.paging?.cursors?.after;
    // A cursor can linger on the final page; an empty page (or no cursor change) ends discovery.
    if (res.data.length === 0 || !next || next === after) return [...accounts.values()];
    after = next;
  }
  throw new OAuthFlowError(
    "profile_fetch_failed",
    new Error("Instagram account discovery did not finish (too many pages)"),
  );
}

/**
 * Verifies the granted permissions via `GET /me/permissions` when Meta answers it. A successful
 * answer missing a required permission refuses the connection; a failed read is logged and the
 * connection proceeds (feature calls will surface a real permission problem). Never throws
 * except {@link OAuthFlowError} `missing_permissions`.
 */
async function verifyGrantedPermissions(accessToken: string): Promise<void> {
  let granted: string[];
  try {
    const res = await graphRequest({
      path: "/me/permissions",
      accessToken,
      schema: permissionsSchema,
      retries: 0,
      timeoutMs: 5_000,
    });
    granted = (res.data ?? []).filter((p) => p.status === "granted").map((p) => p.permission);
  } catch (err) {
    log.warn("oauth.permissions_read_failed", { err: safeErrorMessage(err, [accessToken]) });
    return;
  }
  const missing = IG_PERMISSIONS.filter((p) => !granted.includes(p));
  if (missing.length > 0) {
    throw new OAuthFlowError(
      "missing_permissions",
      new Error(`Unified Login configuration did not grant: ${missing.join(", ")}`),
    );
  }
}

const profileSchema = z.object({
  id: graphId,
  username: z.string().min(1),
  name: z.string().optional(),
  profile_picture_url: z.string().optional(),
});

const subscribeSchema = z.object({ success: z.boolean().optional() });

export interface ConnectResult {
  account: InstagramAccount;
  /** False when the account was saved but the webhook subscription failed (retryable). */
  subscribed: boolean;
}

/**
 * Completes the Unified Login flow: code -> Business Integration System User token, verify
 * granted permissions, discover the shared Instagram account, read its profile, store the
 * encrypted token, subscribe the account to `comments` webhooks. The token may have no
 * `expires_in` (non-expiring configuration) and has no refresh flow. Throws {@link OAuthFlowError}.
 */
export async function completeOAuth(rawCode: string): Promise<ConnectResult> {
  const { appId, appSecret } = await getAppCredentials();
  const code = rawCode.replace(/#_$/, "");

  let token: z.infer<typeof tokenResponseSchema>;
  try {
    token = await graphRequest({
      path: FB_TOKEN_URL,
      query: {
        client_id: appId,
        client_secret: appSecret,
        redirect_uri: oauthRedirectUri(),
        code,
      },
      schema: tokenResponseSchema,
      retries: 0,
    });
  } catch (err) {
    throw new OAuthFlowError("token_exchange_failed", err);
  }

  await verifyGrantedPermissions(token.access_token);

  let discovered: DiscoveredAccount[];
  try {
    discovered = await discoverInstagramAccounts(token.access_token);
  } catch (err) {
    if (err instanceof OAuthFlowError) throw err;
    throw new OAuthFlowError("profile_fetch_failed", err);
  }
  const existing = await getActiveAccount().catch(() => null);
  const selected = selectInstagramAccount(discovered, existing?.igUserId);

  let username = selected.username;
  let name: string | null = null;
  let profilePictureUrl: string | null = null;
  try {
    const profile = await graphRequest({
      path: `/${encodeURIComponent(selected.id)}`,
      query: { fields: "id,username,name,profile_picture_url" },
      accessToken: token.access_token,
      schema: profileSchema,
    });
    username = profile.username;
    name = profile.name ?? null;
    profilePictureUrl = profile.profile_picture_url ?? null;
  } catch (err) {
    // Discovery already gave us the id (and usually the username); only a missing username is fatal.
    if (!username) throw new OAuthFlowError("profile_fetch_failed", err);
    log.warn("oauth.profile_read_failed", { err: safeErrorMessage(err, [token.access_token]) });
  }

  const account = await upsertAccount({
    igUserId: selected.id,
    username,
    name,
    profilePictureUrl,
    accessToken: token.access_token,
    expiresInSeconds: token.expires_in ?? null,
  });

  const status = await subscribeAndRecord(token.access_token, account.igUserId, "connect");
  return { account, subscribed: status.ok };
}

/** Subscribes the account to `comments` and `messaging_postbacks` webhook fields. Returns false on failure. */
export async function subscribeToWebhooks(accessToken: string, igUserId: string): Promise<boolean> {
  return (await subscribeWithDetails(accessToken, igUserId)).ok;
}

/** Webhook fields we subscribe to: comments (engine) and postbacks (follow gate button). */
export const WEBHOOK_SUBSCRIBED_FIELDS = "comments,messaging_postbacks";

const subscribedAppsSchema = z.object({
  data: z.array(z.looseObject({ subscribed_fields: z.array(z.string()).optional() })).optional(),
});

/**
 * `POST /{ig-id}/subscribed_apps` with `subscribed_fields=comments,messaging_postbacks`, then
 * (best-effort) reads back the subscribed fields. Under Unified Login the subscription is per
 * Instagram account id — `/me` is the system user and cannot be subscribed. Never throws for
 * Graph API errors; the error text is token-free.
 */
export async function subscribeWithDetails(
  accessToken: string,
  igUserId: string,
): Promise<{ ok: boolean; fields?: string[]; error?: string }> {
  const path = `/${encodeURIComponent(igUserId)}/subscribed_apps`;
  try {
    const res = await graphRequest({
      method: "POST",
      path,
      form: { subscribed_fields: WEBHOOK_SUBSCRIBED_FIELDS },
      accessToken,
      schema: subscribeSchema,
      idempotent: true,
    });
    if (res.success === false) return { ok: false, error: "Instagram answered success: false" };
  } catch (err) {
    if (err instanceof GraphApiError) return { ok: false, error: safeErrorMessage(err, [accessToken], 300) };
    throw err;
  }
  try {
    const current = await graphRequest({
      path,
      accessToken,
      schema: subscribedAppsSchema,
      retries: 0,
      timeoutMs: 5_000,
    });
    const fields = [...new Set((current.data ?? []).flatMap((d) => d.subscribed_fields ?? []))].slice(0, 20);
    return { ok: true, fields };
  } catch {
    return { ok: true };
  }
}

/** Subscribes and persists the outcome in the `webhook.subscription` setting (best-effort). */
export async function subscribeAndRecord(
  accessToken: string,
  igUserId: string,
  source: SubscriptionStatus["source"],
): Promise<SubscriptionStatus> {
  const result = await subscribeWithDetails(accessToken, igUserId);
  const status: SubscriptionStatus = {
    ok: result.ok,
    at: new Date().toISOString(),
    source,
    ...(result.fields ? { fields: result.fields } : {}),
    ...(result.error ? { error: result.error } : {}),
  };
  try {
    await setSetting("webhook.subscription", status);
  } catch (err) {
    log.warn("webhook.subscription_record_failed", { err: safeErrorMessage(err) });
  }
  log.info("webhook.subscribed", { ok: status.ok, source, fields: status.fields });
  return status;
}
