import "server-only";
import { createHmac } from "node:crypto";
import { z } from "zod";
import { appUrl } from "@/env";
import { deriveKey, randomToken, safeEqual } from "@/server/crypto";
import type { InstagramAccount } from "@/server/db/schema";
import type { SubscriptionStatus } from "@/lib/webhook-diagnostics";
import { logger } from "@/server/log";
import { getSettings, setSetting } from "@/server/settings";
import { tokenResponseSchema, upsertAccount } from "./account";
import {
  FB_AUTHORIZE_URL,
  FB_GRAPH_BASE_URL,
  FB_TOKEN_URL,
  IG_AUTHORIZE_URL,
  IG_LONG_TOKEN_URL,
  IG_SCOPES,
  IG_SHORT_TOKEN_URL,
  isUnifiedToken,
} from "./constants";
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

function signState(payload: string): string {
  return createHmac("sha256", deriveKey("session")).update(`ig-oauth:${payload}`).digest("base64url");
}

/** New CSRF state: self-signed with timestamp so it survives cross-site redirects from facebook.com. */
export function createOAuthState(): { state: string; cookieValue: string } {
  const nonce = randomToken(16);
  const ts = Math.floor(Date.now() / 1000).toString(36);
  const payload = `${nonce}.${ts}`;
  const signed = `${payload}.${signState(payload)}`;
  return { state: signed, cookieValue: signed };
}

/** Timing-safe check that the returned `state` is genuinely signed by this server and not expired. */
export function verifyOAuthState(returnedState: string | null, cookieValue: string | undefined): boolean {
  if (!returnedState) return false;
  // Fast path: exact match with httpOnly cookie (if browser sent it)
  if (cookieValue && safeEqual(returnedState, cookieValue)) return true;
  // Fallback: verify self-signed state + expiry (handles facebook.com cross-site redirect dropping Lax cookies)
  const parts = returnedState.split(".");
  if (parts.length !== 3) return false;
  const [nonce, tsStr, sig] = parts;
  if (!nonce || !tsStr || !sig) return false;
  const payload = `${nonce}.${tsStr}`;
  if (!safeEqual(sig, signState(payload))) return false;
  const ts = Number.parseInt(tsStr, 36);
  if (!Number.isFinite(ts)) return false;
  const ageSeconds = Math.floor(Date.now() / 1000) - ts;
  return ageSeconds >= -60 && ageSeconds <= OAUTH_STATE_MAX_AGE_S;
}

/* ---------------------------------- flow ----------------------------------- */

async function getAppCredentials(): Promise<{ appId: string; appSecret: string; loginConfigId: string }> {
  const s = await getSettings(["meta.appId", "meta.appSecret", "meta.loginConfigId"]);
  const appId = s["meta.appId"];
  const appSecret = s["meta.appSecret"];
  const loginConfigId = s["meta.loginConfigId"] ?? "";
  if (!appId || !appSecret) throw new OAuthFlowError("missing_app_credentials");
  return { appId, appSecret, loginConfigId };
}

/** Builds the authorization URL (Meta Unified Login if `meta.loginConfigId` is set, otherwise Instagram Login). */
export async function buildAuthorizeUrl(state: string): Promise<string> {
  const { appId, loginConfigId } = await getAppCredentials();
  if (loginConfigId) {
    const url = new URL(FB_AUTHORIZE_URL);
    url.searchParams.set("client_id", appId);
    url.searchParams.set("redirect_uri", oauthRedirectUri());
    url.searchParams.set("response_type", "code");
    url.searchParams.set("config_id", loginConfigId);
    url.searchParams.set("state", state);
    return url.toString();
  }
  const url = new URL(IG_AUTHORIZE_URL);
  url.searchParams.set("client_id", appId);
  url.searchParams.set("redirect_uri", oauthRedirectUri());
  url.searchParams.set("response_type", "code");
  url.searchParams.set("scope", IG_SCOPES.join(","));
  url.searchParams.set("state", state);
  url.searchParams.set("enable_fb_login", "0");
  url.searchParams.set("force_reauth", "true");
  return url.toString();
}

const permissionsSchema = z
  .union([z.array(z.string()), z.string()])
  .optional()
  .transform((p) => (typeof p === "string" ? p.split(",").map((s) => s.trim()) : p));

/** Docs show both a flat object and a `{ data: [...] }` wrapper; accept either. */
const shortTokenItem = z.object({ access_token: z.string().min(1), permissions: permissionsSchema });
const shortTokenSchema = z.union([
  shortTokenItem,
  z.object({ data: z.array(shortTokenItem).min(1) }).transform((d) => d.data[0]!),
]);

const profileSchema = z.object({
  user_id: graphId,
  username: z.string().min(1),
  name: z.string().optional(),
  profile_picture_url: z.string().optional(),
});

const unifiedIgAccountSchema = z.object({
  id: graphId,
  username: z.string().min(1),
  name: z.string().optional(),
  profile_picture_url: z.string().optional(),
});

const unifiedBusinessesSchema = z.object({
  data: z
    .array(
      z.object({
        owned_instagram_accounts: z.object({ data: z.array(unifiedIgAccountSchema).optional() }).optional(),
        client_instagram_accounts: z.object({ data: z.array(unifiedIgAccountSchema).optional() }).optional(),
      }),
    )
    .optional(),
});

const unifiedPagesSchema = z.object({
  data: z
    .array(
      z.object({
        instagram_business_account: unifiedIgAccountSchema.optional(),
      }),
    )
    .optional(),
});

const subscribeSchema = z.object({ success: z.boolean().optional() });

export interface ConnectResult {
  account: InstagramAccount;
  /** False when the account was saved but the webhook subscription failed (retryable). */
  subscribed: boolean;
}

const debugTokenSchema = z.object({
  data: z
    .object({
      granular_scopes: z
        .array(
          z.object({
            scope: z.string(),
            target_ids: z.array(z.string()).optional(),
          }),
        )
        .optional(),
    })
    .optional(),
});

const assignedIgAccountsSchema = z.object({
  data: z.array(unifiedIgAccountSchema).optional(),
});

async function fetchUnifiedInstagramProfile(
  accessToken: string,
  appId: string,
  appSecret: string,
): Promise<{ user_id: string; username: string; name?: string; profile_picture_url?: string }> {
  const errors: string[] = [];

  // 1. Official Meta Unified Login endpoint for Business Integration System User Access Tokens:
  //    GET /me/assigned_instagram_accounts
  for (const fields of ["id,username,name,profile_picture_url", "id,username"]) {
    try {
      const assigned = await graphRequest({
        path: "/me/assigned_instagram_accounts",
        query: { fields },
        accessToken,
        schema: assignedIgAccountsSchema,
      });
      const ig = assigned.data?.[0];
      if (ig) {
        return {
          user_id: ig.id,
          username: ig.username,
          name: ig.name,
          profile_picture_url: ig.profile_picture_url,
        };
      }
      errors.push(`/me/assigned_instagram_accounts(${fields}): empty data`);
    } catch (err) {
      const msg = safeErrorMessage(err, [accessToken]);
      errors.push(`/me/assigned_instagram_accounts(${fields}): ${msg}`);
      log.warn("oauth.unified_assigned_accounts_failed", { fields, err: msg });
    }
  }

  // 2. Fallback: inspect granular_scopes via /debug_token to get authorized Instagram account ID(s), then fetch /{igId}.
  try {
    const debug = await graphRequest({
      path: `${FB_GRAPH_BASE_URL}/debug_token`,
      query: {
        input_token: accessToken,
        access_token: `${appId}|${appSecret}`,
      },
      schema: debugTokenSchema,
      retries: 0,
    });
    const allScopes = debug.data?.granular_scopes ?? [];
    const igScopes = allScopes.filter((s) => s.scope.startsWith("instagram_"));
    const targetIds = [...new Set(igScopes.flatMap((s) => s.target_ids ?? []))];
    if (targetIds.length === 0) {
      errors.push(`debug_token: no instagram target_ids (scopes=${allScopes.map((s) => s.scope).join(",")})`);
    }
    for (const igId of targetIds) {
      for (const fields of ["id,username,name,profile_picture_url", "id,username"]) {
        try {
          const ig = await graphRequest({
            path: `/${igId}`,
            query: { fields },
            accessToken,
            schema: unifiedIgAccountSchema,
          });
          return {
            user_id: ig.id,
            username: ig.username,
            name: ig.name,
            profile_picture_url: ig.profile_picture_url,
          };
        } catch (err) {
          const msg = safeErrorMessage(err, [accessToken]);
          errors.push(`/${igId}(${fields}): ${msg}`);
          log.warn("oauth.unified_target_id_lookup_failed", { igId, fields, err: msg });
        }
      }
    }
  } catch (err) {
    const msg = safeErrorMessage(err, [accessToken, appSecret]);
    errors.push(`debug_token: ${msg}`);
    log.warn("oauth.unified_debug_token_failed", { err: msg });
  }

  // 2. Fallback: Business Portfolio owned/client Instagram accounts (when business_management is granted).
  try {
    const biz = await graphRequest({
      path: "/me/businesses",
      query: {
        fields:
          "id,name,owned_instagram_accounts{id,username,name,profile_picture_url},client_instagram_accounts{id,username,name,profile_picture_url}",
      },
      accessToken,
      schema: unifiedBusinessesSchema,
    });
    for (const b of biz.data ?? []) {
      const ig = b.owned_instagram_accounts?.data?.[0] ?? b.client_instagram_accounts?.data?.[0];
      if (ig) {
        return {
          user_id: ig.id,
          username: ig.username,
          name: ig.name,
          profile_picture_url: ig.profile_picture_url,
        };
      }
    }
  } catch (err) {
    const msg = safeErrorMessage(err, [accessToken]);
    errors.push(`/me/businesses: ${msg}`);
    log.warn("oauth.unified_businesses_lookup_failed", { err: msg });
  }

  // 3. Fallback: Facebook Pages linked to an Instagram Business account.
  try {
    const pages = await graphRequest({
      path: "/me/accounts",
      query: { fields: "instagram_business_account{id,username,name,profile_picture_url}" },
      accessToken,
      schema: unifiedPagesSchema,
    });
    for (const p of pages.data ?? []) {
      const ig = p.instagram_business_account;
      if (ig) {
        return {
          user_id: ig.id,
          username: ig.username,
          name: ig.name,
          profile_picture_url: ig.profile_picture_url,
        };
      }
    }
  } catch (err) {
    errors.push(`/me/accounts: ${safeErrorMessage(err, [accessToken])}`);
  }

  throw new Error(errors.join(" | ").slice(0, 300) || "No Instagram professional account found");
}

/**
 * Completes the OAuth flow: code -> token, fetch profile, store the
 * encrypted token, subscribe the app to `comments` webhooks. Throws {@link OAuthFlowError}.
 */
export async function completeOAuth(rawCode: string): Promise<ConnectResult> {
  const { appId, appSecret, loginConfigId } = await getAppCredentials();
  // Instagram/Facebook may append `#_` to the code in the redirect; strip it if it leaked into the value.
  const code = rawCode.replace(/#_$/, "");

  let longToken: z.infer<typeof tokenResponseSchema>;
  try {
    if (loginConfigId) {
      longToken = await graphRequest({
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
    } else {
      const short = await graphRequest({
        method: "POST",
        path: IG_SHORT_TOKEN_URL,
        form: {
          client_id: appId,
          client_secret: appSecret,
          grant_type: "authorization_code",
          redirect_uri: oauthRedirectUri(),
          code,
        },
        schema: shortTokenSchema,
        retries: 0,
      });
      if (short.permissions && !IG_SCOPES.every((s) => short.permissions!.includes(s))) {
        throw new OAuthFlowError("missing_permissions");
      }
      longToken = await graphRequest({
        path: IG_LONG_TOKEN_URL,
        query: { grant_type: "ig_exchange_token", client_secret: appSecret },
        accessToken: short.access_token,
        schema: tokenResponseSchema,
      });
    }
  } catch (err) {
    if (err instanceof OAuthFlowError) throw err;
    throw new OAuthFlowError("token_exchange_failed", err);
  }

  let profile: z.infer<typeof profileSchema>;
  try {
    if (loginConfigId || isUnifiedToken(longToken.access_token)) {
      profile = await fetchUnifiedInstagramProfile(longToken.access_token, appId, appSecret);
    } else {
      profile = await graphRequest({
        path: "/me",
        query: { fields: "user_id,username,name,profile_picture_url" },
        accessToken: longToken.access_token,
        schema: profileSchema,
      });
    }
  } catch (err) {
    throw new OAuthFlowError("profile_fetch_failed", err);
  }

  const account = await upsertAccount({
    igUserId: profile.user_id,
    username: profile.username,
    name: profile.name ?? null,
    profilePictureUrl: profile.profile_picture_url ?? null,
    accessToken: longToken.access_token,
    expiresInSeconds: longToken.expires_in ?? null,
  });

  const status = await subscribeAndRecord(longToken.access_token, "connect", profile.user_id);
  return { account, subscribed: status.ok };
}

/** Subscribes the app to the account's `comments` and `messaging_postbacks` webhook fields. Returns false on failure. */
export async function subscribeToWebhooks(accessToken: string, igUserId?: string): Promise<boolean> {
  return (await subscribeWithDetails(accessToken, igUserId)).ok;
}

/** Webhook fields we subscribe to: comments (engine) and postbacks (follow gate button). */
export const WEBHOOK_SUBSCRIBED_FIELDS = "comments,messaging_postbacks";

const subscribedAppsSchema = z.object({
  data: z.array(z.looseObject({ subscribed_fields: z.array(z.string()).optional() })).optional(),
});

/**
 * `POST /{me|igUserId}/subscribed_apps?subscribed_fields=comments,messaging_postbacks`, then (best-effort) reads back the
 * subscribed fields. Never throws for Graph API errors; the error text is token-free.
 */
export async function subscribeWithDetails(
  accessToken: string,
  igUserId?: string,
): Promise<{ ok: boolean; fields?: string[]; error?: string }> {
  const basePath = isUnifiedToken(accessToken) && igUserId ? `/${igUserId}/subscribed_apps` : "/me/subscribed_apps";
  try {
    const res = await graphRequest({
      method: "POST",
      path: basePath,
      query: { subscribed_fields: WEBHOOK_SUBSCRIBED_FIELDS },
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
      path: basePath,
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
  source: SubscriptionStatus["source"],
  igUserId?: string,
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
