import "server-only";

/**
 * Instagram API with Unified Login endpoints.
 *
 * Unified Login is Facebook Login for Business with a dashboard configuration (`config_id`):
 * the login dialog lives on facebook.com, the code exchange returns a Business Integration
 * System User access token, and every Graph call goes to graph.facebook.com with the Instagram
 * professional account id as the primary object (never `/me`, which is the system user).
 * Meta no longer offers "API setup with Instagram login" (graph.instagram.com) for new apps.
 *
 * Graph API version: v25.0 was released 2026-02-18 (v26.0 on 2026-07-29). We pin to v25.0,
 * a version with a long support window that every endpoint used here supports. Bump deliberately
 * after reading https://developers.facebook.com/docs/graph-api/changelog/versions
 */
export const GRAPH_API_VERSION = "v25.0";
export const GRAPH_HOST = "https://graph.facebook.com";
export const GRAPH_BASE_URL = `${GRAPH_HOST}/${GRAPH_API_VERSION}`;

/** Facebook Login for Business authorization dialog (user-facing). Permissions come from the
 * dashboard configuration selected by `config_id`; no `scope` parameter is sent. */
export const FB_AUTHORIZE_URL = "https://www.facebook.com/dialog/oauth";
/** Code -> Business Integration System User token exchange (GET, Meta app id/secret). */
export const FB_TOKEN_URL = `${GRAPH_BASE_URL}/oauth/access_token`;

/**
 * Permissions the Unified Login configuration must grant (checked via `GET /me/permissions`
 * after the exchange). These are the Facebook-host `instagram_*` family — the
 * `instagram_business_*` look-alikes belong to Instagram Login and grant nothing here.
 */
export const IG_PERMISSIONS = [
  "instagram_basic",
  "instagram_manage_comments",
  "instagram_manage_messages",
] as const;

/** Meta limit for Private Reply / DM text. */
export const DM_MAX_CHARS = 1000;
/** Button template `text` limit (Messenger Platform templates). */
export const BUTTON_TEMPLATE_TEXT_MAX = 640;
/** Button title limit. */
export const BUTTON_TITLE_MAX = 20;
/** Instagram caption/comment limit. */
export const COMMENT_MAX_CHARS = 2200;
