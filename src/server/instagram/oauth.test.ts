import { describe, expect, it } from "vitest";
import { GRAPH_BASE_URL } from "./constants";
import { buildUnifiedAuthorizeUrl, OAuthFlowError, selectInstagramAccount } from "./oauth";

describe("buildUnifiedAuthorizeUrl", () => {
  it("builds the Facebook Login for Business dialog URL with config_id and no scope", () => {
    const url = new URL(
      buildUnifiedAuthorizeUrl({
        appId: "1930779811689588",
        configId: "2210316612948779",
        redirectUri: "https://autodm.example.com/api/instagram/oauth/callback",
        state: "state-123",
      }),
    );
    expect(url.origin + url.pathname).toBe("https://www.facebook.com/dialog/oauth");
    expect(url.searchParams.get("client_id")).toBe("1930779811689588");
    expect(url.searchParams.get("config_id")).toBe("2210316612948779");
    expect(url.searchParams.get("redirect_uri")).toBe(
      "https://autodm.example.com/api/instagram/oauth/callback",
    );
    expect(url.searchParams.get("response_type")).toBe("code");
    expect(url.searchParams.get("override_default_response_type")).toBe("true");
    expect(url.searchParams.get("prompt")).toBe("login");
    expect(url.searchParams.get("state")).toBe("state-123");
    // Permissions live in the dashboard configuration; a scope param must never be sent.
    expect(url.searchParams.has("scope")).toBe(false);
  });

  it("pins Graph calls to graph.facebook.com", () => {
    expect(GRAPH_BASE_URL).toBe("https://graph.facebook.com/v25.0");
  });
});

describe("selectInstagramAccount", () => {
  it("returns the single shared account", () => {
    expect(selectInstagramAccount([{ id: "178", username: "shop" }], null)).toEqual({
      id: "178",
      username: "shop",
    });
  });

  it("fails clearly when Meta shared no account (data: [])", () => {
    const err = (() => {
      try {
        selectInstagramAccount([], null);
      } catch (e) {
        return e;
      }
      throw new Error("expected throw");
    })();
    expect(err).toBeInstanceOf(OAuthFlowError);
    expect((err as OAuthFlowError).code).toBe("no_instagram_account");
    expect(String((err as OAuthFlowError).cause)).toMatch(/professional/);
  });

  it("refuses to guess between several shared accounts", () => {
    expect(() =>
      selectInstagramAccount(
        [
          { id: "1", username: "one" },
          { id: "2", username: "two" },
        ],
        null,
      ),
    ).toThrowError(expect.objectContaining({ code: "multiple_instagram_accounts" }));
  });

  it("keeps the already-connected account on reconnect, deduping pages", () => {
    const accounts = [
      { id: "1", username: "one" },
      { id: "2", username: "two" },
      { id: "2", username: "two" },
    ];
    expect(selectInstagramAccount(accounts, "2").id).toBe("2");
    expect(selectInstagramAccount([{ id: "2", username: "two" }, ...accounts], "2").id).toBe("2");
  });
});
