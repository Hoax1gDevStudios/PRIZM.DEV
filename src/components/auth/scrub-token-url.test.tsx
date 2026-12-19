import { cleanup, render } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { ScrubTokenFromUrl } from "./scrub-token-url";

describe("ScrubTokenFromUrl", () => {
  afterEach(() => {
    cleanup();
    window.history.replaceState(null, "", "/");
  });

  it("removes the token from the address bar without navigating", () => {
    window.history.replaceState({ marker: 1 }, "", "/reset-password?token=abc123");
    const length = window.history.length;
    render(<ScrubTokenFromUrl />);
    expect(window.location.pathname).toBe("/reset-password");
    expect(window.location.search).toBe("");
    expect(window.history.length).toBe(length);
    expect(window.history.state).toEqual({ marker: 1 });
  });

  it("keeps other query parameters and the hash", () => {
    window.history.replaceState(null, "", "/verify-email?next=%2Fapp&token=abc123#top");
    render(<ScrubTokenFromUrl />);
    expect(window.location.search).toBe("?next=%2Fapp");
    expect(window.location.hash).toBe("#top");
  });

  it("leaves URLs without a token alone", () => {
    window.history.replaceState(null, "", "/verify-email?foo=bar");
    render(<ScrubTokenFromUrl />);
    expect(window.location.search).toBe("?foo=bar");
  });
});
