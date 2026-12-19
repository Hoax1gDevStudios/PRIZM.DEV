"use client";

import { useEffect } from "react";

/**
 * One-time credentials arrive in the query string of emailed links. The page already holds the value it needs (the
 * server passes it down as a prop), so remove it from the address bar straight away. That keeps it out of browser
 * history, screenshots, shared screens and copied URLs, and stops later navigation from sending it as a referrer.
 * Reloading the page after this point shows the "missing link" state; the emailed link still works until it is used or expires.
 */
export function ScrubTokenFromUrl() {
  useEffect(() => {
    const url = new URL(window.location.href);
    if (!url.searchParams.has("token")) return;
    url.searchParams.delete("token");
    window.history.replaceState(window.history.state, "", `${url.pathname}${url.search}${url.hash}`);
  }, []);
  return null;
}
