# Gateway step 32 report: the pane's token leaves cookies behind

**2026-10-19.** Found by using the pane, not by its tests. While checking step 31 in a browser, signing in to a demo pane on `localhost:8761` signed the live pane on `localhost:8760` out. **Browser cookies are scoped to a host name, not a port**, so both panes shared one cookie, and the second sign-in replaced the first.

The inconvenience pointed at a real hole: **every server on any localhost port received the pane's cookie, and so its token.** Plenty of local tools and development servers listen on localhost. Any of them, or any page one of them serves, could have read the operator's view and pressed its buttons. Steps 30 and 31 claimed "only your signed-in browser"; that held for other sites, but not for other local servers.

## What changed

- **No cookie at all.** `purser-admin pane` prints `http://localhost:PORT/#token=...`.
  - The token is in the URL's fragment, which a browser never sends to any server.
  - The page's script moves it into `sessionStorage`, which is scoped to this exact origin (port included) and to the tab, then clears the fragment from the address bar and history.
  - Every data request and action carries the token as `Authorization: Bearer ...`.
- **The page itself needs no token.** The HTML, script and style hold no data. Every `/api/...` path needs the header, or gets `401`.
- **Actions keep their other guards:** a localhost Host, the pane's own Origin, and `X-Purser-Pane: act`. A page elsewhere can't set the token header anyway, since it doesn't have the token.
- **Each new tab needs the link.** `sessionStorage` is per tab. Restarting the pane makes a new token.

## Result

- **731 tests pass** (2 new, 4 rewritten). One full run (405 s), and the process tests three more times (272 each).
- **Tests:**
  - **Changed:** sign-in tests now check that data needs the printed token, and that no `Set-Cookie` header is ever sent.
  - **Added:**
    - no cookie is ever a key: the right token sent as a cookie, under any name, unlocks nothing;
    - the page's script never touches `document.cookie` or `localStorage`, and clears the fragment.
- **Seen in the browser** on Matt's live service: the link signed in, the address bar showed `http://localhost:8760/` with the fragment gone, `document.cookie` was empty, and the token was in `sessionStorage`.
- **Planted bugs: 6.** Five caught:
  - a cookie accepted as the token;
  - a cookie set;
  - data served without the token;
  - the token kept in `localStorage`;
  - the fragment left in the address bar.

  The survivor, accepting the token without the word "Bearer", is equivalent: the exact token is still required.

## Limits

- **Anything that can read the terminal or the browser tab has the token.** That's the same as before, and the same as for any local admin tool.
- **A malicious extension in the browser** can read the page and its storage. Purser can't defend against the browser it's shown in.
