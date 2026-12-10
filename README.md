# Login Lab

**Watch a "Sign in with …" happen message by message, then break it seven ways.**

Live playground: **https://lukascs.github.io/login-lab/**

An OpenID Connect provider and an app that trusts it, written from the specifications in TypeScript with no
auth library. The same code runs in two places:

- **in your browser**, as a playground: the provider, the app, Ana's browser and the attacker Mallory all run
  on a pretend network inside the page, so every redirect, parameter and token can be shown;
- **as two real servers** on real sockets (`node src/server.ts`), where a real browser travels between them
  with real cookies.

Nothing in the playground is a recording. The provider signs real RS256 tokens with a key made when the page
opens, and each attack runs against the nine defence switches as you set them: it works, or it does not.

![The table: which defence stops which attack](docs/table.png)

## The seven attacks and the nine defences

| Attack | What Mallory gets | The defence made for it |
|---|---|---|
| Login CSRF | Ana's browser is signed in as Mallory | the app checks `state` |
| Code interception | tokens for Ana, from a code read on its way back | the app uses PKCE |
| Look-alike redirect address | the code is sent to `app.lab.test.evil.test` | the provider compares the address letter for letter |
| `alg: none` | a hand-written ID token is accepted | the app accepts RS256 only |
| Audience confusion | a real token issued for another app is accepted | the app checks `aud` |
| Code replay | tokens from a code that was already used | codes work once; a second use revokes the first |
| Stolen refresh token | access for as long as she likes | refresh tokens rotate; an old one coming back revokes the login |

The other two switches are "check `nonce`" in the app and "require PKCE" in the provider.

The playground works out the table above by running every attack against every defence alone (63 runs) plus
each attack with nothing and with everything switched on. What it shows:

- `state`, `nonce` and PKCE overlap: each ties the answer to the browser session that asked.
- Nothing overlaps with the exact redirect address, the pinned algorithm or the audience check.
- "Require PKCE" alone stops nothing: alone it locks everybody out, because the app does not send what the
  provider demands. An attack that fails because nobody can sign in is not counted as stopped.

![An attack, stopped, with its messages](docs/attack.png)

The first part of the page is the honest sign-in: 24 messages, then the ID token opened claim by claim
([picture](docs/sign-in.png)). The consent page of the real server: [picture](docs/consent.png).

## Run it

Needs Node 24 or newer (it runs the TypeScript files directly).

```
npm ci
npm test            # 15 tests
npm run build       # the playground, into site/
node src/server.ts  # the app on http://127.0.0.1:4056, the provider on http://127.0.0.1:4055
```

Lab people: `ana` / `ana-pass` and `mallory` / `mallory-pass`. They exist only in this lab.

## How it is built

| File | What it is |
|---|---|
| `src/jwt.ts` | JWT signing and verifying (RS256) and the PKCE hash, on Web Crypto |
| `src/provider.ts` | the provider: discovery, keys, `/authorize`, login, consent, `/token`, `/userinfo` |
| `src/client.ts` | the app "Lab Notes": starts a sign-in, redeems the code, checks the ID token |
| `src/net.ts` | the pretend network and browsers (cookies, redirects) that write down every message |
| `src/world.ts` | the cast, and the list of the nine defences |
| `src/attacks.ts` | the seven attacks and the table |
| `src/server.ts` | adapters to `node:http` for the real servers |
| `web/` | the playground page; it only draws what `src/` does |

Decisions:

- **One core, two transports.** Provider and app are functions from a request to an answer. The page mounts
  them on a pretend network, the server on sockets. What the page shows is the code that the server runs.
- **Every defence is one switch in the code**, so "what does this check buy" is answered by running it.
- **Time is passed in**, so tests about expiry and refresh do not wait.
- **The real servers add headers to every page**: no framing, no `Referer`, no content-type guessing. Session
  cookies are `HttpOnly` and `SameSite=Lax`.
- **Built from** RFC 6749, RFC 7636 (PKCE), RFC 9700 (security best practice), RFC 9207 (`iss` in the answer)
  and OpenID Connect Core 1.0.

## How it was checked

- `npm test`: 15 tests. All attacks work with every defence off and fail with every defence on; each is
  stopped by its own defence with the expected reason; the whole table; the protocol rules of the provider
  (redirect address, PKCE, code lifetime and single use, client secrets, scopes, refresh rotation); a sign-in
  over real sockets; the security headers.
- `python tools/see_it_run.py`: 19 checks in a real Chrome, on the built playground and on the real servers
  (wrong password, consent, deny, cookie not readable by script, phone width). It takes the pictures in
  `docs/`. Given the live address, it runs the playground checks there.
- An accessibility scan of the page as it opens found nothing to report. The parts that appear after a button
  is pressed were not scanned.
- GitHub Actions runs the types, the tests, the build and the Chrome checks before each publish.

## What it is not

A lab, not a product: users and sessions live in memory, there is one signing key with no rotation, no
account recovery, no rate limiting on the login form. Do not put it in front of real accounts.

## License

MIT, see [LICENSE](LICENSE).
