# Permissions: design direction

> This document sets out the direction for permissions and *why*. It is not a spec: the code is authoritative for what exists, in the scope names and bundles, the parsed scope list, the credential and its effective scopes, and each feature's route declarations. What is not built yet is marked "Not yet" below.

Related: [agents_design.md](agents_design.md), [users_design.md](users_design.md), [secrets_design.md](secrets_design.md), [login_design.md](login_design.md)

## The problem

[agents_design.md](agents_design.md) says an agent's permissions are a ceiling its user sets, and that credentials carry scopes. This document says what a scope is, where scopes are held, how a request's permissions are worked out, and how agents and keys are created without becoming a way to gain authority.

Three things limit a request:

- **The user**, whose authority it always is. Their standing (role, revocation) can change at any time.
- **The agent**, if one is acting. Its limit is set when it is created.
- **The credential** presented. Its limit is set when it is issued.

The design keeps one rule throughout: **each layer can only narrow the ones above it.** A credential never adds to its agent, and an agent never adds to its user.

## The role is the gate; scopes only narrow

**The user's role is the primary security gate, and a scope never grants what the role does not.** Scopes exist to restrict a credential further, never to extend it. An admin scope is usable only with the administrator role *and* the scope: the route boundary checks the role whenever a route needs an admin scope, so a route cannot be declared with an admin scope and forget the role. A member whose credential names every admin scope gets nothing from them. This is also why nothing needs to stop a user writing any scope onto their own agent: a scope the user could not use anyway is harmless.

Administering an organization is likewise a gate, held as a relation to that organization and not as a scope ([orgs_design.md](orgs_design.md)). Because the role gates, it is not part of the scope intersection below. It is read live on every request ([users_design.md](users_design.md)).

## Scopes and bundles

A **scope** names one thing a credential may do, as `resource:action`, for example `agent:create`.

- **The resource** is a singular noun matching the API path, so a route's scope follows from its path.
- **Actions** come from a fixed set: `read`, `create`, `update` and `revoke`. Nothing is deleted, so there is no `delete`, and listing and reading are one action.
- **Self versus others** is a different resource, not a qualifier. Reading who you are and revoking the credential you present need no scope: neither widens what anyone can do, and a credential with no scopes can still sign itself out. Revoking your *other* credentials is a scope.
- **`default` is reserved** as a resource, so a bundle can never look like a scope.

A **bundle** is a named set of scopes defined in code. Bundles do not contain other bundles, so reading a bundle's definition tells you everything it grants.

| Bundle | Holds | Used for |
|---|---|---|
| `default:session` | every scope | every session |
| `default:admin` | every scope (today the same list as `default:session`) | a key that stands in for a platform administrator |
| `default:user` | every scope that is not an admin scope, except `member:revoke` | a user's own API keys |
| `default:agent` | `agent:read` | an agent and its keys |

Tests require `default:session` and `default:admin` to hold every scope and `default:user` every non-admin one but `member:revoke`, so a new scope cannot be left out of them silently.

`default:admin` is everything a platform administrator may do, for an API key. A platform administrator's authority is the whole scope set, admin scopes included, so today it is an alias of `default:session`'s list. It is a name of its own so the two can diverge (a session could hold less than an administrator's key, or the reverse) without either silently following the other; the code defines both from one internal list until then. Like every bundle it grants nothing by itself: the role gate still refuses its admin scopes to anyone who is not an administrator, so naming it on a member's key is harmless, and latent if the member is later promoted. Lists are compared as written, so `default:admin` and `default:session` are not interchangeable when an agent creates an agent.

A scope list can name individual scopes, bundles, or both. Bundles are **expanded when a request is checked**, not when a list is written, so adding a scope to a bundle reaches every agent and credential that names it. Listing scopes individually is how to opt out: an explicit list never changes.

The default bundles are where "elevated, never a default" lives. `default:user` includes `agent:create`, because users are expected to create agents rather than hand their own keys to software. `default:agent` does not, so an agent can create agents only if that is named for it. `default:user` leaves out `member:revoke`, which revokes other people's accounts: a session has it, and a user who wants a key with that power names it.

Unknown names are refused wherever a list is written, because a typo should fail loudly rather than produce a credential that silently can do nothing. Reading is the opposite: a name the code no longer knows grants nothing, so removing a scope only ever removes access. Lists are parsed once, refused whole when invalid, bounded in length, and kept exactly as written.

## Where scopes live

| Layer | Held as | Can it change while the credential is valid? |
|---|---|---|
| User | Their role. It gates admin scopes; it is not mapped to bundles. | Yes, so it is read live |
| Agent | Two lists, apart: its scope list (authsu's scopes and bundles) and its app-scope list (`pages:*`, `mcp:*`), each written when it is created | Only through the agent routes. A consent that creates a new agent gives it the lists the user chose; no OAuth flow ever changes a list afterwards ([agents_design.md](agents_design.md#credentials)) |
| API key | Its scope list, written when it is issued | No |
| OAuth access token (for authsu) | The authsu names in its scope | The token's scope never widens; which names count is read live |
| Session | Always `default:session` | No |

**The agent's list is its primary permission set, and every credential it holds only narrows it.** A key and an OAuth token an agent holds are alike in this: each stores a claim of what it may do, and the agent's list, read now, is the ceiling. An OAuth token the user holds (the trusted client's grant) has no agent, so only its own list limits it, as a session's does.

**A credential's scopes are fixed when it is issued**, and nothing changes them afterwards. Whatever can change, the role, the account's standing, the agent's standing, is read on every request, in the same read that resolves the credential ([secrets_design.md](secrets_design.md)). A credential carries nothing: the scopes are stored with it and read with it.

**An agent's lists are changed only through the agent routes, never by an OAuth flow.** An agent a user creates takes the lists the user names. An agent made at an OAuth consent takes exactly the authsu scopes and bundles, and the app scopes, the user chose for it, and an agent the user attached is never written, so several grants may share one agent without any of them reshaping what it may do ([oauth_design.md](oauth_design.md#consent-and-sign-in)). Effective permissions are always computed at read time and never stored to make a read work: what a grant's token may do is its scope intersected, now, with what the resource defines and with the matching list of the agent that holds it: the agent's `scopes` for authsu's own names, and its `app_scopes` for the app's. The app's own scopes (`pages:*`, `mcp:*`) are not held in the first list: an agent has a separate app-scope list for them ([agents_design.md](agents_design.md#credentials)), and introspection reads it live, as it reads the other, so a token never reports an app scope its agent does not have. The OpenID Connect words, and a grant the user holds (no agent), are limited by the token and the resource alone. The two lists are never merged, and the app-scope list is empty unless a request names some: there is no default for it, and the frontend pre-fills the choice a person sees.

Every list is written out in full when it is written. Nothing ever means "the default" by being absent, and an empty list is a valid, deliberate value: a credential that can use only the routes that need no scope.

## Effective permissions

On each request:

```
effective = E(credential scopes)
          ∩ E(agent scopes)          if an agent is acting
```

`E` expands bundles. The agent is read in the same statement that resolves the credential, and a credential whose agent is revoked does not resolve, so this adds no query. The role is not a term here: it gates admin scopes separately, before the scope is looked at, so a scope never grants what the role does not.

**There are three kinds of credential**, and each is one of these terms' source:

| Kind | Presented as | Its scope list |
|---|---|---|
| Session | the `__Host-session` cookie | always `default:session`: the user acting in person, limited only by the role |
| API key | `Authorization: Bearer susu_key_...` | the list stored with it |
| OAuth access token | `Authorization: Bearer susu_at_...` | the authsu names in its scope |

**A session is a user credential for this purpose.** It goes through the same calculation with `default:session`. A stronger step-up, if it comes, would be its own mechanism and not a smaller session.

A credential may list scopes its holder does not have, an admin scope on a member's key for instance. That is harmless, because the role gate refuses them, but they are latent: if the holder is later promoted, the credential gains them. That is the price of creating credentials with plain defaults, and it is why defaults are bundles rather than snapshots.

A request presents exactly one credential, read from one place: a session from its cookie, an API key or an OAuth access token from `Authorization: Bearer`. A request carrying both is ambiguous and is refused without either being resolved. The cookie accepts only a session, and the header only the two bearer kinds, told apart by the token's own tag (`susu_key_`, `susu_at_`), so a session cannot be passed off as a key, a refresh token is not a credential at all, and a key is never resolved as an OAuth token or the reverse.

**An OAuth access token is an API key in everything the calculation above says**, with differences in kind: it is held by an outside service, and the routes were written for sessions and keys.

- It is accepted at authsu's API **only for the authsu resource**: the token's own audience must be authsu (a token for the app is answered 401, as one that does not exist). Tokens that qualify are a third party's grant for authsu, the trusted client's, and tokens from the app's token exchange ([oauth_design.md](oauth_design.md#token-exchange)).
- A route accepts it **only by saying so** (`FromOAuth()` in its Access), as a sandboxed agent is refused unless a route says `InSandbox()`. The check is first, has its own code (`oauth_not_accepted`), and holds on open routes and on routes that allow agents.
- What it holds is limited to authsu's own concrete scope names; `profile`, `email` and `openid` are the OAuth flow's and are dropped, and a name authsu no longer defines is dropped on the next request.
- It never has the platform administrator's override over organizations, even for an administrator's token (`PlatformRole` is the empty role for this kind), because it is bounded to what its user does through an outside product, not their whole standing as the platform's administrator.

Which client a token was issued to, and whether that client was trusted, mattered only when its grant was created ([oauth_design.md](oauth_design.md#who-holds-the-grant-the-trusted-client)): nothing here asks, so a route sees a *kind* of credential (session, API key, OAuth access token) and the scopes it holds. There is no impersonation: no credential speaks for a user without being the user's session, a key of the user or of the user's agent, or a grant the user approved or the trusted client holds for them. There is no allow-list of first-party callers, either: the only per-client fact is the one at grant creation, and no route reads it.

## Checks outside scopes

Some requirements are about *what kind of credential* is in use, not what it is allowed. They are checked alongside the scope, never folded into it. A route declares them as flags on its Access:

- **`Sessions()`**: the credential came from a passkey ceremony, so a person was present at authsu. Issuing keys and approving an OAuth consent require this. It refuses every other kind.
- **`WithoutAgents()`**: no agent may be acting. Every credential an agent holds names the agent, so a route can refuse agents whatever scopes they hold. Renaming and revoking an agent do, because agents are flat under their user. So do the actions that change who administers an organization or who is revoked, and creating or deleting a sandbox.
- **`FromOAuth()`**: the route is right for a credential an outside service holds, and so accepts an OAuth access token. Without it the token is refused.
- **`InSandbox()`**: the route confines every query to the acting agent's sandbox, and so may be used by an agent of one. Without it a sandboxed agent is refused.
- **The administrator role**, for any route that needs an admin scope, checked together with the scope.

Whether an agent is acting is the same question for every kind of credential: does the credential name an agent. An API key an agent holds and an OAuth token an agent holds are both refused on a route that refuses agents. An OAuth token the user holds has no agent, so it is the user acting through the app they signed in to, and a route that refuses agents does not refuse it; it still needs `FromOAuth()` to be reached at all ([oauth_design.md](oauth_design.md#which-routes-take-an-oauth-token-and-why)). A route that means to be only for a person at authsu says `Sessions()`.

A route declares all of this as data, so reviewing permissions is reading a table, and leaving it out fails when the routes are built. The checks run in a fixed order, all after the credential is known to be valid:

1. an OAuth token on a route that does not accept one (`oauth_not_accepted`);
2. a sandboxed agent on a route that is not for sandboxes (`sandbox_confined`);
3. the role, for an admin scope (`forbidden`);
4. the scope, in the effective set (`insufficient_scope`); steps 3 and 4 are one call that is the only place the role and the lists are combined;
5. session-only (`forbidden`);
6. no agents (`forbidden`).

## Issuing keys

Issuing a user's own key requires a session and always refuses when an agent is acting, whatever the scopes. A leaked key cannot be used to issue more keys, and an agent cannot issue keys for itself or for other agents. *Not yet built:* the user issuing and rotating their agents' keys; today an agent's first key is issued only with the agent ([agents_design.md](agents_design.md)).

The scopes requested are checked only against the known names, not against the user's own: the intersection on every request bounds them. A request that names no scopes gets the default user bundle, written out in full.

A key lives 90 days unless its lifetime is chosen. A user's own key may be given up to a year. An agent's keys never live longer than 90 days: an agent's credential is the one most likely to sit in software, so it is the one most worth renewing.

A user's own keys are listed, read, renamed and revoked by the same routes, and only their own: another user's key, and any agent's key, are answered as a key that does not exist. A key's name is the only thing about it that changes; its scopes and expiry are fixed when it is issued. The token is shown once, in the response that issued it.

## Creating agents

`agent:create` creates an agent and returns its first key in the same response, through the same key-issuing code without that path's session and agent checks. This is the only way an agent's key is issued other than by its user; without it, an agent created by software could not act.

Creating an agent requires `agent:create` in the request's effective permissions and counts against the per-user agent limit. What happens next depends on who is asking.

**A user** (by session or key) chooses the new agent's scopes, its app scopes and its key's scopes freely. Both are bounded on every request by the role gate and by the lists themselves, so neither can exceed what the user may do. Allowing this from user keys, not only sessions, is deliberate: creating agents programmatically is a use case. If a user key leaks, the user revokes everything (see "Revocation").

**An agent** is bounded by itself:

- The new agent's scopes are a copy of the creating agent's.
- The new agent's key scopes must be a subset of the creating credential's list, compared as written. A bundle is passed on whole or not at all: a credential holding a bundle cannot hand on one scope from inside it.
- The new agent's app scopes (empty unless the request names some) must be a subset of the creating agent's own app scopes. App scopes have no bundles, so the comparison is by name. It is a condition of the write that creates the agent, read from the creating agent's row there: an agent narrowed after its request was verified cannot create a wider one, and a list outside the bound creates nothing (`app_scopes_exceeded`). The condition is the *value* of the new row's `app_scopes` column (`CASE WHEN <within> THEN <list> END`, NULL otherwise), and `app_scopes` is `NOT NULL`, so a list outside the bound fails the insert on that column and the failure names it; the sandbox condition is the value of `sandbox_kind` in the same way. There is no statement in the batch whose only job is to fail. When several of these fail at once, SQLite checks `NOT NULL` in column order and the first column named wins, so an unavailable sandbox (`sandbox_kind`) is reported before an app scope list outside its bound (`app_scopes`); a `WHERE` that matches nothing (the account revoked, the agent limit, the creating agent revoked) never reaches the columns and is the limit's conflict whatever else was wrong.

The literal comparison is what keeps this simple. If one list is contained in another, its expansion is contained in the other's expansion, however the bundles change later, because both are expanded the same way at request time:

```
effective(new) = E(new key) ∩ E(new agent)
               ⊆ E(creating credential) ∩ E(creating agent)
               = effective(creator)
```

An agent cannot create an agent more capable than the credential it used, and since agents cannot obtain keys any other way, there is no second path to check, apart from one that is not an agent's key: an OAuth token, which creates agents in a sandbox.

**An OAuth token** does not copy the creating agent, because the agent it makes is in a sandbox and not beside the creator, so it chooses the lists and the bound is applied to them. A request must name a sandbox, whoever holds the token: that is a rule about the kind of credential (an outside service holds it, and an ordinary agent would have the user's whole reach), not about which client it was issued to. Each of the new agent's list and its key's list must be entries, as written, of the access token's list and, when an agent holds the grant, of that agent's list too, which is the same containment as above taken against each layer:

```
effective(new) ⊆ E(token) ∩ E(acting agent) = effective(the grant)
```

An absent list defaults to those common entries in the token's order. A request that asks for an entry in only one of the lists is refused whole.

The same bound on the app scopes applies when an agent holds the grant (a user-held grant has no agent, so only the parser bounds the list). The new agent's scopes are copied from the creating agent *inside the write*, not taken from the request, and the write requires that agent to belong to the owner and still be active. An agent revoked between being resolved and creating an agent therefore creates nothing, and is told the limit's conflict (409), like any create whose owner is gone or at the limit, because the creating agent is joined in the write's `WHERE` and a revoked one matches no row. (An OAuth token's create bounded by a grant's agent that is revoked, or is not the owner's, asks for app scopes of a row that is not there and is `app_scopes_exceeded` (403) for any non-empty list.) The new agent is an ordinary agent of the same user, and nothing records which agent created it.

## Revocation

- **Revoking the credential making the request** needs no scope. Logout is this, for a session or a key alike, and the write itself requires the credential to be the user's.
- **Revoking one of the user's own other keys** needs `key:revoke`, which agents may never use. The write refuses the presented credential, so the route cannot become a second logout.
- **Revoking the user's other credentials**, their agents' included, is a scope that agents may never use: agents are flat under their user, so an agent holding it could revoke its siblings'. *Not yet built.*

Revoking all of a user's credentials is the simple recovery from a leak. Every credential, an agent's included, belongs to the user, so one revocation ends the user's sessions, their keys and every agent's credentials. Those agents remain, but with no credentials they cannot act. The design insists on one thing here: authorization sits in the write itself, so nothing revoked between being resolved and acting can act.

## 401 and 403 mean different things to a client

The two statuses are kept strictly apart so a client can act on the status alone:

- **401 means the credential is not valid, so the user is signed out.** No credential, a malformed, unknown, expired or revoked one, a revoked account, and a login that does not verify. A client treats a 401 as "show the sign-in page".
- **403 means the credential is valid and the caller may not do this.** The session stays, and the client shows "not allowed" without signing anyone out.
- **A failure of ours is neither.** A store that cannot be read is a 503, so an outage cannot look like a sign-out.

The credential is judged before anything else about the request that depends on who is asking: the route's requirement, the path id and the body. A signed-out caller is therefore 401, and a member on an admin route 403, whatever the id or body holds.

Revoking an account does not clear the browser's cookie. The session stops resolving on the next request, which is then a 401, and the client signs out on it.
