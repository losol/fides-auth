# @eventuras/fides-auth-react

## 1.0.0

### Major Changes

- 84d3b82: 1.0, on the store in core's `/browser`. The
  [upgrade guide](https://github.com/losol/fides-auth/blob/main/packages/fides-auth/docs/migrating-to-1.0.md)
  maps every 0.x API to what replaces it.
  
  - `createAuthStoreHooks(store)` gives `useAuthStore` and `useAuthActions`.
    `useSessionMonitor(store, config)` and `useHeartbeat` run the monitor and the heartbeat.
  - No XState, and no dependency on `@eventuras/fides-auth-store`, which ends at 0.x.
  - `@eventuras/fides-auth` is a peer dependency. Needs Node 22.

### Patch Changes

- Updated dependencies [cbf8d92]
- Updated dependencies [f510999]
- Updated dependencies [8a172ba]
- Updated dependencies [6cc8008]
- Updated dependencies [b3d0f1e]
- Updated dependencies [132080d]
- Updated dependencies [acbcdef]
- Updated dependencies [49f587f]
- Updated dependencies [1b9c8f0]
- Updated dependencies [6ffe912]
- Updated dependencies [02fe7c7]
- Updated dependencies [1aa5c85]
- Updated dependencies [99c0422]
- Updated dependencies [2487c72]
- Updated dependencies [3ced1af]
- Updated dependencies [124b84d]
- Updated dependencies [1b9c8f0]
- Updated dependencies [3081c1d]
- Updated dependencies [790a3f7]
- Updated dependencies [84d3b82]
- Updated dependencies [9d1a151]
- Updated dependencies [e82c781]
- Updated dependencies [727ecec]
- Updated dependencies [c15514e]
- Updated dependencies [3d812ba]
- Updated dependencies [b1721c1]
- Updated dependencies [4601dc4]
- Updated dependencies [aaec2de]
- Updated dependencies [9fcdd4b]
- Updated dependencies [936e20b]
- Updated dependencies [83860bd]
- Updated dependencies [9990390]
- Updated dependencies [a67081d]
- Updated dependencies [27ccacd]
- Updated dependencies [93e7a6e]
- Updated dependencies [5524142]
- Updated dependencies [1113955]
- Updated dependencies [bb88bc5]
- Updated dependencies [58fdc40]
- Updated dependencies [4445da7]
- Updated dependencies [dd337be]
- Updated dependencies [bdc86a2]
- Updated dependencies [948e89a]
- Updated dependencies [a5f8160]
- Updated dependencies [127c85d]
- Updated dependencies [8813d4a]
- Updated dependencies [094b74d]
- Updated dependencies [4c57abb]
- Updated dependencies [09c5941]
- Updated dependencies [b0ec765]
- Updated dependencies [6630716]
- Updated dependencies [2a14b0c]
- Updated dependencies [038aa72]
- Updated dependencies [99b7dca]
- Updated dependencies [41c27cf]
- Updated dependencies [e6ce4de]
- Updated dependencies [44a1dec]
- Updated dependencies [8110116]
- Updated dependencies [993e12b]
- Updated dependencies [dd7aac5]
- Updated dependencies [1cd8a5f]
- Updated dependencies [f510999]
- Updated dependencies [8d6694e]
- Updated dependencies [ad8b5c4]
- Updated dependencies [327a3cc]
- Updated dependencies [9d3b85b]
- Updated dependencies [08548be]
- Updated dependencies [a03ae17]
- Updated dependencies [ebed293]
  - @eventuras/fides-auth@1.0.0

## 1.0.0-beta.0

### Major Changes

- 84d3b82: 1.0, on the store in core's `/browser`. The
  [upgrade guide](https://github.com/losol/fides-auth/blob/main/packages/fides-auth/docs/migrating-to-1.0.md)
  maps every 0.x API to what replaces it.
  
  - `createAuthStoreHooks(store)` gives `useAuthStore` and `useAuthActions`.
    `useSessionMonitor(store, config)` and `useHeartbeat` run the monitor and the heartbeat.
  - No XState, and no dependency on `@eventuras/fides-auth-store`, which ends at 0.x.
  - `@eventuras/fides-auth` is a peer dependency. Needs Node 22.

### Patch Changes

- Updated dependencies [84d3b82]
  - @eventuras/fides-auth@1.0.0-beta.0

## 0.1.9

### Patch Changes

- af191f5: The type declarations use explicit `.js` extensions on relative imports, so they
  resolve under `moduleResolution: "node16"` and `"nodenext"`. No API change.
- Updated dependencies [2c9a137]
- Updated dependencies [af191f5]
- Updated dependencies [af191f5]
- Updated dependencies [39a63cf]
- Updated dependencies [2c9a137]
  - @eventuras/fides-auth@0.16.0
  - @eventuras/fides-auth-store@0.3.1

## 0.1.8

### Patch Changes

- Updated dependencies [42fe1c5]
- Updated dependencies [8de23d2]
- Updated dependencies [e6d0aec]
- Updated dependencies [9567058]
- Updated dependencies [3e76c27]
- Updated dependencies [7a0bc8f]
- Updated dependencies [8fd8afa]
- Updated dependencies [8fd8afa]
- Updated dependencies [8fd8afa]
- Updated dependencies [7a0bc8f]
- Updated dependencies [344537f]
- Updated dependencies [be42d5e]
- Updated dependencies [623eb89]
- Updated dependencies [42fe1c5]
- Updated dependencies [bdf5128]
- Updated dependencies [9567058]
- Updated dependencies [c2fa830]
- Updated dependencies [7a0bc8f]
- Updated dependencies [344537f]
- Updated dependencies [7a0bc8f]
- Updated dependencies [f9e0b95]
  - @eventuras/fides-auth@0.15.0
  - @eventuras/fides-auth-store@0.3.0

## 0.1.7

### Patch Changes

- 8a87c07: Emit type declarations with `tsc --emitDeclarationOnly` instead of vite-plugin-dts, and upgrade TypeScript to 7.
- Updated dependencies [8a87c07]
  - @eventuras/fides-auth@0.14.1
  - @eventuras/fides-auth-store@0.2.3

## 0.1.6

### Patch Changes

- Updated dependencies [4b3d582]
  - @eventuras/fides-auth@0.14.0
  - @eventuras/fides-auth-store@0.2.2

## 0.1.5

### Patch Changes

- Updated dependencies [8bc51ee]
  - @eventuras/fides-auth-store@0.2.1

## 0.1.4

### Patch Changes

- c6007c6: Structured session-lifecycle logging, so production logs explain logouts.

  Every point where the library creates a session, renews one, or decides one
  cannot proceed now emits a named event — `session.created`, `session.refreshed`,
  `session.rejected`, `session.refresh_failed`, `session.cleared` — with a
  correlation id and a low-cardinality `reason` / `cause`. See
  `docs/session-events.md` for the taxonomy, the level policy and example LogQL.

  **Heartbeat: 503 instead of 401 when the provider is unreachable.** The endpoint
  previously answered 401 for a dead refresh token _and_ for a network fault or an
  IdP 5xx, so a provider blip logged out users whose sessions were valid.
  `classifyRefreshFailure` now separates `invalid_grant` (session really is over, 401) from `transport` / `idp_error` (503). Clients already retry non-401
  responses with backoff. 401 responses now carry `{ reason }` in the body.

  **New APIs.** `tryReadSession`, `tryRefreshSessionInStore` and
  `tryDecodeSessionCookies` return the reason or cause instead of a bare `null`, so
  consumers can log the same vocabulary the library does. The existing
  `readSession`, `refreshSessionInStore` and `decodeSessionCookies` are unchanged
  and delegate to them.

  **Session correlation id.** `Session.sid` is minted at creation and carried
  across refreshes, so one session is one id for its whole life — including through
  refresh-token rotation.

  **Browser events.** `createHeartbeat` and `startSessionMonitor` take an `onEvent`
  callback carrying the same event names, so consumers can beacon the client half
  of a session's story to their own endpoint. No transport ships with the library.

  `startSessionMonitor` now logs through the pluggable `createLogger` instead of
  importing `@eventuras/logger` directly, so `configureAuthLogger()` finally
  affects it.

- Updated dependencies [c6007c6]
- Updated dependencies [c542236]
  - @eventuras/fides-auth@0.13.0
  - @eventuras/fides-auth-store@0.2.0

## 0.1.3

### Patch Changes

- Updated dependencies [a4f412b]
  - @eventuras/fides-auth@0.12.0
  - @eventuras/fides-auth-store@0.1.3

## 0.1.2

### Patch Changes

- Updated dependencies [82ec137]
- Updated dependencies [db99ad0]
- Updated dependencies [fa9de74]
- Updated dependencies [2468ac6]
  - @eventuras/fides-auth@0.11.0
  - @eventuras/fides-auth-store@0.1.2

## 0.1.1

### Patch Changes

- Updated dependencies [f8c2ee3]
- Updated dependencies [019f8a0]
- Updated dependencies [dcf1b7d]
- Updated dependencies [50f6882]
- Updated dependencies [3c72759]
- Updated dependencies [39f2cbd]
  - @eventuras/fides-auth@0.10.0
  - @eventuras/fides-auth-store@0.1.1
