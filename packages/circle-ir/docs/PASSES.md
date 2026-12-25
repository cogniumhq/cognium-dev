# circle-ir Pass & Metric Registry

Single source of truth for every analysis pass and metric in circle-ir.
**This file is the reference — all code, tests, and docs use these canonical identifiers.**

Scope rule: circle-ir contains **SAST passes** (`mode: sast`) and **metrics** only.
Passes marked `mode: sast+llm` belong to **circle-ir-ai** — never add them here.

---

## Field Definitions

| Field | Values | Meaning |
|-------|--------|---------|
| `#` | integer | Canonical pass number (matches COGNIUM_IMPLEMENTATION_GUIDE §4) |
| `rule_id` | kebab-case string | Value used in `SastFinding.rule_id` |
| `category` | `PassCategory` | ISO 25010 category: `security \| reliability \| performance \| maintainability \| architecture` |
| `CWE` | `CWE-NNN` or `—` | Base-level CWE reference; `—` when no applicable CWE |
| `level` | SARIF 2.1.0 | `error` (critical/high) · `warning` (medium) · `note` (low/info) |
| `graphs` | edge types | Comma-separated required graph capabilities |
| `status` | see legend | Current implementation state |

**Status legend:**
- `shipped` — in production, all tests passing
- `phase-1` — next implementation batch (existing graphs only or new cheap graph)
- `phase-2` — metrics engine work
- `phase-4` — requires advanced graph (dominator tree, exception flow, or type hierarchy)
- `llm-only` — circle-ir-ai scope; never implement here

**Graph abbreviations:**
`ast` · `cfg` · `dfg` · `cg` (call graph) · `taint` · `scope` · `imports` · `dom` (dominator tree) · `throws` (exception flow) · `inherit` (type hierarchy)

---

### Naming convention (Pillar I — no LLM in cognium-dev)

Pass `rule_id`, `name`, finding `evidence` keys, `AnalyzerOptions` fields, and
per-pass option-struct fields MUST NOT contain the tokens `llm`, `ai`,
`verify`, or `adjudicate`. cognium-dev is the deterministic SAST layer;
LLM-aware functionality lives in `circle-ir-ai`. Use generic names:
`confidence`, `speculative`, `includeSpeculative`, `discoveryMethod`. See
ADR-007 (`docs/ARCHITECTURE.md`) and the Pillar I guardrail in `CLAUDE.md`
(root, `packages/circle-ir`, `packages/cli`).

Two legacy identifiers predate this rule and remain for back-compat:
`discoveryMethod: 'static' | 'llm'` provenance value on `generateFindings`
(shipped 3.45.0) and the `LLMVerificationResult` exported type. Both are
deprecation candidates for a future major; no new code should reference
them.

---

## A. Security Passes (all shipped, category = `security`)

All 20 passes operate on the `taint` graph. SARIF level: `error`.

| # | rule_id | CWE | Description |
|---|---------|-----|-------------|
| 1 | `sql-injection` | CWE-89 | User input in SQL without parameterization |
| 2 | `command-injection` | CWE-78 | User input in shell exec/system. Sprint 77a (#216 Pattern X): Java `Runtime.getRuntime().exec(new String[]{...})` / `new ProcessBuilder(new String[]{...})` argv-array forms recognized as `command_injection` + `external_taint_escape` sanitizers (no shell interpretation, tainted argv element cannot smuggle metacharacters; single-string concat form `exec("echo " + arg)` intentionally NOT matched). Sprint 77a: Rust `Command::new("LITERAL").arg(...).arg(...)` argv-form with string-literal program recognized as sanitizer (tainted-program slot `Command::new(prog).arg(...)` NOT matched; shell-via-argv `Command::new("sh"/"bash"/...).arg("-c")` explicitly excluded since `-c` re-enables shell parsing) |
| 3 | `xss` | CWE-79 | User input in HTML output without encoding. Sprint 73 (#216): JS user-defined replace-based wrapper functions (e.g. `function esc(s) { return String(s).replace(/[&<>"']/g, ...) }`) are recognized as sanitizers via two-pass discovery + call-site emission. Sprint 74 (#216 Pattern B): Python var-aware set-membership allow-list guard (`if t not in ALLOWED: abort(...)` → only sanitizes `xss` on lines referencing `t`) covers Jinja `env.from_string` SSTI. Sprint 77a (#216 Pattern X): Python Jinja2 `Environment(..., autoescape=<expr>)` declarations (where `<expr>` is not `False`/`None`/`0`) recognized — `xss` + `external_taint_escape` sanitizer emitted at every `<env>.get_template(...).render(...)` chain line on the same `<env>` identifier; plain `Environment(...)` without `autoescape=` keyword intentionally NOT matched. **3.155.0 (#239 C.4):** JS `document.write` / `document.writeln` with a single **string-literal** argument (double-quoted, single-quoted, or template literal without `${}` interpolation and without `+` concatenation) is no longer emitted as an `xss` sink at the text-scan layer in `findJavaScriptDOMSinks` (`language-sources-pass.ts`). Literals such as `document.write("<hr/>")` carry no attacker-controlled surface; concatenated forms (`document.write('<p>' + q + '</p>')`) and variable arguments remain flagged |
| 4 | `path-traversal` | CWE-22 | User input in file path operations. Sprint 76 (#216 Pattern B): Java `Path full = ROOT.resolve(name).normalize()` chain followed by `if (!full.startsWith(ROOT)) throw/return` guard recognized as sanitizer for `path_traversal` + `external_taint_escape` at the resolve line and every subsequent line referencing `full` (`.normalize()` alone is intentionally NOT recognized — absolute-path arguments replace `ROOT`; the `startsWith` guard is load-bearing) |
| 5 | `ssrf` | CWE-918 | User input in outbound HTTP URL. Sprint 75 (#216 Pattern D): JS var-aware allow-list guard (`if (!ALLOWED.has(url.hostname))`, `if (!ALLOWED_HOSTS.includes(host))`, `if (ALLOWED.indexOf(host) < 0)` with `return`/`throw`/`res.status(...).send/end/json(...)` terminator) recognized as sanitizer for both `ssrf` and synthetic `external_taint_escape`; URL/host alias chain (`const url = new URL(src); const h = url.hostname`) tracked |
| 6 | `deserialization` | CWE-502 | Untrusted data passed to deserialization |
| 7 | `xxe` | CWE-611 | External entities enabled in XML parser. Sprint 74 (#216 Pattern B): Python `defusedxml.*` imports (`import defusedxml.ElementTree as ET`, `from defusedxml.ElementTree import fromstring`) recognized — calls through such aliases are treated as xxe-safe |
| 8 | `ldap-injection` | CWE-90 | User input in LDAP query string. Sprint 74 (#216 Pattern B): Python regex-fullmatch tight-allowlist wrapper functions (e.g. `def checked_uid(uid): if not re.fullmatch(r"[A-Za-z0-9_-]+", uid): abort(...); return uid`) recognized as sanitizers via var-aware call-site emission |
| 9 | `xpath-injection` | CWE-643 | User input in XPath expression |
| 10 | `nosql-injection` | CWE-943 | User input in NoSQL query |
| 11 | `code-injection` | CWE-94 | User input in eval/exec/ScriptEngine. Template-engine sinks (a template compiled or rendered from user text: Go `template.Parse`, Jinja2, Mako, Django, Handlebars, EJS, Pug, Nunjucks, doT, Velocity, FreeMarker) run through the same rules and are reported as `template_injection` (CWE-1336). **3.155.0 (#239 C.1):** `Class.forName` in `configs/sinks/code_injection.yaml` carries `safe_if_string_literal_at: 0` — literal `Class.forName("com.foo.Bar")` is dropped as a CWE-470 sink; `Class.forName(userInput)` remains flagged |
| 11a | `template-injection` | CWE-1336 | User input used as the source of a server-side template (Go `template.Parse`, Jinja2, Mako, Django, Handlebars, EJS, Pug, Nunjucks, doT, Velocity, FreeMarker) |
| 12 | `open-redirect` | CWE-601 | User input controls HTTP redirect target. **3.175.0 (#240 ship 1):** framework-sink coverage extended — Python (`django.HttpResponseRedirect` / `HttpResponsePermanentRedirect`, `starlette/fastapi.RedirectResponse`), JS/TS (`koa.Context.redirect`, `FastifyReply.redirect`, `express.Response.location`, `NextResponse.redirect`), Java (`RedirectView` constructor + `setUrl`, JAX-RS `Response.seeOther/temporaryRedirect`), Go (`gin/echo.Context.Redirect` arg[1], `fiber.Ctx.Redirect` arg[0]). Rust `Redirect` classless entry scoped to `languages: ['rust']` to prevent cross-language sink hijack |
| 13 | `log-injection` | CWE-117 | User input written to log without sanitization. Sprint 73 (#216): JS user-defined CRLF-redaction wrapper functions (e.g. `function redact(s) { return String(s).replace(/[\r\n\t]/g, '_') }`) are recognized as sanitizers. Sprint 76 (#216 Pattern B): Java inline `log.info("...", user.replaceAll("[\\r\\n\\t]", "_"))` recognized — `log_injection` + `external_taint_escape` sanitizer emitted on the same source line when a recognized slf4j/log4j/JUL log call (`log`/`logger`/`LOG`/`LOGGER`/`slog` receivers; `info`/`warn`/`error`/`debug`/`trace`/`fatal`/`severe`/`fine{,r,st}`/`config`/`warning` methods) contains an inline CRLF-strip `.replaceAll("[...\\r\\n...]", ...)` or `.replace('\\n'\|'\\r'\|'\\t', ...)` argument. A `replaceAll` on a different earlier line is intentionally NOT recognized |
| 14 | `trust-boundary` | CWE-501 | Tainted data crosses trust boundary (e.g. session write). **3.175.0 (#240 ship 1):** framework-sink coverage extended — Python (`django.core.cache.cache.set/set_many`), JS/TS (browser `Storage.setItem`, Express `res.cookie`), Java (`new Cookie(name, value)` + `Cookie.setValue`, Spring Security `SecurityContext.setAuthentication`, `System.setProperty` — high severity), Go (`http.SetCookie`). Gin `c.SetCookie` catalogued but currently unreached without Go local-receiver type resolution (see taint-matcher.ts:2137) — external-taint-escape fallback preserves recall until resolver lands |
| 15 | `external-taint` | CWE-668 | External input reaches sensitive operation (interprocedural). Sprint 73 (#216 Pattern A): recognized terminators no longer fire synthetic ETE flow — Java Jackson `mapper.readValue` / Gson `gson.fromJson`; JS `JSON.parse`, `bcrypt.hash` / `argon2.hash` / `crypto.scrypt` / `crypto.createHash(...).digest(...)`, Excel-formula CSV `'`-prefix (` \`'${x}\` `), and user-defined wrapper functions with threat-char `.replace(...)`. Sprint 74 (#216 Pattern B): Python regex-fullmatch wrapper, var-aware set-membership allow-list guard, and `defusedxml.*` import-alias recognition all suppress synthetic ETE on safe-handler patterns |
| 15a | `redos` | CWE-1333 | Tainted regex pattern reaches `re.match/search/compile/findall/sub`, `Pattern.compile`, `String.matches/replaceAll/replaceFirst/split`, `new RegExp`, `regexp.Compile/Match` (issue #86) |
| 15b | `format-string` | CWE-134 | Tainted format string reaches `String.format` / `Formatter.format` / `System.out.printf` / `fmt.Sprintf|Printf|Fprintf|Errorf` / `ctypes printf` (issue #86) |
| 15c | `crlf` | CWE-113 | Tainted value reaches a response-header / cookie / status-line sink: Java `HttpServletResponse.setHeader/addHeader`, JS Express `res.setHeader/writeHead/cookie/location/redirect`, Go `Header.Set/Add`. Re-routes from `xss` for header-only sinks (issue #86, Sprint 6) |
| 15d | `mass_assignment` | CWE-915 | Untrusted attribute bag splatted into a domain object: JS `Object.assign(user, req.body)`, lodash `_.merge/_.extend(target, req.body)`, jQuery `$.extend(target, req.body)`. Also see pattern pass #96 for Python `User(**request.form)` and JS `{...req.body}` (issue #86, Sprint 6). A merge whose merged arguments are all explicit fields (`{ name: body.name }`) or `pick(...)` is not reported. JS/TS ORM writes of the whole request body or a local bound to it whole (`src/analysis/js-mass-assignment.ts`): drizzle `update(t).set(v)` / `insert(t).values(v)`, Sequelize / Mongoose model statics (`create`, `build`, `upsert`, `update`, `findByIdAndUpdate`, `updateOne`, `{ $set: v }`, …), a loaded instance's `update` / `set` + `save`, `new Model(v).save()`, TypeORM repositories and managers (`save`, `insert`, `create`, `update(id, v)`, `merge`), Prisma `{ data: v }`; a write of a whole function parameter is a sink for the cross-file phase, which keeps a path only when the caller passes the whole body to that parameter. Flask `form.populate_obj(record)` with a request-bound form and a record loaded by a path id (`src/analysis/python-flask-authz.ts`), unless the form is defined in the file with plain fields only |
| 15e | `idor` | CWE-639 | Speculative: reported only with `includeSpeculative` (CLI `--include-speculative`), flows tagged `speculative`. Flask route with an id in its path that loads a record of an owned model (the project declares it with an owner column such as `user_id` / `owner_id` / `author_id` / `created_by`; it is the Flask-Login user model — a `UserMixin` subclass or the class a `user_loader` returns — or has a foreign key or a non-many-to-many relationship to it; or another function checks a record of it against the current user) by that id alone and deletes or changes it (`db.session.delete(r)`, `r.delete()`, `query.filter_by(id=id).delete()`, attribute writes / `setattr` / `populate_obj` before a commit) with no `current_user` / `g.user` / `session[...]` use, no `abort(403)` / `Forbidden`, no permission-check call, no `before_request` hook on its blueprint or app that denies requests, and no decorator beyond the route and an authentication-only one (`login_required`, `jwt_required`, …); a decorator with an authorisation word in its name (role, permission, admin, owner, …), a permission object's `.require()` or a `role=` argument authorises it. Medium severity; the path parameter is the source and the delete or first change the sink (`src/analysis/python-flask-authz.ts`) |
| 16 | `weak-random` | CWE-330 | Math.random / java.util.Random / random.* / math/rand in security context (pattern pass — see §A6) |
| 17 | `weak-hash` | CWE-328 | MD5 or SHA-1 used for security purposes (pattern pass — see §A6) |
| 18 | `weak-crypto` | CWE-327 / CWE-329 / CWE-321 / CWE-326 | Weak ciphers, ECB mode, static/zero IV, hardcoded symmetric key, weak RSA key size (< 2048) (pattern pass — see §A6). Sprint 7 (3.56.0) finished cross-language parity: Python `modes.ECB()` / `AES.new(b"…", …)` / `rsa.generate_private_key(key_size<2048)`; Go `aes.NewCipher([]byte("…"))` / `rsa.GenerateKey(_, <2048)` (issue #87) |
| 19 | `insecure-cookie` | CWE-614 | Cookie set without Secure or HttpOnly flag (pattern pass — see §A6) |
| 119 | `sensitive-data-in-log` | CWE-532 | Secret-named value (password, client secret, API key, access/refresh/ID token, private key, `Authorization`) written unchanged to a JS/TS log call (pattern pass — see §A6) |
| 120 | `redos-regex-literal` | CWE-1333 | JS/TS or Python request value matched against a regex written in the code that can backtrack exponentially — nested quantifiers (`(a+)+`, `(\w+\s?)*`) or overlapping alternation under a quantifier (`(a\|a)*`, `(\d\|\d\d)+`) — with something that can fail after the loop (pattern pass — see §A6) |
| 121 | `hardcoded-secret-argument` | CWE-798 | String literal passed as the key / secret / password argument of a known JS/TS API (`jwt.sign`/`verify`, `createHmac`, `createCipheriv`, `express-session`, `cookie-parser`, `cookie-session`, `express-jwt`, `passport-jwt`, `mysql`/`mysql2`, `pg`, `sequelize`, `nodemailer`); emits `hardcoded-credential` (pattern pass — see §A6) |
| 124 | `missing-auth-middleware` | CWE-862 | JS/TS Express route that changes a record by `:param` with no middleware, while a sibling route of the same router and resource has an authentication middleware (pattern pass — see §A6) |
| 123 | `prototype-pollution` | CWE-1321 | JS/TS recursive merge or set-by-path helper without a `__proto__` / `constructor` / `prototype` key check, or `obj[a][b] = …` with both keys from the request or from browser input (pattern pass — see §A6) |
| 122 | `csrf-samesite-none-session` | CWE-352 | JS/TS Express session cookie set `sameSite: 'none'` / `false` in a file with state-changing routes and no CSRF token or origin check (pattern pass — see §A6) |
| 125 | `cross-service-taint` | CWE-79 | Project-level: taint a backend route returns, or stores from request input and returns later, followed through the HTTP route to front-end HTML sinks and Thymeleaf unescaped output (cross-service pass — see the detailed table) |
| 127 | `unsafe-formatter-deserialize` | CWE-502 | C# `BinaryFormatter` / `SoapFormatter` / `LosFormatter` / `NetDataContractSerializer` / `ObjectStateFormatter` `.Deserialize(` / `.UnsafeDeserialize(` when no taint CWE-502 already covers that line (pattern pass — see §A6) |
| 132 | `jwt-missing-expiry` | CWE-613 | JWT issued without an expiry: `jsonwebtoken` `sign` with no `expiresIn` option and no `exp` claim (JS/TS), jjwt `Jwts.builder()…compact()` with no `setExpiration` / `expiration` (Java). Silent when the options or claims cannot be read in the file (parameter, call, spread, imported object) or the file checks `maxAge` (pattern pass) |
| 133 | `plaintext-password-encoder` | CWE-256 | Spring Security set up with `NoOpPasswordEncoder`: passwords are stored and compared as typed (Java). Silent for the named entry of a delegating encoder's map and for test code (pattern pass) |
| 20 | `prompt-injection` | CWE-1427 | Tainted input flows into a generative-model prompt-construction API (chat/completions/messages payload). **3.174.0 (#248):** New sink category covering Python (`openai.chat.completions.create`, `openai.completions.create`, `openai.responses.create`, `anthropic.messages.create`, `litellm.completion`, `langchain` ChatOpenAI/ChatAnthropic/ChatGoogleGenerativeAI/LLMChain), JS/TS (`openai` chat.completions/responses, `anthropic` messages, Vercel AI SDK `generateText`/`streamText`/`generateObject`/`streamObject`, `langchain.js` ChatOpenAI/ChatAnthropic), Java (`langchain4j` ChatLanguageModel/StreamingChatLanguageModel, Spring AI ChatClient/ChatModel, OpenAI-Java `OpenAiService`), Go (`go-openai` Client, `langchaingo` LLM/Model). v1 uses broad positional matching (`arg_positions: [0, 1, 2, 3]`) so kwarg-flattened Python calls and single-options-object JS calls both match. Argname-precise filtering (`messages=` / `prompt=` / `content=`) is a documented follow-up |

#### TaintPropagationPass sanitizer credit (3.155.0, #238 A.1)

Passes 1–15 above are rule labels emitted from a single upstream engine —
`TaintPropagationPass` (`src/analysis/taint-propagation.ts`) — which
enumerates source→sink paths via the DFG and drops any path whose taint
was sanitized along the way. Sanitizer credit is checked at three call
sites in the pass: **(1)** inner propagation-hop check (per-line fast
path), **(2)** sink-reachability check (fires the finding), **(3)**
interprocedural fallback check. Before 3.155.0, all three sites only
credited a sanitizer whose `line` equaled the taint hop's current line.

Idiomatic sanitize-then-sink shapes never received credit:

```java
String safe = ESAPI.encoder().encodeForHTML(userInput);
response.getWriter().println(safe);   // sink on a different line
```

The `encodeForHTML` sanitizer entry carries the line of the sanitize
call, not the sink; the equality check at site #2 missed it.

**3.155.0 fix (#238 A.1):** `checkSanitized()` gained an optional
`SanitizerCheckCtx` parameter carrying `{ startDefId, chainsByToDef,
defById, maxHops }` (default hop cap 32). When present at **site #2
only**, the check performs a backward walk on the DFG chain from the
sink use's reaching def (`walkBackwardDefs` in
`src/analysis/dfg-walk.ts`), crediting any sanitizer whose `line`
matches a def in the walk. Cycle-safe via a `visited: Set<number>`
sentinel; hop cap bounds worst-case cost. Sites #1 and #3 are
unchanged — the per-line fast path is preserved, and interprocedural
sanitizer credit is unchanged.

`CodeGraph.taint.chains` gained a lazy `chainsByToDef` mirror of
`chainsByFromDef` (built once on first access) so the walk starts from
the sink use's reaching def and follows edges in reverse without an
extra O(N) index build per finding.

Kill switch: `passOptions.taintPropagation.dfgSanitizerWalk: 'on' |
'off'` (default `'on'`). When `'off'`, `ctx` is never passed → engine
behaves identically to 3.154.0.

### A2. HTML Security Passes (category = `security`, HTML files only)

Attribute-level checks on HTML AST. No IR/taint graph required.

| # | rule_id | CWE | level | status | Description |
|---|---------|-----|-------|--------|-------------|
| H1 | `html-missing-noopener` | CWE-1022 | warning | shipped | `<a target="_blank">` missing `rel="noopener"` |
| H2 | `html-javascript-uri` | CWE-79 | error | shipped | `javascript:` URI in href/src/action |
| H3 | `html-missing-sandbox` | CWE-1021 | warning | shipped | `<iframe>` without `sandbox` attribute |
| H4 | `html-mixed-content` | CWE-319 | warning | shipped | HTTP resource loaded (script/link/img/iframe src) |
| H5 | `html-missing-sri` | CWE-353 | warning | shipped | External CDN script/stylesheet without `integrity` |
| H6 | `html-autocomplete-sensitive` | CWE-525 | note | shipped | Sensitive input without `autocomplete="off"` |
| H7 | `html-inline-event-handler` | CWE-79 | note | shipped | Inline `on*` handler (CSP incompatible) |
| H8 | `html-form-action-javascript` | CWE-79 | error | shipped | `<form action="javascript:...">` |
| H9 | `vue-template-xss` | CWE-79 | error | shipped | Vue SFC `<template>` `v-html` / `v-bind:innerHTML` / `:innerHTML` / `v-bind:outerHTML` / `:outerHTML` binding whose expression carries taint from the file's `<script>` / `<script setup>` block (sprint 64, cognium-dev #184). Each block is analysed again with the bindings written as DOM sinks (template expressions appended after its last line; `data()` / `computed` / `methods` / `setup()` member values wrapped in place), and the flows into them are reported as `xss` taint flows (rule id `xss`) from the script's source line to the binding's line; there is no separate `vue-template-xss` finding |

### A3. Security Headers Pass (category = `security`)

Pass #89 `security-headers` inspects HTTP response-header writes
(`setHeader`/`addHeader`/`set`/`header`/`insert_header`) and handler presence.
Emits findings for clickjacking (CWE-1021) and CORS misconfiguration
(CWE-346 / CWE-942). Rule table is defined in `config-loader.ts` as
`DEFAULT_HEADER_RULES` and overridable via `passOptions.securityHeaders.rules`.

| # | rule_id | CWE | level | status | Description |
|---|---------|-----|-------|--------|-------------|
| 89a | `missing-x-frame-options` | CWE-1021 | warning | shipped | HTTP handler does not set `X-Frame-Options` |
| 89b | `x-frame-options-allow-from` | CWE-1021 | warning | shipped | `X-Frame-Options: ALLOW-FROM` is deprecated and browser-unsupported |
| 89c | `missing-csp-frame-ancestors` | CWE-1021 | note | shipped | HTTP handler does not set `Content-Security-Policy` |
| 89d | `cors-wildcard-origin` | CWE-942 | error | shipped | `Access-Control-Allow-Origin: *` permits cross-origin from any site (sprint 71: Python `resp.headers['Access-Control-Allow-Origin'] = '*'` subscript-assignment shape) |
| 89e | `cors-null-origin` | CWE-346 | error | shipped | `Access-Control-Allow-Origin: null` exploitable via sandboxed iframes |
| 89f | `cors-http-origin` | CWE-346 | warning | shipped | Allowed origin uses insecure `http://` scheme |
| 89g | `cors-reflected-origin` | CWE-346 | error | shipped | `Access-Control-Allow-Origin` set to a dynamic (non-literal) value |
| 89h | `xfo-csp-mismatch` | CWE-1021 | warning | shipped | `X-Frame-Options` and CSP `frame-ancestors` disagree (e.g. XFO=DENY but CSP allows framing) (sprint 71: Python correlated `resp.headers['X-Frame-Options']` + `resp.headers['Content-Security-Policy']` subscript assignments) |

### A4. Secret Scanner Pass (category = `security`)

Pass #90 `scan-secrets` detects hardcoded credentials across all 7
supported languages via two detection layers, with deduplication
against the legacy Bash `hardcoded-credential` detection in
`LanguageSourcesPass`. Test-file paths are skipped (`__tests__/`,
`*.test.*`, `*Test.java`, etc.). `analyzeProject` also runs it over the
XML property lists (`*.plist`) in `AnalyzerOptions.resources`, pairing each
`<key>` with the `<string>` after it, and reports those findings in
`ProjectAnalysis.resource_findings` (cognium-dev#1311). Firebase client
identifiers in `GoogleService-Info.plist` (`API_KEY`, `CLIENT_ID`,
`REVERSED_CLIENT_ID`, `GOOGLE_APP_ID`) are public, so a finding on one of
those keys (by name, not by line) is reported as `low` / `note`.

| # | rule_id | CWE | level | status | Description |
|---|---------|-----|-------|--------|-------------|
| 90a | `hardcoded-credential` | CWE-798 | error | shipped | Provider-specific regex hits (AWS AKIA, GitHub `ghp_`/`gho_`/`ghs_`/`ghu_`/`ghr_`, GitLab `glpat-`, Stripe `sk_live_`/`rk_live_`/`pk_live_`, OpenAI `sk-`, Anthropic `sk-ant-`, Slack `xox[baprs]-`, Google `AIza`, JWT, PEM private key, npm `npm_`). (sprint 78: Rust `pub const <NAME>: &str = "<literal>"` where NAME ~ `/api[_]?key|secret|token|password|passwd|pwd|auth/i` and literal ≥ 8 chars / non-placeholder) |
| 90b | `hardcoded-credential-entropy` | CWE-798 | warning | shipped | Shannon-entropy ≥ 4.3 bits/char (base64) or ≥ 3.5 bits/char (hex) on string literals 20–200 chars; UUID/hash/placeholder/base64-JSON denylisted; threshold lowered by 0.2 when surrounding line names a credential variable |

### A5. Spring4Shell Pass (category = `security`, Java only)

Pass #91 `spring4shell` is a pattern pass (no taint graph required) that detects
the Spring4Shell (CVE-2022-22965) implicit form-data binding RCE shape on
Spring MVC controller methods. Fires when ALL hold: (a) class has `@Controller`
/ `@RestController` / `@ControllerAdvice`, (b) method has a route annotation
(`@RequestMapping` / `@GetMapping` / `@PostMapping` / `@PutMapping` /
`@DeleteMapping` / `@PatchMapping`), (c) a parameter has NO binding annotation
(`@RequestBody` / `@RequestParam` / `@PathVariable` / `@ModelAttribute` /
`@RequestHeader` / `@CookieValue` / `@MatrixVariable` / `@RequestPart` /
`@Valid` / `@Validated` / `@SessionAttribute` / `@RequestAttribute` all
suppress), (d) the parameter type is not a Spring framework type
(`HttpServletRequest`, `Model`, `Principal`, `MultipartFile`, …), (e) the
parameter type is not a scalar (`String`, primitives, `BigDecimal`, `UUID`,
`LocalDate`, …). Complements the existing `code-injection` pass (#11) which
covers explicit `DataBinder.bind()` / `DataBinder.setPropertyValues()` sinks;
Spring4Shell-vulnerable code typically does not make those calls (Spring does
it implicitly), so a taint flow alone misses the shape.

| # | rule_id | CWE | level | status | Description |
|---|---------|-----|-------|--------|-------------|
| 91 | `spring4shell` | CWE-94 | error | shipped | Spring MVC controller method binds a POJO parameter via implicit form-data binding (no `@RequestBody`/`@RequestParam`/`@ModelAttribute`) — vulnerable to CVE-2022-22965 on Spring < 5.3.18 / 5.2.20 |

### A6. Config / Absence Pattern Passes (category = `security`)

Passes #16–#19 + #92 detect **configuration-or-absence vulnerabilities** — the
bad value is a hard-coded constant (or a missing flag), not a tainted value
flowing from a source. Detection inspects call-site literals, argument
expression text, and (for shapes that do not surface as IR calls) the file
source text. These passes do **not** require sources/sinks/sanitizers; they
ran as broken taint-sink registrations before 3.52.0 and have been moved out
of `config-loader.ts` into dedicated `AnalysisPass` implementations.

| # | rule_id | CWE | level | status | Description |
|---|---------|-----|-------|--------|-------------|
| 16 | `weak-random` | CWE-330 | warning | shipped | Non-cryptographic PRNG used (Java `new Random()` / `Math.random` / `ThreadLocalRandom`, Python `random.*`, JS `Math.random`, Go `math/rand` — import-aware to avoid `crypto/rand` FPs). Mirrors gosec G404 / Bandit B311 |
| 17 | `weak-hash` | CWE-328 | warning | shipped | MD2/MD4/MD5/SHA-1 via Java `MessageDigest.getInstance`, Apache Commons `DigestUtils.{md5,sha1}{,Hex}`, Python `hashlib.{md5,sha1,new("md5",…)}`, JS `crypto.createHash`/`createHmac` (also through a named or aliased import, a destructured `require`, a namespace / default / `require` alias of `crypto` / `node:crypto`, or an inline `require('crypto')`; the same names bound to any other module or a local function abstain, as do `import type` bindings and names the file redeclares as a parameter / local / inner function), Go `crypto/md5` + `crypto/sha1`. Mirrors gosec G401 / Bandit B303. (sprint 71: bash `md5`/`sha1`/`md5sum`/`sha1sum` command in pipeline/standalone) **4.7.0 (Phase-2 C# core audit): C# `System.Security.Cryptography` — static factory (`MD5.Create()`, `SHA1.HashData(x)`), weak provider constructors (`new MD5CryptoServiceProvider()`, `new SHA1Managed()`, `new HMACMD5(key)`), and named factories with a weak literal (`HashAlgorithm.Create("MD5")`, `CryptoConfig.CreateFromName("SHA1")`, `"SHA"` alias = SHA-1). SHA-256/384/512 and non-literal factory args are not flagged.** |
| 18 | `weak-crypto` | CWE-327 / CWE-329 / CWE-321 / CWE-326 | error | shipped | Weak symmetric cipher (DES/3DES/RC2/RC4/Blowfish/IDEA/SEED/CAST5) **or** ECB mode (incl. Java AES default = ECB) via Java `Cipher.getInstance`, Python pycryptodome `*.new(...)`/`AES.new(key, MODE_ECB)` and `cryptography.hazmat algorithms.{TripleDES,Blowfish,ARC4,…}`, JS `crypto.createCipher` (deprecated) / `createCipheriv("…-ecb"|"des-…")` (also through a named import, destructured `require` or module alias of `crypto` / `node:crypto`), Go `des.NewCipher`/`des.NewTripleDESCipher`/`rc4.NewCipher`. **Java config patterns (issue #87):** static/zero IV (`new IvParameterSpec(new byte[N])`, `"…".getBytes()` → CWE-329), hardcoded symmetric key material (`new SecretKeySpec("…".getBytes(), …)` → CWE-321), weak RSA key size (`KeyPairGenerator.initialize(<2048)` → CWE-326). Mirrors gosec G401/G405 / Bandit B304/B305. (sprint 78: Go raw ECB via `aes.NewCipher` + unwrapped `<v>.Encrypt/Decrypt` — drops vars wrapped by `cipher.NewGCM/CBCEncrypter/CTR/OFB/CFB`; Rust raw ECB via `Aes128/192/256::new` + `.encrypt_block/.decrypt_block`). **3.155.0 (#239 C.2):** file-path allowlist via `isTestPath(file)` in `src/analysis/path-classification.ts` — `WeakCryptoPass` short-circuits (returns zero findings) when the filepath matches a test-fixture convention (Java `**/test/**`, `**/tests/**`, `*Test.{java,kt}`; Python `tests/`, `test_*.py`, `*_test.py`; Go `*_test.go`; JS/TS `*.test.{ts,tsx,js,jsx}`, `*.spec.{ts,js}`, Jest `__tests__/`; RSpec `spec/`). KAT (Known-Answer-Test) vectors legitimately use fixed IVs / keys / weak hashes for reproducibility; `src/`, `app/`, `main/` shapes remain flagged unconditionally. **4.7.0 (Phase-2 C# core audit): C# `System.Security.Cryptography` — weak symmetric ciphers DES/3DES/RC2 via static factory (`DES.Create()`), weak provider ctors (`new DESCryptoServiceProvider()`), and named factories with a weak literal (`SymmetricAlgorithm.Create("DES")`, `CryptoConfig.CreateFromName("TripleDES")`); weak RSA/DSA key size < 2048 via ctor/factory arg (`new RSACryptoServiceProvider(1024)`, `RSA.Create(1024)` → CWE-326). AES/`Aes.Create()`, the safe 2048-bit default, and non-literal args are not flagged. ECB via `.Mode = CipherMode.ECB` deferred (needs assignment scan).** |
| 19 | `insecure-cookie` | CWE-614 | warning | shipped | Cookie set without Secure / HttpOnly: Express `res.cookie(name, val, opts)` and Fastify `reply.cookie`, Python Flask/Django/Starlette `response.set_cookie(...)`, Java `new javax.servlet.http.Cookie(...)` without `setSecure(true)` + `setHttpOnly(true)` (text-based heuristic — full DFG-based version requires variable-to-call linkage). (sprint 78: Rust actix-web `Cookie::build(...).secure(false).http_only(false)` chain) |
| 92 | `tls-verify-disabled` | CWE-295 | error | shipped | TLS certificate / hostname verification disabled: Go `tls.Config{InsecureSkipVerify: true}` (source-text scan — composite literals are not IR calls), Python `requests/httpx(verify=False)` + `ssl._create_unverified_context` + module-level `ssl._create_default_https_context` override, JS `rejectUnauthorized: false` in any args + `process.env.NODE_TLS_REJECT_UNAUTHORIZED='0'` assignment, Java `setHostnameVerifier((h,s)->true)` / `NoopHostnameVerifier.INSTANCE` / `AllowAllHostnameVerifier`. Mirrors gosec G402 / Bandit B501/B504/B505. (sprint 71: Python `ctx.verify_mode = ssl.CERT_NONE`/`ctx.check_hostname = False` post-create mutation; Rust reqwest `.danger_accept_invalid_certs(true)`/`.danger_accept_invalid_hostnames(true)`) (sprint 78: Java anonymous `X509TrustManager` with empty `checkServerTrusted(...){}` body) |
| 93 | `jwt-verify-disabled` | CWE-347 | error | shipped | JWT signature verification disabled or set to `none`: Python PyJWT `jwt.decode(..., options={"verify_signature": False})` / `verify=False` / `algorithms=["none"]`, JS jsonwebtoken `jwt.verify(t, secret, {algorithms:["none"]})` / `jwt.verify(t, null)` / `verify:false`, Java auth0 `JWT.require(Algorithm.none())`, jjwt `Jwts.parser()…parse(token)` (vs `parseClaimsJws`). Critical severity. Issue #86, Sprint 5. (sprint 78: Java bare `JWT.decode(token)` on auth0 API — decode parses without verifying; Rust jsonwebtoken `.insecure_disable_signature_validation()`) |
| 94 | `csrf-protection-disabled` | CWE-352 | error | shipped | CSRF protection explicitly disabled: Spring Security `http.csrf().disable()` / `http.csrf(c -> c.disable())` / `http.csrf(CsrfConfigurer::disable)` / `csrfTokenRepository(null)`, Django `@csrf_exempt` decorator. Critical severity. Issue #86, Sprint 6 |
| 95 | `xml-entity-expansion` | CWE-611 / CWE-776 | error | shipped | XML parser created without external-entity / entity-expansion safeguards (XXE / billion-laughs). **CWE is per API (#426):** Java JAXP factories and `lxml.etree` → CWE-611 (external entities resolve by default); `xml.etree.ElementTree` → CWE-776 (never resolves external entities, so only expansion remains); JS `libxmljs` `noent: true` → CWE-611. Detection: Java `SAXParserFactory/DocumentBuilderFactory/XMLInputFactory/SchemaFactory/TransformerFactory.newInstance()` without `disallow-doctype-decl`/`external-general-entities`/`SUPPORT_DTD`/`ACCESS_EXTERNAL_DTD`/`setXIncludeAware(false)`/`setExpandEntityReferences(false)` in file; hardening evidence silences the file EXCEPT for a factory that provably never receives it — chained (`Factory.newInstance().newDocumentBuilder()`) or a local that builds a parser, with no hand-off, no return, and no hardening-capable setter on any receiver in its method (`TransformerFactory` additionally needs a `StreamSource` in the method) — so one hardened factory no longer masks an unhardened sibling; Python `lxml.etree.parse/fromstring/XML` and `xml.etree.ElementTree.parse/fromstring` without `defusedxml` or `resolve_entities=False`. High severity. Issue #86, Sprint 6. (sprint 78: JS `libxml(js).parseXml(buf, { noent: true })` / `parseXmlString(..., { noent: true })` enables external-entity resolution — XXE / billion-laughs) |
| 96 | `mass-assignment` | CWE-915 | error | shipped | Untrusted attribute bag splatted into a domain object without an allow-list: Python `User(**request.{form,args,values,json,get_json(),files,data})`, JS `{...req.body}` / `{...req.query}` / `{...req.params}` / `{...ctx.request.body}`. Complemented by `mass_assignment` taint sink (#15d) for `Object.assign`/`_.merge`/`_.extend`/`$.extend`. High severity. Issue #86, Sprint 6 |
| 97 | `module-side-effect` | CWE-829 | error | shipped | Dangerous side effects executed at module load / install / build time, where no taint flow is involved (hard-coded supply-chain dropper shape): JS module-top `child_process.{exec,spawn,execSync,spawnSync}` / `https.request` / `http.request` / `fetch(process.env)`; `package.json` `scripts.(pre\|post)?install` invoking `curl`/`wget`/`node -e`/`sh -c`/`eval` (benign `node-gyp rebuild`/`prebuild-install`/`husky install`/`patch-package` allowlisted); Python module-top `requests.{post,put}` / `urllib.request.urlopen` / `socket.create_connection` / `subprocess.run` / `os.system` whose args reference `os.environ` / `pwd.getpw` / `~/.ssh` / `/etc/passwd`; Go `func init()` with `exec.Command` / `http.{Post,Get}` / `net.LookupTXT` / `os.Setenv`; Rust `build.rs` with `Command::new`. High severity. Issues #93, #96 L47, #98 — Sprint 19 |
| 98 | `cache-no-vary` | CWE-524 | warning | shipped | Handler sets a shared-cacheable `Cache-Control` header (`public` or `max-age>0` / `s-maxage>0`, without `private`/`no-store`/`no-cache`) on a response in a handler that also reads authenticated / user-scoped state (cookies, `Authorization`, session, `@CookieValue`, `@RequestHeader("Authorization")`, `Principal`, `Authentication`, `SecurityContextHolder`) but does not set a covering `Vary: Cookie`/`Vary: Authorization`/`Vary: *`. Multi-call handler-scope correlation grouped by `in_method` (+5 line widening for decorators/annotations). JS/TS (Express `res.setHeader`/`res.set`/`res.header`/`res.vary`), Python (Flask/FastAPI/Django `response.headers[...]` subscript, `@cache_control`/`patch_cache_control`, `@vary_on_cookie`/`@vary_on_headers`/`patch_vary_headers`), Go (net/http `w.Header().Set/Add`, gin `c.Header`), Java (Spring/Servlet `setHeader`/`addHeader`/`setCacheControl`/`setVary`). Medium severity. Strict auth-qualifier mode — no fire on `/health`/static-asset/version handlers. Issue #96 L91 — Sprint 20 |
| 99 | `weak-password-hash` | CWE-916 | warning | shipped | Fast/unsalted hash or low-cost KDF applied to a credential-named identifier: Python `hashlib.{md5,sha1,sha224,sha256,sha384,sha512}(password)` / `bcrypt.hashpw(pw, bcrypt.gensalt(rounds<10))` / `PBKDF2HMAC(iterations<100000)`, JS `crypto.createHash("sha256").update(password)` / `bcrypt.hash(pw, <10)` / `crypto.pbkdf2Sync(pw, salt, <100000, …)`, Java `MessageDigest.update(password.getBytes())` / `new PBEKeySpec(pw, salt, <100000, …)`, Go `sha256.Sum256([]byte(password))` / `bcrypt.GenerateFromPassword(pw, <10)`. High severity. Issue #109 — Sprint 28 |
| 100 | `plaintext-password-storage` | CWE-256 | warning | shipped | Credential-named identifier written to persistent store without prior hashing: Python `open(...).write(password)` / `pickle.dump` / `json.dump` / `yaml.dump` / `redis.set(key, password)`, JS `fs.{writeFile,writeFileSync,appendFile,appendFileSync}(path, password)` / `localStorage.setItem` / `sessionStorage.setItem` / `redis.set`, Java `Files.{write,writeString}(path, password)` / `FileWriter.write(password)`, Go `os.WriteFile`/`ioutil.WriteFile`/`f.WriteString(password)`. Intraprocedural prior-hash check suppresses when the same identifier was passed through a known hash/KDF earlier in the function, and inline regex suppresses `f.write(bcrypt.hashpw(pw))`. High severity. Issue #109 — Sprint 28 |
| 101 | `cleartext-credential-transport` | CWE-523 | error | shipped | HTTP request to an `http://` URL whose body / params / headers carry a credential-named identifier: Python `requests.{post,put,patch,request}` / `httpx.*` / `urllib.request.urlopen`, JS `axios.{post,put,patch,request}` / `fetch` / `http.request`, Go `http.Post` / `http.NewRequest("POST", "http://…", body)`. URL allowlist for `localhost` / `127.0.0.1` / `0.0.0.0` (dev environments). High severity. Issue #109 — Sprint 28 |
| 102 | `weak-password-encoding` | CWE-261 | warning | shipped | Encoding (base64 / hex) applied to a credential-named identifier — encoding is **not** encryption: Python `base64.{b64encode,urlsafe_b64encode,standard_b64encode}(password)` / `binascii.hexlify`, JS `Buffer.from(password).toString("base64"\|"hex"\|"base64url")` / `btoa(password)`, Java `Base64.getEncoder().encodeToString(passwordBytes)` / `Hex.encodeHexString`, Go `base64.StdEncoding.EncodeToString` / `hex.EncodeToString`. FP-guard: skip when the surrounding source includes a `"Basic "` literal (HTTP Basic auth header construction). Medium severity. Issue #109 — Sprint 28 |
| 103 | `info-disclosure-stacktrace` | CWE-209 | warning | shipped | Exception detail returned to a client via an HTTP response handle. Java `e.printStackTrace(response.getWriter())` / `response.getWriter().write(e.toString())`, JS/TS `res.send(err.stack)` / `res.json({error: err.stack})` / `res.json(err)` (whole error object), Python `return traceback.format_exc()` / `return str(e)` from a Flask/Django/FastAPI handler, Go `http.Error(w, err.Error()…)` / `fmt.Fprintln(w, err)`. Negative-guard: logger receivers (`console.error`, `logger.error`, `log.Error`, `slog`, `pino`, `winston`) suppressed — logging server-side is not a leak. Medium severity. Issue #86 — Sprint 29 |
| 104 | `unrestricted-file-upload` | CWE-434 | error | shipped | HTTP-uploaded file saved using its untrusted original name with no extension allow-list / canonicalization. Java `MultipartFile.transferTo(new File(dir, file.getOriginalFilename()))` / `Files.copy(part.getInputStream(), Path.of(dir, part.getSubmittedFileName()))`, JS/TS `multer({ dest })` without `fileFilter` / `fs.writeFile(path, req.file.buffer)`, Python `f.save(os.path.join(UPLOAD_DIR, f.filename))` without `secure_filename`, Go `os.Create(header.Filename)` / `ioutil.WriteFile(header.Filename, …)`. Per-function FP-guard: suppress when the enclosing function body contains a safe canonicalizer (`secure_filename`, `FilenameUtils.getExtension`, `ALLOWED_EXT`, `fileFilter`, `path.extname`, `filepath.Ext`). High severity. Issue #86 — Sprint 29 |
| 105 | `unverified-package-install` | CWE-494 | error | shipped | Bash package installer invocation that runs maintainer scripts as root against a path-based artifact without prior signature or checksum verification anywhere in the same script: `dpkg -i/-I/-U/--install`, `rpm -i/-U/--install/--upgrade` (rejects `--verify`/`--checksig`/`--erase`/`--query`), `apt(-get|itude) install <path>.deb`, `yum|dnf|zypper install <path>.rpm`. Whole-script FP-guard: suppress when any line contains `gpg{,v,2} --verify` / `rpm --checksig` / `dpkg --verify` / `sha{1,224,256,384,512}sum -c` / `md5sum -c` / `cksum -c` / `b2sum -c`. Negative-guard for repo-name install (`apt-get install -y curl nginx` — no `.deb`) and `dpkg -l` (list). High severity. Issue #199 — Sprint 69 |
| 106 | `external-secret-exfiltration` | CWE-200 | error | shipped | Composed-flow exfiltration: an environment-read secret variable is transmitted in the BODY of an outbound HTTP request whose destination URL is not internal. SOURCE: Python `os.environ[...]`/`os.environ.get(...)`/`os.getenv(...)`, JS/TS `process.env.X`, Go `os.Getenv(...)`. SINK: Python `requests.{post,put,patch,delete,request}` / `httpx.*`, JS/TS `https.request`/`http.request`/`fetch`/`axios.{post,put,patch,request,delete}` (forward-scanned `req.write(VAR)` / `req.end(VAR)` for carrier-var shape `body = JSON.stringify({...secret...})`), Go `http.PostForm`/`http.Post`/`http.NewRequest`. Internal-host allowlist suppresses `localhost`/`127.0.0.1`/`::1`/RFC1918/`.internal.`/`.local`/`.lan`/`.corp`/single-label hosts. Body-vs-headers gate: suppress when the secret appears only in `headers=`/`headers:` context (typical `Authorization: Bearer <key>` shape). High severity. Issue #151 (FN-TQ-01) — Sprint 70 |
| 107 | `missing-sanitizer-gate` | CWE-79 | note | shipped (speculative) | HTML output sink (`writer.addAttribute`, `print`, `write`, …) reached in a Java helper method without any sanitizer-named call (`isAttributeAllowed`, `escapeHtml`, `encodeForHTMLAttribute`, …) dominating the sink on all CFG paths. Skips Tier 1 entry points (configured `xss` sinks already cover the network trust boundary) and skips methods with no `Map<String,String>` / `Attributes` / attribute-named `String` parameter. Dedup: max one finding per method. Emits `confidence: 'medium'` — suppressed by default via `applyConfidenceFilter`; visible only when `analyze(..., { includeSpeculative: true })` is set (3.94.0 infra). Motivated by CVE-2023-37908 (xwiki-rendering `XHTMLWikiPrinter.cleanAttributes`). Issue #153 — 3.139.0 |
| 108 | `source-semantics` | — (source-tagging, no CWE) | — | shipped | Source-tagging pass (emits no findings). Tags each `TaintSource` in `ir.taint.sources` with three optional booleans consumed by downstream passes: (a) `constant` — source value is a compile-time constant (`String KEY = "abc"`, `static final` initialized from a literal, `SomeEnum.VALUE`) → `findings.ts:sourceSemanticsAllowed` drops the flow for every taint sink; (b) `spi` — source came from `ServiceLoader.{load,loadInstalled,stream}` or `Class.forName` co-located with `META-INF/services/…` within ±30 lines → dropped for every sink EXCEPT `code_injection` (Stage 9f already downgrades that class of finding); (c) `demoPath` — file path contains `/demo/`, `/example/`, `/examples/`, `/samples/`, `/integration-tests/`, or `/integration_tests/` → `scan-secrets-pass` downgrades `hardcoded-credential` findings from `high` → `low` severity and `warning`/`error` → `note` SARIF level. Pipeline slot: after `LanguageSourcesPass`, before `SinkFilterPass` / `TaintPropagationPass`. Regex-only MVP (DFG-based constant propagation, Spring component-scan, custom SPI APIs deferred). Guarded on `disabledPasses: ['source-semantics']`. Issue #138 — 3.143.0 |
| 109 | `sink-semantics` | — (sink-gating, no CWE) | — | shipped | Sink-gating pass (emits no findings). Consults a curated `<ClassName>#<methodName>` → `real_class` + `overrides` registry (`configs/sink-semantics.json`, embedded as `DEFAULT_SINK_SEMANTICS` in `config-loader.ts`) and drops sinks whose emitted `SinkType` label disagrees with the registry's declared real-behavior classification. Seed entries (Tier A, ~8 signatures): `Jedis#executeCommand` / `Connection#executeCommand` / `JedisCluster#executeCommand` → drop `command_injection`,`code_injection` (Redis wire-protocol serialization, not OS exec); `Func1#exec` (RxJava) → drop `command_injection`,`code_injection`; `Action0#call` / `Action1#call` (RxJava) → drop `command_injection`; `Unsafe#defineAnonymousClass` → drop `code_injection` (`sun.misc.Unsafe` JDK-internal bridge); `MethodHandle#invokeExact` → drop `code_injection`. Simple-name receiver match against `TaintSink.class` (fully-qualified receiver types reduced to tail segment at sink-emission time). Unresolved receivers (`sink.class === undefined`) fall through — false-negative-safe. Pipeline slot: after `SinkFilterPass`, before `TaintPropagationPass`. Tier B (speculative verifier) explicitly OUT of scope per Pillar I; belongs in cognium-ai. Guarded on `disabledPasses: ['sink-semantics']`. Issue #139 — 3.144.0 |
| 110 | `cli-main-reflection-suppress` | — (sink-gating, no CWE) | — | shipped | Sink-gating pass (emits no findings). Java-only. Drops reflection `code_injection` sinks whose taint comes from `main`'s `args` in files that declare `main(String[] args)` AND carry NO web-framework Tier-1 signal (no class-level `@RestController`/`@Controller`/`@Service`/`@Component`/`@Path`/`@WebServlet`/`@ServerEndpoint`/`@FeignClient`/`@Repository`; no method-level `@*Mapping`/`@KafkaListener`/`@JmsListener`/`@Scheduled`/JAX-RS verb annotations/`@DataBoundConstructor`/`@DataBoundSetter`; no supertype in `{HttpServlet, GenericServlet, Filter, HandlerInterceptor, CommandLineRunner, SimpleChannelInboundHandler, ChannelInboundHandler, ChannelInboundHandlerAdapter, ChannelDuplexHandler, NettyRequestProcessor, Converter, SingleValueConverter, ConverterMatcher, AbstractReflectionConverter, AbstractSingleValueConverter, AbstractCollectionConverter}`). Rationale: fat-jar developer CLI tools (antlr `TestRig`, `javac`, `java -jar`, `python -m`) are documented to reflectively load user-supplied class names from `args[]` — the OS shell IS the trust boundary for argv. A demo `main` on a library class does not suppress a `Class.forName` fed by a non-argv parameter (#1654). Reflection method set (simple-name match on `sink.method`): `forName`, `newInstance`, `invoke`, `getMethod`, `getDeclaredMethod`, `getConstructor`, `getDeclaredConstructor`, `loadClass`, `defineClass`. Deliberately narrow — ScriptEngine.eval, GroovyShell.evaluate, SpEL `parseExpression`, and Introspector.getBeanInfo remain flagged (executing scripts is a real bug even in a CLI). Any web-framework signal in the file disables the gate → recall preserved for `@RestController` classes / servlets / Netty handlers that happen to also expose a `main`. Pipeline slot: after `SinkSemanticsPass`, before `TaintPropagationPass`. Guarded on `disabledPasses: ['cli-main-reflection-suppress']`. Issue #162 — 3.149.0 |
| 111 | `library-profile-source-gate` | — (source-gating, no CWE) | — | shipped | Source-gating pass (emits no findings). Reads the resolved `ProjectProfile` from `graph.ir.meta.projectProfile` (populated in 3.150.1 via #235) and, when the profile begins with `library/` (`library/production` / `library/dev` / `library/sample` / `library/benchmark` / `library/test`), counts speculative sources — `interprocedural_param` and `constructor_field` — and does not remove them (#288 option A, #571). `dropped` stays 0; `droppedByType` is the count. Concrete sources (`http_param`, `env_input`, `db_input`, `file_input`, etc.) are preserved unconditionally. Motivation: `TaintMatcher` emits `interprocedural_param` for every public method parameter under the presumption of an attacker-controlled caller; that presumption is systematically wrong for a library codebase where callers are downstream consumers with their own threat models. The library-shape judgement is the `library-api-surface:caller-responsibility` tag on the flow, not a deleted seed — deleting the seed made a gated file indistinguishable from a clean one. No-op when profile is absent, `'unknown'`, or non-library shape — callers that skip profile detection are unchanged. Pipeline slot: after `SourceSemanticsPass` (semantic tags preserved for observability), before `SinkFilterPass` / `TaintPropagationPass` (the pass observes the authoritative list and leaves it intact). Guarded on `disabledPasses: ['library-profile-source-gate']`. Issue #236 — 3.151.0 |
| 112 | `library-profile-sink-gate` | — (sink-gating, no CWE) | — | shipped | Sink-gating pass (emits no findings). Sink-side companion to #111. Reads the resolved `ProjectProfile` from `graph.ir.meta.projectProfile` and, when the profile begins with `library/`, drops the entire `log_injection` (CWE-117) sink class from the authoritative sink list (fetched from `SinkFilterResult.sinks` with fallback to `graph.ir.taint.sinks` for stand-alone test harnesses). Every other `SinkType` (`sql_injection`, `command_injection`, `xss`, `path_traversal`, `deserialization`, …) is preserved unconditionally. Motivation: CWE-117 requires a downstream log-viewer executing content — an application-integration concern, not a library defect. Empirically ~10% of H+C findings on the Tier 2 8-repo library cohort were `log_injection` (402 findings in cognium-ai#189 §1). Extending the drop set (`DROPPED_SINK_TYPES`) to other library-off-topic sink classes is a deliberate, reviewable one-line change. No-op when profile is absent, `'unknown'`, or non-library shape. Pipeline slot: after `CliMainReflectionSuppressPass` (so every sink-side categorization / suppression pass fires first), before `TaintPropagationPass` (so no dropped sink ever reaches the flow generators). Rust log macros emitted directly by `LanguageSourcesPass` bypass this pass (out of scope for 3.152.0). Guarded on `disabledPasses: ['library-profile-sink-gate']`. Issue #232 — 3.152.0 |
| 114 | `library-profile-xss-gate` | — (sink-gating, no CWE) | — | shipped | Sink-gating pass (emits no findings). Second sink-side companion to #112 targeting XSS receiver-class over-collection under `library/*` profile. Where #112 drops entire `SinkType`s (currently `log_injection`), this pass narrows the `xss` `SinkType` on a per-receiver-class basis: `TaintSink`s whose simple-name receiver `class` is in a curated `XSS_NON_HTML_OUTPUT_CLASSES` denylist are dropped before flow generation. Denylist (v1, ~26 classes, measured with zero HTML-output true positives across the 10-repo Tier 2 cohort): in-memory buffers (`StringBuilder`, `StringBuffer`, `CharArrayWriter`, `ByteArrayOutputStream`); CLI stdio (`PrintStream`, `System`); HTTP client builders as source-not-sink (`HttpRequest`, `HttpRequestBuilder`, `HttpResponse`); servlet non-body IO (`HttpSession`, `ServletRequest`, `HttpServletRequest` — deliberately excluding `HttpServletResponse`, whose writers are genuine XSS sinks); jedis wire-protocol writers (`RedisOutputStream`, `SafeEncoder`, `RESP2`, `Protocol`); JSON parsers (`JSONUtil`, `JSON`, `ObjectMapper`, `JsonReader`); loggers (`Logger`, `LoggerFactory`, `Log`, `Slf4jLogger`); router/interceptor context stores (`RequestContext` Zuul, `Context` Sentinel). Motivation: 507 CWE-79 H+C findings across the Tier 2 cohort (hutool, xdocreport, languagetool, AndroidAsync, Sentinel, mybatis-plus, flyingsaucer, jedis), zero HTML-output sinks; xss.yaml's `String`-valued catch-all over-collects by ~100x under library shape (cognium-ai#189 §3). No-op when profile is absent, `'unknown'`, or non-library. Pipeline slot: immediately after #112, before `TaintPropagationPass`. Guarded on `disabledPasses: ['library-profile-xss-gate']`. Issue #244 — 3.154.0 |
| 115 | `library-profile-cwe22-path-gate` | — (flow-gating, no CWE) | — | shipped | Flow-gating companion class in `library-profile-sink-gate-pass.ts`. Runs post-`InterproceduralPass` and filters `graph.ir.taint.flows` under `library/*` profile: drops `TaintFlowInfo` entries whose `sink_type === 'path_traversal'` (CWE-22) AND whose `source_type ∈ {'interprocedural_param', 'constructor_field'}`. Belt-and-suspenders companion to #111 (`library-profile-source-gate`), which counts those speculative `SourceType`s and does not remove them (#288). This pass still drops the matching CWE-22 flows. Catches any residual flow synthesized downstream that bypassed the source-list mutation. Motivation: 170/246 CWE-22 H+C findings (cognium-ai#189 §4) carried an `interprocedural_param` source with empty `source.code`. Genuine CWE-22 flows sourced from `http_param` / `env_input` / `file_input` are preserved unconditionally. No-op when profile is absent, `'unknown'`, or non-library. Guarded on `disabledPasses: ['library-profile-cwe22-path-gate']`. Issue #245 RC1 — 3.154.0 |
| 113 | `require-entry-path` | — (finding-gating, no CWE) | — | shipped | Post-pipeline finding-gate helper (`applyRequireEntryPath` in `src/analysis/require-entry-path.ts`) invoked from `analyzeProject()` after per-file passes and cross-file findings materialize. Java-only. For every H+C `SastFinding`, resolves the containing method by line-range containment, then runs a reverse BFS along the project-wide reverse call adjacency (`callersOf`) built from `MethodInfo` + `CallInfo` on every file's IR (budget: `MAX_VISITED_METHODS = 2000`). The BFS anchor set is the union of methods that `classifyEntryPointTier` (`src/analysis/entry-point-detection.ts`) tags as `TIER_1_ENTRY_POINT` — Spring MVC / JAX-RS / servlet / Netty / XStream converters, `main(String[] args)`, `HttpServlet` / `CommandLineRunner` / `ChannelInboundHandler` lifecycle overrides, Maven plugin goals (`execute()` of an `@Mojo` class or of an `AbstractMojo` / `Mojo` subtype). On BFS hit, annotates the finding with `entryPath: TaintHop[]` (reconstructed from the BFS parent map, terminal hop = the sink method) and `entryPathTier: 'tier1-entry-point'`. Drop policy: drops the finding iff (a) `severity ∈ {'critical','high'}`, (b) `projectProfile` is absent, `'unknown'`, or starts with `application/` / `server/` / `cli/` / `plugin/` (NEVER `library/*` — already handled by #111 / #112), (c) BFS conclusively missed (not depth-bailed), (d) the finding has a resolved containing method, (e) `!disabledPasses.has('require-entry-path')`. Non-Java files short-circuit to `keep` (classifier is Java-primary). Motivation: cognium-ai#189 §1 Tier-2 cohort showed 1942 H+C findings on hutool (utility library) with zero classified HTTP/RPC entry point — reachable only through library-facade utility calls. Attacks the residual after #111/#112 landed. Issue #234 — 3.153.0 |
| 116 | `mybatis-annotation-sql-sink` | CWE-89 | error | shipped | Java-only sink-emission pass. Walks `graph.ir.types` for interfaces whose file imports `org.apache.ibatis.*` and inspects each method's annotations for MyBatis SQL-carrying annotations (`@Select`, `@Update`, `@Insert`, `@Delete`, `@SelectProvider`, `@UpdateProvider`, `@InsertProvider`, `@DeleteProvider`). Extracts the annotation body and scans for `${varname}` raw-interpolation markers via `/\$\{([A-Za-z_][A-Za-z0-9_]*)(?:\.[A-Za-z0-9_.]+)?\}/g`. Correlates each interpolation to a method parameter via (a) `@Param("name")` annotation match, or (b) positional convention (`${param1}`/`${0}` → arg index 0). `#{name}` MyBatis parameter-binding markers are safe and are NOT scanned (JDBC PreparedStatement binding). For each matching call site in `graph.calls` whose callee matches the mapper interface's simple name + method name, pushes a synthetic `TaintSink` `{ type: 'sql_injection', cwe: 'CWE-89', severity: 'critical', argPositions, receiverClass, source: 'mybatis_annotation_scan', confidence: 0.95 }` into `TaintMatcherResult.sinks` (with fallback to `graph.ir.taint.sinks` for stand-alone unit tests). Duplicated `${x}` references collapse to a single arg position. Rationale: `sql.yaml:145-242` registers `*Mapper.insert/update/select-wildcard/delete` as `mybatis_mapper_call` (discovery marker, not `sql_injection`) and cannot inspect annotation content — YAML sink registry has no primitive for annotation-string parsing; custom method names (`findByName`, `getUserById`) with `${}` interpolation were missed entirely. Pipeline slot: after `LanguageSourcesPass`, before `SinkFilterPass` (synthetic sinks flow through FP-suppression and reach `TaintPropagationPass` / `InterproceduralPass` naturally). Out of scope: XML mapper files (`UserMapper.xml`), `@SelectProvider` provider-method deep body analysis, MyBatis-Plus `QueryWrapper.apply("... ${x} ...")`. Guarded on `disabledPasses: ['mybatis-annotation-sql-sink']`. See ADR-015. Issue #241 — 3.156.0 |
| 117 | `insecure-deserialization-config` | CWE-502 | error | shipped | Java-only pattern pass (call-shape match, not a taint flow — like `weak-crypto`). Flags XStream configured with a grant-all type permission: `addPermission(AnyTypePermission.ANY)` or `addPermission(new AnyTypePermission())` (incl. fully-qualified `com.thoughtworks.xstream.security.AnyTypePermission`). `AnyTypePermission` re-enables XStream's pre-1.4.10 grant-everything default, so a later `fromXML(untrusted)` can instantiate arbitrary gadget types (CVE-2013-7285, CVE-2020-26217, CVE-2021-21345, …). Emits a `SastFinding` at the `addPermission` line (severity `high`, level `error`) — deterministic and independent of any source→sink flow, complementing the existing `fromXML`/`unmarshal` CWE-502 taint sink (which fires at the deserialization call site only with a reachable source). Precise: the argument is unambiguously XStream's security class, so the secure shapes (`NoTypePermission.NONE`, `WildcardTypePermission(...)`, `allowTypes(...)`) do NOT match — 0 findings across the 2865-file OWASP Java + SecuriBench corpus. Fix hint points to an explicit allow-list. Guarded on `disabledPasses: ['insecure-deserialization-config']`. Issue #225 — 4.6.0 |
| 118 | `param-source-flow-gate` | — (flow-gating, no CWE) | — | shipped | Flow-gating pass (emits no findings). Drops `taint.flows` whose only source is a bare function parameter (`interprocedural_param`) unless `analyze(..., { speculativeParamSources: true })` is set — honouring the #267 contract that bare-parameter sources are speculative and off by default, for every sink type. Exempt: Java / C# (entry-point classifier #128; C# model-binding params #273), route decorators / annotations, Rust route attributes, Rust handlers returning a web response type, flows whose source line also carries a real source, and parameters a real source in the same file feeds (a receiver-less call for a module function, a call through a receiver for a class method, a constructor, or a function handed to an executor / scheduler call that runs it with a request value; not through a sanitizer, and never for `external_taint_escape`, #684). Sources are untouched, so cross-file resolution and co-occurrence scoring are unchanged. Measured: 0 TP lost on OWASP / SecuriBench / JS / Go benchmarks, 1/149 BenchmarkPython (mis-attributed), 1 Rust inline; ~99% of bare-parameter flows on a 41-repo real-world sample removed (19/20 sampled were noise). Pipeline slot: right after `InterproceduralPass`. Guarded on `disabledPasses: ['param-source-flow-gate']`. Issue #292 |
| 119 | `sensitive-data-in-log` | CWE-532 | warning | shipped | JavaScript / TypeScript pattern pass. Flags a log call — `console.{log,info,warn,error,debug,trace}`, `<logger>.{log,info,warn,warning,error,debug,trace,fatal,verbose,critical}` where the receiver's last segment is `log` / `logger` / `_log` / `_logger` or ends in `Logger`, and bare `log` / `logLine` / `logInfo|Warn|Warning|Error|Debug|Trace` — whose argument carries a secret-named value unchanged: a plain reference (`password`, `user.password`, `process.env.DB_PASSWORD`, `headers['authorization']`, TS `!` / `as` / `satisfies` stripped), a template-literal substitution, a string `+` operand, an object-literal value or shorthand, an array element, or the first argument of `JSON.stringify` / `String`. Names match whole after case and `_`/`-` folding (`password`, `passphrase`, `secret`, `clientSecret`, `apiKey`, `apiToken`, `accessToken`, `refreshToken`, `idToken`, `sessionToken`, `authToken`, `bearerToken`, `privateKey`, `signingKey`, `secretAccessKey`, `authorization`) or by a qualified suffix (`dbPassword`, `webhookSecret`, `stripeApiKey`, `githubAccessToken`). Abstains on any other call around the value (`mask(apiKey)`, `apiKey.slice(0, 4)`), member reads past it (`password.length`), `typeof` / `!` / comparisons / ternaries, flag-like names (`isSecret`, `hasPassword`), derived names (`passwordHash`, `apiKeyId`, `tokenCount`), bare `token` (lexer / pagination), `credential` (WebAuthn), and non-logger receivers (`Math.log`, `catalog.log`). Out of scope: whole objects logged by reference, secrets through an intermediate variable, logger-side redaction, other languages. Severity `medium`. Reported by `cognium-dev recheck` keyed `CWE-532|file|declaration|sensitive-data-in-log`. Guarded on `disabledPasses: ['sensitive-data-in-log']`. |
| 120 | `redos-regex-literal` | CWE-1333 | warning | shipped | JavaScript / TypeScript and Python pattern pass. JavaScript: flags `RE.test(x)` / `RE.exec(x)` and `x.match` / `matchAll` / `search` / `replace` / `replaceAll` / `split(RE)` where `RE` is a regex literal, `new RegExp('…', 'flags')` / `RegExp('…')` with string-literal arguments, or a `const` bound once in the file to one. Python: `re.match` / `search` / `fullmatch` / `findall` / `finditer` / `split` / `sub` / `subn` with a string-literal pattern (prefixes, adjacent literals) or a module-level name bound once to one, and the same methods of a module-level `re.compile(…)` pattern; `re.I` / `re.S` / `re.M` / `re.X` (also `flags=`) are read and `fullmatch` anchors the end. `x` is a request value: `req` / `request` (a function parameter) `.query` / `.body` / `.params` / `.headers` / `.cookies` members, a request read that a taint source names on that line (an h3 reader call such as `getQuery(event).email` and members of its result; Python `request.args` / `.form` / `GET` / … reads), a framework-bound parameter source (`@Query('q') q`, a FastAPI route parameter), or a local whose definition is one (JS: reaching definition from the DFG, `const` / `let` / assignment / destructuring; Python: the nearest assignment in the function, tuple unpacking from a request read) up to three hops; `as T`, `!`, `await`, `String(…)` / `str(…)`, `.trim()` / `.strip()`, `.toString()`, case changes, `|| ''` / `?? ''` / `or ''` and trailing comments are seen through. The regex test (`analysis/regex-backtracking.ts`, no regexes, no dependencies) parses JS or Python syntax (classes, escapes, `(?:` / named groups, `(?i)` / `(?i:…)` / verbose mode, lookarounds, `\b`, `\A` / `\Z`) into a position automaton with path counts, removes zero-width assertions while keeping only the edges they let through (`\w+\b` cannot continue with `\w`), and reports exponential ambiguity: in one strongly connected component, an edge reachable two ways (`(a*)*`, `([a-z0-9]+)+`) or a pair-product cycle through two different states (`(a\|a)*`, `(\d\|\d\d)+`, `(x+x+)+`); bounded repetition expands to nested optional copies so `\d{1,3}` stays unambiguous. A loop every state of which can end the match with nothing after it (`(a+)+` alone, `(a\|a)*b?`) is not reported. Abstains on polynomial shapes (`\d+\d+`), loops with a required separator (`(\d+,)*`, `(\d{1,3}\.)+`), backreferences, atomic groups, possessive quantifiers, conditionals, the `v` flag, f-strings, unparsable sources (including groups nested more than 100 deep or a source over 10,000 characters), `.length` and other derived values, function results, DB values and helper parameters. Each finding carries `source` (the line the request value is read) and `steps` (the bindings in between). Complements the `redos` taint sink (a request value as the pattern: `new RegExp(<request value>)`, `re.compile(<request value>)`, Django `__regex` / `__iregex` lookups). Severity `medium`. Reported by `cognium-dev recheck` keyed `CWE-1333|file|declaration|redos-regex-literal`. Guarded on `disabledPasses: ['redos-regex-literal']`. |
| 121 | `hardcoded-secret-argument` | CWE-798 | error | shipped | JavaScript / TypeScript pattern pass over `ir.calls` and `ir.imports`. Reports a non-empty string literal (or substitution-free template literal, or an array of literals where the API takes a key list) in a credential position of an API the callee is bound to by `import` / `require`: `jsonwebtoken` `sign`/`verify` arg 1; `crypto` `createHmac`/`createCipheriv`/`createDecipheriv` arg 1; `express-session` `secret`; `cookie-session` `secret`/`keys`; `cookie-parser` arg 0; `express-jwt` `secret`; `passport-jwt` `secretOrKey` (also the conventional name `JwtStrategy`); `mysql`/`mysql2` `createConnection`/`createPool` `password`; `pg` `Pool`/`Client` `password`; `sequelize` `new Sequelize(db, user, LIT)`; `nodemailer` `createTransport` `auth.pass`. No length or entropy gate: the position says it is a secret. Abstains on identifiers, member reads (`process.env.X`), calls, concatenations, template substitutions, placeholders (scan-secrets `PLACEHOLDER_RE`), unbound look-alike names, and test / fixture / generated paths. Emits `rule_id: 'hardcoded-credential'`, severity `high`, at the literal's line, skipping a line that already has a `hardcoded-credential*` finding. Guarded on `disabledPasses: ['hardcoded-secret-argument']`. |
| 125 | `cross-service-taint` | CWE-79 | error | shipped | Project-level (`analyzeProject`, `src/analysis/cross-service/`). Indexes backend routes (Spring, NestJS — under the app's global prefix and URI version —, Express, Go net/http / gorilla/mux / gin / chi, Flask / FastAPI) with what each response carries — request data returned, or read back from a store the project fills from request input (JPA entities, Mongo collections, gorm models, SQL tables) — matches front-end `fetch` / axios / Angular `HttpClient` / jQuery calls by method and normalised path when the URL is shown to reach the project's own server — exact for a relative, page-origin or loopback URL; a tail match after a base that is the project's own API (the page's path, an axios `baseURL` that is a build setting, an Angular environment value); weak for another host or a dynamic segment standing for a literal one, reported only with `includeSpeculative` — and follows the response to HTML sinks; escapes count only in the HTML context they cover, judged as the per-file check judges them (`html-escape-chars.ts`). Thymeleaf `th:utext` / `[(...)]` of such model data. Emits `xss` taint paths tagged `cross-service` with the match strength as confidence (0.8 / 0.6 / 0.4); a per-file flow whose source is the response of an exactly matched route is decided by the route. Reads only files that register routes, declare Go handlers, structs or stores, or make (or call a wrapper of) HTTP calls, reusing the trees `analyzeProject` kept; a file over 512 KiB, or past 24 MiB read in all, is skipped and named in `cross_service_skipped`. Guarded on `disabledPasses: ['cross-service-taint']`. |
| 124 | `missing-auth-middleware` | CWE-862 | error | shipped | JavaScript / TypeScript pattern pass, one decidable shape: in a single file, `<r>.{post,put,patch,delete}('<path with :param>', handler)` — a plain-identifier router, a string-literal path, and no middleware at all between path and handler — while another route of the same router and resource (first static path segment after an optional `api` / `v<n>` prefix) carries an authentication middleware (`requireAuth`, `isAuthenticated`, `ensureLoggedIn`, `passport.authenticate(...)`, `verifyToken`, `jwt(...)`, `protect`, …; also inside a middleware array). Abstains when any `.use(...)` in the file has an auth or role middleware (router-level guards), when the sibling has only a role guard (`requireAdmin`, `authorize(...)`, `hasRole(...)` — login may be mounted by the parent), when the handler (inline or a function in the file) reads `req.user` / `req.session` / `req.auth` / `res.locals.user`, calls `isAuthenticated(` or answers 401 / 403, on `get` routes, routes without a `:param`, chained `router.route(...)`, computed paths and non-identifier receivers. A role guard on the route itself counts as guarded. Severity `high`. Reported by `cognium-dev recheck` keyed `CWE-862|file|declaration|missing-auth-middleware`. Guarded on `disabledPasses: ['missing-auth-middleware']`. Not the deprecated `missing-guard-dom` (Java, CFG dominance, unregistered). |
| 123 | `prototype-pollution` | CWE-1321 | error / warning | shipped | JavaScript / TypeScript pattern pass on the source text (strings and comments masked). Four shapes: (1) **recursive merge** — a function iterates the keys of an object (`for…in`, `for…of Object.keys/entries/getOwnPropertyNames`, `Object.keys/entries(…).forEach`), writes `target[k] = …` and calls itself with `target[k]` as an argument; (2) **set by path** — a function holds a key path (`x.split(sep)` with a non-empty separator, or a collection named `path` / `keys` / `segments` / `parts` / `props` / `fields`), walks a cursor along it in a loop (`cur = cur[k]`, or a `reduce((o, k) => …)` accumulator) and writes `cur[k] = …` with a key from the path; (3) **request keys** — `obj[a][b] = …` where both keys come from `req|request.body|query|params` (destructured, assigned, or written inline); (4) **browser keys** — the same write with keys from browser input: the page URL (`location.search` / `hash` / `href` / `pathname`, `document.URL`, the referrer), through `URLSearchParams` / `URL` getters, slicing, splitting, decoding and `JSON.parse`, or a window `message` event's `data` (`addEventListener('message', …)`, `onmessage = …`). Shapes 3 and 4 also match a write through an alias of the first level (`const b = obj[a] || (obj[a] = {}); b[k] = …`), a property written by name through `obj[a]` or such an alias with the first key from that input (`obj[a].enabled = …`, `b.enabled = …`: with `a === '__proto__'` the object is `Object.prototype`), TypeScript-annotated bindings (`const b: T = …`, `const o: T = Object.create(null)`), and top-level module code. Request input is followed through bindings and carrier calls (`JSON.parse`, `structuredClone`, slicing) the same way as browser input. A key passed through any other call (`cleanKey(k)`) or looked up in another object (`TABLE[k]`) is not input. Abstains when the function mentions `__proto__` / `constructor` / `prototype`, passes the key to a membership test (`.has` / `.includes` / `.indexOf`), to `Object.hasOwn` or to a function whose name says it checks keys (`isSafeKey`, `assertAllowed`), or writes into an `Object.create(null)` object; a shallow copy, a deep clone that recurses only on the source, character iteration (`split('')`, `for (ch of word)`), a map filled without a walk, and a write whose key is not from the path are not reported. Library calls (`_.merge`, `$.extend`, `Object.assign`) stay with the `mass_assignment` taint sinks. Severity `high` for request and browser keys and for a recursive merge that a same-file call (the callee may be declared later in the file) hands request or browser input as the object it copies from: that call is the finding, one per call, and the write that recurses is a step; `medium` for the other helper shapes, reported at the write (the helper is reported whatever feeds it). A `high` finding carries `source` (the line the first key, or the merged object, is read from the request or the browser) and `steps` (the bindings, the lazy initialisation of the first level, the recursive write), which the CLI reports as JSON `source` / `steps` and SARIF `codeFlows`. Reported by `cognium-dev recheck` keyed `CWE-1321|file|declaration|prototype-pollution`. Guarded on `disabledPasses: ['prototype-pollution']`. |
| 122 | `csrf-samesite-none-session` | CWE-352 | error | shipped | JavaScript / TypeScript pattern pass, one decidable shape of missing CSRF defence: `<r>.use(session({...}))` / `cookieSession({...})` / `expressSession({...})` whose options set `sameSite: 'none'` (any case) or `sameSite: false`, in a file that also registers a `post` / `put` / `patch` / `delete` route with a literal path. Reported at the session line. With `sameSite` unset, browsers default the cookie to `Lax`, and whether a CSRF middleware is mounted elsewhere is not decidable from one file — so only the explicit opt-out is reported. Abstains on any `csrf` / `csurf` / `xsrf` / `lusca` text in the file (including comments), any `origin` / `referer` header read, `sameSite` from a variable or expression, `'lax'` / `'strict'` / `true`, and files without a state-changing route. Complements `csrf-protection-disabled` (Java / Python explicit disable). Severity `high`. Reported by `cognium-dev recheck` keyed `CWE-352|file|declaration|csrf-samesite-none-session`. Guarded on `disabledPasses: ['csrf-samesite-none-session']`. |
| 126 | `value-shape-flow-gate` | — (flow-gating, no CWE) | — | shipped | Flow-gating pass (emits no findings). Python only: drops a `log_injection` flow when the logging line uses the tainted name only as `len(...)`, `json.dumps(...)`, or the key names of a `**kwargs` dictionary (`.keys()`, `list` / `sorted` / `set` / `tuple` of it, or a `for key in kwargs` loop), because none of these writes the request value into the log line. The whole call is read (to its matching closing parenthesis, over up to 40 lines; a longer call keeps its flow) and the flow is dropped only when no other name is used as a value in it, so an alias of the variable, a raw argument beside a shape or a call whose parentheses cannot be matched keeps the flow. Raw values (`kwargs['q']`, `.get()`, `.values()`, f-strings) still flag; other sink types are unchanged. Cost of the strict rule: a shape next to any other name (`len(q), user_id`) keeps the flow. Pipeline slot: right after `param-source-flow-gate`. Guarded on `disabledPasses: ['value-shape-flow-gate']`. |
| 127 | `unsafe-formatter-deserialize` | CWE-502 | warning | shipped | C# pattern pass (call-shape match, not a taint flow — like `insecure-deserialization-config`). Each `.Deserialize(` / `.UnsafeDeserialize(` call on `BinaryFormatter`, `SoapFormatter`, `LosFormatter`, `NetDataContractSerializer`, or `ObjectStateFormatter` reports CWE-502 at **medium** when no deserialization taint flow already covers that line. The existing class-scoped taint sink stays the only finding (high/critical) when a source reaches the stream. `Serialize` alone is not reported. `JsonSerializer.Deserialize` is not matched. Test and generated paths are skipped (`isTestPath`, `isGeneratedFile`). Complements pass 117 (`TypeNameHandling`) and the C# CWE-502 taint sinks. Guarded on `disabledPasses: ['unsafe-formatter-deserialize']`. Issue #1664. |
| 132 | `jwt-missing-expiry` | CWE-613 | warning | shipped | JWT issued without an expiry: `jsonwebtoken` `sign` with no `expiresIn` option and no `exp` claim (JS/TS), jjwt `Jwts.builder()…compact()` with no `setExpiration` / `expiration` (Java). Silent when the options or claims cannot be read in the file (parameter, call, spread, imported object) or the file checks `maxAge` (pattern pass) |
| 133 | `plaintext-password-encoder` | CWE-256 | error | shipped | Spring Security set up with `NoOpPasswordEncoder`: passwords are stored and compared as typed (Java). Silent for the named entry of a delegating encoder's map and for test code (pattern pass) |

---

## B. Reliability Passes (category = `reliability`)

| # | rule_id | CWE | level | graphs | status | Description |
|---|---------|-----|-------|--------|--------|-------------|
| 20 | `null-deref` | CWE-476 | error | dfg, cfg | shipped | Nullable source reaches dereference with no null guard on all CFG paths |
| 21 | `resource-leak` | CWE-772 | error | cfg, dfg | shipped | Resource opened, not closed on at least one exception exit path |
| 22 | `dead-code` | CWE-561 | warning | cfg | shipped | CFG block unreachable from any entry point |
| 23 | `infinite-loop` | CWE-835 | warning | cfg | shipped | CFG loop with no reachable exit edge (back-edge analysis + keyword fallback) |
| 24 | `missing-await` | CWE-252 | warning | ast, cg | shipped | Async function called without `await`; Promise result discarded |
| 25 | `double-close` | CWE-675 | warning | cfg, dfg | shipped | Resource closed twice within the same method — may throw |
| 26 | `use-after-close` | CWE-672 | error | dfg, cfg | shipped | Method call on a resource after it has been closed |
| 28 | `unchecked-return` | CWE-252 | warning | cg, dfg | shipped | Return value ignored where most callers check it (statistical) |
| 48 | `sync-io-async` | CWE-1050 | warning | ast, cg | shipped | Blocking I/O call (`readFileSync`, `requests.get`) inside async function |
| 50 | `string-concat-loop` | CWE-1046 | warning | dfg, cfg | shipped | `string +=` inside loop body (O(n²) allocations) |
| 53 | `missing-guard-dom` | CWE-285 | error | dom, cg | **removed from pipeline** (v3.14.0) | High FP rate in framework-auth codebases; raw signals in `ir.calls`+`ir.cfg`; reserved for circle-ir-ai |
| 54 | `cleanup-verify` | CWE-772 | warning | dom, dfg | shipped | Resource cleanup does not post-dominate its acquisition (Java, Python, JS/TS) |
| 74 | `unhandled-exception` | CWE-390 | warning | cfg | shipped | throw/raise not covered by any try/catch in the same function (JS/TS, Python) |
| 75 | `broad-catch` | CWE-396 | warning | cfg | shipped | catch(Exception) / bare except — catches more than intended (Java, Python) |
| 76 | `swallowed-exception` | CWE-390 | warning | cfg | shipped | Catch block with no throw, log, or return — exception silently discarded |
| 79 | `variable-shadowing` | CWE-1109 | warning | scope | shipped | Inner scope declares same-name variable as outer scope |
| 81 | `leaked-global` | CWE-1109 | warning | scope | shipped | Assignment without declaration (accidental global in JS/Python) |
| 82 | `unused-variable` | CWE-561 | note | scope, dfg | shipped | Variable declared but has no reads on any reachable path |

---

## C. Performance Passes (category = `performance`)

| # | rule_id | CWE | level | graphs | status | Description |
|---|---------|-----|-------|--------|--------|-------------|
| 45 | `n-plus-one` | CWE-1049 | warning | cfg, cg | shipped | DB or external API call inside a loop body |
| 46 | `redundant-loop-computation` | CWE-1050 | note | dfg, cfg | shipped | Loop-invariant `.length`/`.size()`/`Math.*` recomputed every iteration |
| 47 | `unbounded-collection` | CWE-770 | warning | cfg, calls | shipped | Collection grows inside loop with no size check or clear |
| 49 | `unnecessary-object-hotpath` | — | note | cfg, ast | llm-only | Object construction in loop with invariant constructor args |
| P22 | `serial-await` | — | note | dfg, ast | shipped | Sequential awaits with no data dependency (JS/TS only; suggest Promise.all) |
| P33 | `react-inline-jsx` | — | note | ast | shipped | Inline object/function in JSX props (defeats React.memo; JS/TS only) |
| 83 | `blocking-main-thread` | CWE-1050 | warning | ast, cg | shipped | Crypto/*Sync calls inside HTTP request handlers (JS/TS); stalls event loop |
| 84 | `excessive-allocation` | CWE-770 | warning | cfg, ast | shipped | Collection/object allocation inside loop body; GC pressure |
| 85 | `missing-stream` | — | note | ast, cg | shipped | Whole-file / whole-response read without streaming (JS/TS, Java, Python) |

---

## D. Maintainability Passes (category = `maintainability`)

| # | rule_id | CWE | level | graphs | status | Description |
|---|---------|-----|-------|--------|--------|-------------|
| 33 | `stale-doc-ref` | — | note | ast, imports | shipped | Doc comment references a symbol that no longer exists |
| 35 | `missing-public-doc` | — | note | ast | shipped | Public/exported function or type has no doc block. Java / JS / TS / TSX / Python, and **C# (4.7.0, #274 Q-25)** — an undocumented `public` C# type/method is flagged; `///` XML-doc and `private`/`internal`/`protected` members stay clean |
| 36 | `todo-in-prod` | — | note | ast | shipped | TODO/FIXME/HACK comment in non-test production file |
| 30 | `doc-param-mismatch` | — | warning | ast, dfg | llm-only | @param documented but not in signature, or vice versa |
| 31 | `return-type-mismatch` | — | warning | cfg, ast | llm-only | Doc says "never null" but CFG shows null return path |
| 32 | `throws-mismatch` | — | note | throws, ast | llm-only | @throws documented but unreachable, or thrown but undocumented |
| 34 | `doc-wrong-behavior` | — | warning | depends, ast | llm-only | Graph-derived effects contradict the doc description |
| 37 | `deprecation-no-replacement` | — | note | ast, cg | llm-only | @deprecated with no replacement documented; callers still exist |
| 38 | `inconsistent-error-handling` | — | warning | cg, cfg | llm-only | Most callers use try/catch for a function; one doesn't |
| 39 | `inconsistent-naming` | — | note | ast | llm-only | 95%+ of boolean getters are isX/hasX; outlier uses different pattern |
| 40 | `inconsistent-param-order` | — | note | ast | llm-only | Related functions have different parameter ordering |
| 44 | `magic-numbers` | — | note | ast, dfg | llm-only | Unexplained numeric literal in non-constant context |
| 88 | `naming-convention` | — | note | ast | shipped | Class/method/field names violate language conventions (PascalCase, camelCase, snake_case); I-prefix interface check is opt-in via `passOptions.namingConvention.enforceIPrefix` |

---

## E. Architecture Passes (category = `architecture`)

| # | rule_id | CWE | level | graphs | status | Description |
|---|---------|-----|-------|--------|--------|-------------|
| 62 | `deep-inheritance` | CWE-1086 | warning | types | shipped | Inheritance depth > 5 levels (walks ir.types extends chain) |
| 64 | `missing-override` | — | warning | inherit, ast | shipped | Method matches supertype signature but lacks @Override annotation (Java only) |
| 66 | `unused-interface-method` | — | note | inherit, cg | shipped | Interface method declared but never called through that interface (Java, TS) |
| 68 | `circular-dependency` | CWE-1047 | warning | imports | shipped | Cycle in module/package import graph (Tarjan's SCC) |
| 71 | `orphan-module` | — | note | imports | shipped | JS/TS file has no incoming imports (a page's `<script src>` counts) and is not a declared entry point; other languages and minified files are not judged |
| 72 | `dependency-fan-out` | — | note | imports | shipped | Module imports 20+ other modules (high efferent coupling) |
| 86 | `god-class` | CWE-1060 | warning | cfg, dfg, cg | shipped | Class with high WMC (>47), LCOM2 (>0.8), or CBO (>14) — 2 of 3 thresholds |
| 87 | `feature-envy` | CWE-1060 | note | cg | **removed from pipeline** (v3.14.0) | Fires on legitimate delegation/facade patterns; raw signals in `ir.calls`+`ir.types`; reserved for circle-ir-ai |

---

## F. Implementation Phases Summary

| Phase | Focus | Passes | New graphs |
|-------|-------|--------|------------|
| **0 (done)** | Architecture foundation | — | CodeGraph lazy indexes, AnalysisPipeline, ProjectGraph, CrossFilePass, taxonomy types |
| **1 (done)** | High-impact SAST passes | ~~#22, #24, #45, #35, #36, #20, #21, #28, #48, #50, #79, #81, #82, #33, #68, #71, #72~~ ✓ | scope graph, import graph |
| **2 (done)** | Metrics engine | — (metrics, not passes) | MetricRunner + 9 metric passes; 24 metrics (LOC, NLOC, comment_density, function_count, cyclomatic_complexity, WMC, loop_complexity, condition_complexity, halstead_volume/difficulty/effort/bugs, data_flow_complexity, CBO, RFC, DIT, NOC, LCOM, doc_coverage, maintainability_index, code_quality_index, bug_hotspot_score, refactoring_roi) wired into `analyze()` |
| **4 (done)** | Advanced graphs + passes | ~~#23, #25, #26, #46, #47, #53, #54, #62, #64, #66, #74, #75, #76, P22, P33~~ ✓ | dominator tree, exception flow, type hierarchy wired to taint |
| **5 (done)** | Performance + Architecture + Maintainability | ~~#83, #84, #85, #86, #87, #88~~ ✓ | blocking handler detection, in-loop allocation, whole-file read, god class, feature envy, naming conventions |

> Phase 3 (LLM passes) and Phase 5 (semantic understanding) belong to **circle-ir-ai**.

---

## G. Metric Registry

Standard metric names (use these exact strings in `MetricValue.name`).
All metrics belong to circle-ir — no LLM required.

### Complexity (`MetricCategory = 'complexity'`)

| name | Standard | ISO 25010 | scope | formula / method |
|------|----------|-----------|-------|------------------|
| `v(G)` | McCabe 1976 / IEEE Std 1008 | Maintainability.Testability | function | `edges − nodes + 2` on CFG |
| `essential_complexity` | McCabe 1976 | Maintainability.Analysability | function | `v(G)` after removing structured reducible subgraphs |
| `cognitive_complexity` | SonarSource | Maintainability.Analysability | function | Penalty accumulation on AST nesting + breaks |
| `nesting_depth_max` | — | Maintainability.Analysability | function | Max block nesting depth from AST |
| `nesting_depth_avg` | — | Maintainability.Analysability | function | Average nesting depth across all branches |
| `path_count` | — | Maintainability.Testability | function | Distinct entry→exit paths in CFG |
| `loop_complexity` | — | Maintainability.Analysability | function | Count of back-edges in CFG |
| `condition_complexity` | — | Maintainability.Analysability | function | Count of `&&` / `\|\|` / `!` in branch conditions |
| `halstead_volume` | Halstead 1977 | Maintainability.Analysability | function | `V = N × log₂(n)` where N=total operators+operands, n=unique |
| `halstead_difficulty` | Halstead 1977 | Maintainability.Analysability | function | `D = (n1/2) × (N2/n2)` |
| `halstead_effort` | Halstead 1977 | Maintainability.Analysability | function | `E = D × V` |
| `halstead_bugs` | Halstead 1977 | Reliability.Faultlessness | function | `B = E^(2/3) / 3000` |
| `data_flow_complexity` | — | Maintainability.Analysability | function | Count of def-use chains from DFG |
| `variable_liveness_span` | — | Maintainability.Analysability | function | Avg span (CFG nodes) between def and last use |
| `fan_in_data` | — | Maintainability.Analysability | function | Count of distinct data inputs (DFG reads from outside) |
| `fan_out_data` | — | Maintainability.Analysability | function | Count of distinct data outputs (DFG writes observable outside) |
| `state_mutation_count` | — | Reliability.Faultlessness | function | Count of writes to non-local variables |

### Size (`MetricCategory = 'size'`)

| name | Standard | ISO 25010 | scope |
|------|----------|-----------|-------|
| `LOC` | standard | Maintainability.Analysability | file/function |
| `NLOC` | standard | Maintainability.Analysability | file/function |
| `comment_density` | — | Maintainability.Analysability | file/function |
| `WMC` | CK suite (Chidamber & Kemerer 1994) | Maintainability.Analysability | class |
| `function_count` | — | Maintainability.Analysability | file/class |
| `parameter_count` | — | Maintainability.Analysability | function |
| `statements` | — | Maintainability.Analysability | function |

### Coupling (`MetricCategory = 'coupling'`)

| name | Standard | ISO 25010 | scope |
|------|----------|-----------|-------|
| `CBO` | CK suite | Maintainability.Modularity | class |
| `RFC` | CK suite | Maintainability.Modularity | class |
| `Ca` | Robert Martin | Maintainability.Modularity | function/module |
| `Ce` | Robert Martin | Maintainability.Modularity | function/module |
| `instability` | Robert Martin | Maintainability.Modularity | function/module |
| `import_depth` | — | Maintainability.Modularity | module |
| `dep_graph_density` | — | Maintainability.Modularity | codebase |
| `api_surface_ratio` | — | Maintainability.Modularity | module |
| `internal_reuse` | — | Maintainability.Modularity | codebase |
| `module_cycle_count` | — | Maintainability.Modularity | codebase |

### Inheritance (`MetricCategory = 'inheritance'`)

| name | Standard | ISO 25010 | scope |
|------|----------|-----------|-------|
| `DIT` | CK suite | Maintainability.Reusability | class |
| `NOC` | CK suite | Maintainability.Reusability | class |

### Cohesion (`MetricCategory = 'cohesion'`)

| name | Standard | ISO 25010 | scope |
|------|----------|-----------|-------|
| `LCOM` | CK suite | Maintainability.Modularity | class |
| `LCOM4` | Hitz & Montazeri | Maintainability.Modularity | class |
| `TCC` | Bieman & Kang | Maintainability.Modularity | class |

### Documentation (`MetricCategory = 'documentation'`)

| name | Standard | ISO 25010 | scope |
|------|----------|-----------|-------|
| `doc_coverage` | — | Maintainability.Analysability | file/class |

### Duplication (`MetricCategory = 'duplication'`)

| name | Standard | ISO 25010 | scope |
|------|----------|-----------|-------|
| `duplicate_ratio` | — | Maintainability.Analysability | file/codebase |
| `clone_count` | — | Maintainability.Analysability | codebase |

### Composite Scores

Computed from the primitives above. Not `MetricValue` entries — separate `CompositeScore` type (to be added in Phase 2).

| name | Formula |
|------|---------|
| `maintainability_index` | `171 − 5.2×ln(halstead_volume) − 0.23×v(G) − 16.2×ln(LOC) + 50×sin(√(2.4×comment_density))` |
| `code_quality_index` | `0.30×MI + 0.25×testability + 0.20×coupling + 0.15×doc_coverage + 0.10×(1−duplicate_ratio)` |
| `bug_hotspot_score` | `v(G) × CBO × state_mutation_count × (1 / max(test_indicators, 1))` |
| `refactoring_roi` | `(bug_hotspot × Ca) / (v(G) + LOC)` |

---

*Last updated: 2026-03-25*
