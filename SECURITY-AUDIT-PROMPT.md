# Ghost Security Audit Framework

A systematic prompt and methodology for discovering vulnerabilities in the Ghost codebase and devising fixes.

---

## How to Use This Document

Copy any section below as a prompt to an AI assistant or use it as a manual checklist. Each category includes:
- **What to search for** (grep patterns, file paths)
- **What constitutes a vulnerability**
- **How to fix it**

---

## Phase 1: SQL Injection

### Search Strategy

Ghost uses Bookshelf.js ORM with Knex, but ~30 files use raw queries. These are the highest-risk targets.

```bash
# Find all raw SQL usage
grep -rn '\.raw\|\.whereRaw\|\.havingRaw\|\.orderByRaw\|\.selectRaw\|\.joinRaw' ghost/core/core/server/ --include="*.js"

# Find string concatenation in queries
grep -rn "query.*+\|query.*\`\$" ghost/core/core/server/ --include="*.js"

# Find NQL (Ghost's query language) filter parsing
grep -rn "nql\|filter\|mongoTransformer" ghost/core/core/server/ --include="*.js"
```

### Priority Files to Audit
- `ghost/core/core/server/services/members/exporter/query.js`
- `ghost/core/core/server/services/email-analytics/lib/queries.js`
- `ghost/core/core/server/models/member.js`
- `ghost/core/core/server/services/stats/` (all stats query files)
- Any file using `.query()` with raw SQL fragments

### What to Look For
1. User-controlled values interpolated into `.raw()` or `.whereRaw()` without parameterized placeholders
2. NQL filter strings passed from API input to database queries without sanitization
3. Sort/order parameters injected into `ORDER BY` clauses
4. Column names derived from user input

### Fix Pattern
```js
// VULNERABLE
knex.raw(`SELECT * FROM posts WHERE slug = '${userInput}'`);

// SAFE - use parameterized queries
knex.raw('SELECT * FROM posts WHERE slug = ?', [userInput]);

// VULNERABLE - dynamic column in ORDER BY
knex('posts').orderByRaw(userInput);

// SAFE - allowlist valid columns
const ALLOWED_COLUMNS = ['created_at', 'updated_at', 'title'];
if (!ALLOWED_COLUMNS.includes(userInput)) throw new Error('Invalid sort');
knex('posts').orderByRaw(userInput);
```

---

## Phase 2: Cross-Site Scripting (XSS)

### Search Strategy

```bash
# Server-side: find unescaped HTML rendering
grep -rn "innerHTML\|dangerouslySetInnerHTML\|{{{" ghost/core/ apps/ --include="*.js" --include="*.jsx" --include="*.tsx" --include="*.hbs"

# Find user content rendered without sanitization
grep -rn "htmlSafe\|SafeString\|noEscape" ghost/core/ --include="*.js" --include="*.hbs"

# Check for reflected input in responses
grep -rn "req\.query\|req\.params\|req\.body" ghost/core/core/server/web/ --include="*.js" | grep -i "res\.\(send\|json\|render\)"
```

### Priority Areas
- **Handlebars templates** in `ghost/core/core/frontend/helpers/` - triple-stache `{{{ }}}` bypasses escaping
- **Email renderer** at `ghost/core/core/server/services/email-service/email-renderer.js`
- **Koenig card renderers** in `ghost/core/core/server/services/koenig/node-renderers/`
- **Admin React apps** using `dangerouslySetInnerHTML`
- **Theme engine** - content rendered in themes from post data

### What to Look For
1. User-generated content (post body, member names, comments) rendered without escaping
2. Stored XSS via Mobiledoc/Lexical HTML cards
3. Reflected XSS in error messages or redirect URLs
4. DOM XSS in admin React apps
5. SVG upload with embedded JavaScript

### Fix Pattern
```js
// VULNERABLE - Handlebars triple-stache with user input
{{{userProvidedContent}}}

// SAFE - use double-stache for auto-escaping
{{userProvidedContent}}

// VULNERABLE - React
<div dangerouslySetInnerHTML={{__html: userData}} />

// SAFE - sanitize first
import DOMPurify from 'dompurify';
<div dangerouslySetInnerHTML={{__html: DOMPurify.sanitize(userData)}} />

// SVG sanitization
const cleanSvg = DOMPurify.sanitize(svgContent, {USE_PROFILES: {svg: true}});
```

---

## Phase 3: Authentication & Session Security

### Search Strategy

```bash
# Find auth bypass patterns
grep -rn "authenticate\|isAuthenticated\|requireAuth\|authorize" ghost/core/core/server/web/ --include="*.js"

# Find session configuration
grep -rn "session\|cookie\|maxAge\|httpOnly\|secure\|sameSite" ghost/core/core/server/ --include="*.js"

# Find password handling
grep -rn "password\|bcrypt\|hash\|salt\|pbkdf" ghost/core/core/server/ --include="*.js"

# Find JWT handling
grep -rn "jwt\|jsonwebtoken\|sign\|verify\|decode" ghost/core/core/server/ --include="*.js"

# Find 2FA / verification code logic
grep -rn "verificationCode\|otc\|totp\|twoFactor\|2fa" ghost/core/core/server/ --include="*.js"
```

### Priority Files
- `ghost/core/core/server/services/auth/` (all files)
- `ghost/core/core/server/services/auth/session/session-service.js`
- `ghost/core/core/server/services/auth/api-key/admin.js`
- `ghost/core/core/server/web/shared/middleware/brute.js`

### What to Look For
1. **JWT algorithm confusion** - accepting `none` or switching HS256/RS256
2. **Session fixation** - session ID not regenerated after login
3. **Weak 2FA codes** - insufficient entropy, no expiry, unlimited attempts
4. **Password reset flaws** - token reuse, no expiry, user enumeration
5. **Cookie security** - missing `HttpOnly`, `Secure`, `SameSite` flags
6. **Rate limit bypass** - can limits be circumvented via headers (X-Forwarded-For)?
7. **Auth middleware ordering** - routes that skip auth accidentally

### Fix Pattern
```js
// Ensure JWT algorithm is pinned
jwt.verify(token, secret, { algorithms: ['HS256'] }); // NOT algorithms: undefined

// Session regeneration after login
req.session.regenerate(() => { /* set session data */ });

// Cookie hardening
session({
  cookie: {
    httpOnly: true,
    secure: true, // require HTTPS
    sameSite: 'strict',
    maxAge: 24 * 60 * 60 * 1000 // 24 hours
  }
});
```

---

## Phase 4: Server-Side Request Forgery (SSRF)

### Search Strategy

```bash
# Find outbound HTTP requests
grep -rn "fetch\|axios\|request\|got\|http\.get\|https\.get\|urllib" ghost/core/core/server/ --include="*.js"

# Find URL handling from user input
grep -rn "new URL\|url\.parse\|url\.resolve" ghost/core/core/server/ --include="*.js"

# Webhook delivery
grep -rn "webhook\|trigger\|callback.*url" ghost/core/core/server/services/ --include="*.js"

# OEmbed/unfurl endpoints
grep -rn "oembed\|unfurl\|embed\|preview" ghost/core/core/server/ --include="*.js"
```

### Priority Areas
- **Webhook delivery** - `ghost/core/core/server/services/webhooks/webhook-trigger.js`
- **OEmbed service** - fetches arbitrary URLs for rich previews
- **Theme/image URL fetching** - downloading remote images
- **Webmention processing** - fetches source URLs

### What to Look For
1. User-supplied URLs fetched without validation (internal IPs, cloud metadata)
2. DNS rebinding - URL validated once but fetched later (DNS can change)
3. Redirect following to internal resources
4. Protocol smuggling (file://, gopher://, dict://)

### Fix Pattern
```js
// VULNERABLE
const response = await fetch(userProvidedUrl);

// SAFE - validate URL before fetching
const url = new URL(userProvidedUrl);
const BLOCKED_HOSTS = ['127.0.0.1', 'localhost', '169.254.169.254', '0.0.0.0'];
const BLOCKED_PROTOCOLS = ['file:', 'gopher:', 'dict:', 'ftp:'];

if (BLOCKED_PROTOCOLS.includes(url.protocol)) throw new Error('Blocked protocol');
if (BLOCKED_HOSTS.includes(url.hostname)) throw new Error('Blocked host');

// Resolve DNS and check for internal IPs before fetching
const { address } = await dns.promises.lookup(url.hostname);
if (isPrivateIP(address)) throw new Error('Internal IP blocked');

const response = await fetch(userProvidedUrl, { redirect: 'error' }); // no redirects
```

---

## Phase 5: Insecure Direct Object References (IDOR)

### Search Strategy

```bash
# Find API endpoints that use IDs from request
grep -rn "req\.params\.id\|frame\.options\.id\|frame\.data" ghost/core/core/server/api/ --include="*.js"

# Find permission checks (or lack thereof)
grep -rn "permissions:" ghost/core/core/server/api/endpoints/ --include="*.js"

# Find member-scoped data access
grep -rn "member\|memberId\|member_id" ghost/core/core/server/api/ --include="*.js"
```

### Priority Areas
- **Member API** - can one member access another member's data?
- **Post previews** - are draft posts accessible without auth?
- **File downloads** - can protected content be accessed by changing IDs?
- **Staff API** - can a contributor access owner-level resources?

### What to Look For
1. API endpoints that fetch by ID without verifying the requesting user owns/can access that resource
2. Predictable/sequential IDs enabling enumeration
3. Missing permission checks on sensitive operations
4. Role escalation (contributor performing admin actions)

### Fix Pattern
```js
// VULNERABLE - no ownership check
async read(frame) {
    return models.Post.findOne({ id: frame.options.id });
}

// SAFE - verify access
async read(frame) {
    const post = await models.Post.findOne({ id: frame.options.id });
    if (post.get('author_id') !== frame.user.id && !frame.user.isAdmin()) {
        throw new errors.NoPermissionError();
    }
    return post;
}
```

---

## Phase 6: File Upload & Path Traversal

### Search Strategy

```bash
# Find file handling
grep -rn "multer\|upload\|file\.\(path\|name\|originalname\)" ghost/core/core/server/ --include="*.js"

# Find path operations
grep -rn "path\.join\|path\.resolve\|__dirname\|readFile\|writeFile\|createReadStream" ghost/core/core/server/ --include="*.js"

# Find theme/redirect file handling
grep -rn "theme\|redirect\|routes\.yaml\|config" ghost/core/core/server/services/ --include="*.js"
```

### Priority Areas
- `ghost/core/core/server/web/api/middleware/upload.js`
- Theme upload/activation logic
- Image/media storage adapters
- Redirect and routes YAML file handling

### What to Look For
1. Path traversal via `../` in filenames (`../../etc/passwd`)
2. Unrestricted file types (uploading `.js`, `.php`, `.html`)
3. File content not validated (image header check for image uploads)
4. Zip extraction without path validation (zip slip)
5. Symlink following in uploaded archives
6. No file size limits

### Fix Pattern
```js
// VULNERABLE
const filePath = path.join(uploadDir, req.file.originalname);

// SAFE - sanitize filename, prevent traversal
const safeName = path.basename(req.file.originalname).replace(/[^a-zA-Z0-9._-]/g, '_');
const filePath = path.join(uploadDir, safeName);

// Verify the resolved path is still within uploadDir
if (!filePath.startsWith(path.resolve(uploadDir))) {
    throw new Error('Path traversal detected');
}
```

---

## Phase 7: Security Headers & Transport Security

### Search Strategy

```bash
# Find response header setting
grep -rn "setHeader\|writeHead\|X-Frame\|Content-Security\|Strict-Transport\|X-Content-Type" ghost/core/core/server/ --include="*.js"

# Find CORS configuration
grep -rn "cors\|Access-Control" ghost/core/core/server/web/ --include="*.js"
```

### Known Gaps (from initial audit)
Ghost currently only sets `X-Frame-Options: sameorigin`. Missing headers:
- `Strict-Transport-Security` (HSTS)
- `Content-Security-Policy` (CSP)
- `X-Content-Type-Options: nosniff`
- `Referrer-Policy`
- `Permissions-Policy`

### Fix: Add Security Headers Middleware

```js
// ghost/core/core/server/web/shared/middleware/security-headers.js
module.exports = function securityHeaders(req, res, next) {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'SAMEORIGIN');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');

    if (req.secure) {
        res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    }

    // CSP should be tuned per-route (admin vs frontend vs API)
    next();
};
```

---

## Phase 8: Dependency & Supply Chain

### Search Strategy

```bash
# Check for known vulnerabilities
yarn audit --level moderate

# Find outdated packages
yarn outdated

# Check for suspicious postinstall scripts
grep -rn "postinstall\|preinstall" node_modules/*/package.json | head -50

# Find uses of eval or Function constructor
grep -rn "eval(\|new Function\|setTimeout.*string\|setInterval.*string" ghost/core/ --include="*.js"
```

### What to Look For
1. Dependencies with known CVEs
2. Packages with suspicious install scripts
3. `eval()` or `new Function()` with user input
4. Prototype pollution in dependencies (lodash, qs, etc.)
5. ReDoS in regex dependencies

---

## Phase 9: Information Disclosure

### Search Strategy

```bash
# Find error handling that may leak info
grep -rn "stack\|stackTrace\|err\.message\|console\.log\|console\.error" ghost/core/core/server/ --include="*.js"

# Find debug/dev-only routes
grep -rn "debug\|isDevelopment\|isProduction\|NODE_ENV" ghost/core/core/server/web/ --include="*.js"

# Find hardcoded secrets
grep -rn "password\s*=\|secret\s*=\|apiKey\s*=\|token\s*=" ghost/core/core/server/ --include="*.js" --include="*.json"

# Find version disclosure
grep -rn "X-Powered-By\|X-Ghost-Version\|ghost-version" ghost/core/core/server/ --include="*.js"
```

### What to Look For
1. Stack traces leaked in production error responses
2. Database connection strings in error messages
3. Version headers enabling targeted attacks
4. Debug routes left enabled in production
5. Verbose API error messages revealing internal structure
6. `.env` files or config files accessible via web

---

## Phase 10: Business Logic Vulnerabilities

### Search Strategy

```bash
# Membership/subscription bypass
grep -rn "checkAccess\|visibility\|members_only\|paid\|tier\|subscription" ghost/core/core/server/ --include="*.js"

# Email/newsletter abuse
grep -rn "sendEmail\|newsletter\|subscribe\|unsubscribe\|suppressionList" ghost/core/core/server/services/ --include="*.js"

# Rate limit configuration
grep -rn "maxRetries\|freeRetries\|lifetime\|minWait\|maxWait" ghost/core/core/server/web/ --include="*.js"
```

### What to Look For
1. **Paywall bypass** - accessing paid content without valid subscription
2. **Email bombing** - sending unlimited emails to arbitrary addresses
3. **Rate limit bypass** - header manipulation, distributed attacks
4. **Privilege escalation** - contributor to admin, member to staff
5. **Mass data export** - exporting all member data without proper auth
6. **Ghost staff impersonation** - creating posts that appear from another author

---

## Audit Execution Checklist

For each category above, follow this workflow:

1. **Discover** - Run the search commands to identify potentially vulnerable code
2. **Triage** - Classify each finding:
   - `CRITICAL` - Exploitable without auth, data breach risk
   - `HIGH` - Exploitable with low-privilege auth, significant impact
   - `MEDIUM` - Requires specific conditions or elevated auth
   - `LOW` - Defense-in-depth improvement
   - `INFO` - Best practice recommendation
3. **Reproduce** - Write a proof-of-concept (PoC) for CRITICAL/HIGH findings
4. **Fix** - Apply the fix pattern and verify the PoC no longer works
5. **Test** - Write regression tests for each fix
6. **Document** - Record finding, impact, fix, and test in audit report

---

## Prompt Template for AI-Assisted Audit

Use this prompt to systematically audit each category:

```
I am conducting an authorized security audit of the Ghost CMS codebase.

CATEGORY: [e.g., SQL Injection]

TASK:
1. Search the codebase for the patterns described in Phase [N] of
   the security audit framework
2. For each finding, determine:
   - File path and line number
   - Whether user input reaches the vulnerable code path
   - The severity (CRITICAL/HIGH/MEDIUM/LOW/INFO)
   - A specific fix with code
3. Write a regression test that would catch this vulnerability
4. Provide a summary table of all findings

SCOPE: ghost/core/core/server/
FOCUS: [specific subdirectory or service]

Report findings in this format:
| # | File:Line | Vulnerability | Severity | User Input Path | Fix |
```

---

## Running the Full Audit

To run all phases systematically:

```
Phase 1: SQL Injection           → Focus on raw query files
Phase 2: XSS                     → Focus on renderers and templates
Phase 3: Auth & Sessions          → Focus on auth service
Phase 4: SSRF                    → Focus on webhook and oembed
Phase 5: IDOR                    → Focus on API endpoints
Phase 6: File Upload             → Focus on upload middleware
Phase 7: Security Headers        → Focus on web middleware
Phase 8: Dependencies            → Run yarn audit
Phase 9: Information Disclosure  → Focus on error handlers
Phase 10: Business Logic         → Focus on membership and email
```

Each phase can be run independently. Start with Phase 1 (SQL Injection) and Phase 3 (Auth) as these typically have the highest impact.
