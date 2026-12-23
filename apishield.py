#!/usr/bin/env python3
"""
APIShield: tests a REST API against the OWASP API Security Top 10 (2023).

Author: Ali AlEnezi (@SiteQ8)
License: MIT
Version: 1.0.0
"""

import argparse
import json
import sys
import os
import re
import time
import datetime
import html
import concurrent.futures
from pathlib import Path
from urllib.parse import unquote, urlparse, urljoin

try:
    import requests
    from requests.adapters import HTTPAdapter
    from urllib3.util.retry import Retry
except ImportError:
    print("[ERROR] 'requests' library required: pip install requests")
    sys.exit(1)

VERSION = "1.0.0"
BANNER = r"""
    ___    ____  __________ __    _      __    __
   /   |  / __ \/  _/ ___// /_  (_)__  / /___/ /
  / /| | / /_/ // / \__ \/ __ \/ / _ \/ / __  /
 / ___ |/ ____// / ___/ / / / / /  __/ / /_/ /
/_/  |_/_/   /___//____/_/ /_/_/\___/_/\__,_/

  API security testing, v{ver}
  OWASP API Security Top 10 (2023)
  github.com/SiteQ8/APIShield
""".format(ver=VERSION)

# ─── Configuration ────────────────────────────────────────────────────
OUTPUT_DIR = Path("./apishield_reports")

class C:
    """Terminal colors."""
    R="\033[91m";G="\033[92m";Y="\033[93m";B="\033[94m"
    C="\033[96m";W="\033[97m";D="\033[90m";N="\033[0m";BOLD="\033[1m"

def log(msg, level="info"):
    tags = {"info":(C.C,"INFO"),"pass":(C.G,"PASS"),"fail":(C.R,"FAIL"),
            "warn":(C.Y,"WARN"),"data":(C.W,"DATA"),"vuln":(C.R,"VULN")}
    color, tag = tags.get(level, (C.W, "INFO"))
    print(f"  {color}[{tag}]{C.N} {msg}")

class Session:
    """HTTP session with retry logic."""
    def __init__(self, base_url, headers=None, timeout=10, verify=True, write=False):
        self.base = base_url.rstrip('/')
        self.write = write  # whether requests that can change data may be sent
        self.timeout = timeout
        self.verify = verify
        self.session = requests.Session()
        retry = Retry(total=2, backoff_factor=0.5, status_forcelist=[502,503,504])
        self.session.mount('http://', HTTPAdapter(max_retries=retry))
        self.session.mount('https://', HTTPAdapter(max_retries=retry))
        if headers:
            self.session.headers.update(headers)
        self.session.headers.setdefault("User-Agent", "APIShield/1.0")

    def request(self, method, path, **kwargs):
        url = urljoin(self.base + '/', path.lstrip('/'))
        kwargs.setdefault('timeout', self.timeout)
        kwargs.setdefault('verify', self.verify)
        try:
            return self.session.request(method, url, **kwargs)
        except Exception as e:
            return None

    def get(self, path, **kw): return self.request('GET', path, **kw)
    def post(self, path, **kw): return self.request('POST', path, **kw)
    def put(self, path, **kw): return self.request('PUT', path, **kw)
    def delete(self, path, **kw): return self.request('DELETE', path, **kw)
    def patch(self, path, **kw): return self.request('PATCH', path, **kw)
    def options(self, path, **kw): return self.request('OPTIONS', path, **kw)


def usual_text(session, path):
    """The answer to a path without a test string. A word it always holds says nothing about the test."""
    resp = session.get(path)
    return resp.text.lower() if resp is not None else ""

def new_signs(signs, text, sent, usual):
    """The signs in an answer that are not in the usual one and not in the test string itself."""
    text = unquote(html.unescape(text)).replace("\\/", "/").lower().replace(sent.lower(), "")
    return [s for s in signs if s in text and s not in usual]


# ═══════════════════════════════════════════════════════════════════════
# API1:2023 - Broken Object Level Authorization (BOLA)
# ═══════════════════════════════════════════════════════════════════════
class TestBOLA:
    """API1: Tests for IDOR / broken object-level authorization."""

    ID = "API1:2023"
    NAME = "Broken Object Level Authorization (BOLA)"
    SEVERITY = "CRITICAL"

    @staticmethod
    def run(session, endpoints):
        results = {"test": TestBOLA.ID, "name": TestBOLA.NAME, "severity": TestBOLA.SEVERITY, "findings": []}
        log(f"{TestBOLA.ID} {TestBOLA.NAME}", "info")

        id_patterns = [
            (r'/(\d+)(?:/|$)', 'numeric'),
            (r'/([a-f0-9]{24})(?:/|$)', 'mongodb_objectid'),
            (r'/([a-f0-9\-]{36})(?:/|$)', 'uuid'),
        ]

        for ep in endpoints:
            path = ep.get('path', '')
            for pattern, id_type in id_patterns:
                match = re.search(pattern, path)
                if match:
                    original_id = match.group(1)
                    # Try incrementing numeric IDs
                    if id_type == 'numeric':
                        test_ids = [str(int(original_id) + i) for i in [1, -1, 100, 999]]
                    elif id_type == 'uuid':
                        test_ids = ['00000000-0000-0000-0000-000000000001']
                    else:
                        test_ids = ['000000000000000000000001']

                    for test_id in test_ids:
                        test_path = path[:match.start(1)] + test_id + path[match.end(1):]
                        resp = session.get(test_path)
                        if resp is not None and resp.status_code == 200:
                            results["findings"].append({
                                "endpoint": test_path,
                                "original_id": original_id,
                                "test_id": test_id,
                                "status": resp.status_code,
                                "risk": "Another object answers under a different ID",
                                "remediation": "Implement object-level authorization checks on every request"
                            })
                            log(f"BOLA: {test_path} returned 200 with different ID", "vuln")
                        elif resp is not None and resp.status_code == 403:
                            log(f"BOLA: {test_path} properly returned 403", "pass")

        if not results["findings"]:
            log("No BOLA vulnerabilities detected in tested endpoints", "pass")
        return results


# ═══════════════════════════════════════════════════════════════════════
# API2:2023 - Broken Authentication
# ═══════════════════════════════════════════════════════════════════════
class TestBrokenAuth:
    """API2: Tests authentication mechanism weaknesses."""

    ID = "API2:2023"
    NAME = "Broken Authentication"
    SEVERITY = "CRITICAL"

    @staticmethod
    def run(session, endpoints):
        results = {"test": TestBrokenAuth.ID, "name": TestBrokenAuth.NAME, "severity": TestBrokenAuth.SEVERITY, "findings": []}
        log(f"{TestBrokenAuth.ID} {TestBrokenAuth.NAME}", "info")

        auth_endpoints = ['/login', '/auth', '/token', '/oauth/token', '/api/login',
                          '/api/auth', '/signin', '/api/signin', '/auth/login', '/v1/auth']

        for ep in auth_endpoints:
            # Test without auth
            resp = session.get(ep)
            if resp is not None and resp.status_code not in [404, 405]:
                log(f"Auth endpoint found: {ep} ({resp.status_code})", "data")

            # Test weak credentials
            weak_creds = [
                {"username": "admin", "password": "admin"},
                {"username": "admin", "password": "password"},
                {"username": "admin", "password": "123456"},
                {"username": "test", "password": "test"},
                {"username": "api", "password": "api"},
            ]

            for cred in weak_creds:
                resp = session.post(ep, json=cred)
                if resp is not None and resp.status_code == 200:
                    try:
                        body = resp.json()
                        if any(k in body for k in ['token', 'access_token', 'jwt', 'session', 'key']):
                            results["findings"].append({
                                "endpoint": ep,
                                "credentials": f"{cred['username']}:{cred['password']}",
                                "risk": "A weak login is accepted and returns a token",
                                "remediation": "Enforce strong password policies, implement rate limiting"
                            })
                            log(f"Weak creds accepted at {ep}: {cred['username']}:{cred['password']}", "vuln")
                    except Exception:
                        pass

        # Check for missing auth on protected endpoints
        for ep in endpoints:
            path = ep.get('path', '')
            if any(s in path.lower() for s in ['/admin', '/users', '/settings', '/config', '/private']):
                headers_backup = dict(session.session.headers)
                session.session.headers.pop('Authorization', None)
                session.session.headers.pop('X-API-Key', None)
                resp = session.get(path)
                session.session.headers.update(headers_backup)
                if resp is not None and resp.status_code == 200:
                    results["findings"].append({
                        "endpoint": path,
                        "risk": "Protected endpoint accessible without authentication",
                        "remediation": "Require authentication for all sensitive endpoints"
                    })
                    log(f"No auth required: {path}", "vuln")

        if not results["findings"]:
            log("No broken authentication issues detected", "pass")
        return results


# ═══════════════════════════════════════════════════════════════════════
# API3:2023 - Broken Object Property Level Authorization
# ═══════════════════════════════════════════════════════════════════════
class TestBOPLA:
    """API3: Looks for fields in the answers that should stay on the server."""

    ID = "API3:2023"
    NAME = "Broken Object Property Level Authorization"
    SEVERITY = "HIGH"

    @staticmethod
    def run(session, endpoints):
        results = {"test": TestBOPLA.ID, "name": TestBOPLA.NAME, "severity": TestBOPLA.SEVERITY, "findings": []}
        log(f"{TestBOPLA.ID} {TestBOPLA.NAME}", "info")

        sensitive_fields = ['password', 'secret', 'token', 'api_key', 'apikey', 'credit_card',
                            'ssn', 'private_key', 'admin', 'role', 'is_admin', 'permissions',
                            'salary', 'bank_account', 'internal_id', 'debug', 'hash', 'salt']

        for ep in endpoints:
            path = ep.get('path', '')
            resp = session.get(path)
            if resp is not None and resp.status_code == 200:
                try:
                    body = resp.json()
                    body_str = json.dumps(body).lower()
                    exposed = [f for f in sensitive_fields if f in body_str]
                    if exposed:
                        results["findings"].append({
                            "endpoint": path,
                            "exposed_fields": exposed,
                            "risk": "Sensitive data fields in API response",
                            "remediation": "Filter response fields, implement view-level permissions"
                        })
                        log(f"Sensitive fields exposed at {path}: {', '.join(exposed)}", "vuln")
                except Exception:
                    pass

        if not results["findings"]:
            log("No property-level authorization issues detected", "pass")
        return results


# ═══════════════════════════════════════════════════════════════════════
# API4:2023 - Unrestricted Resource Consumption
# ═══════════════════════════════════════════════════════════════════════
class TestResourceConsumption:
    """API4: Tests rate limiting and resource exhaustion."""

    ID = "API4:2023"
    NAME = "Unrestricted Resource Consumption"
    SEVERITY = "HIGH"

    @staticmethod
    def run(session, endpoints):
        results = {"test": TestResourceConsumption.ID, "name": TestResourceConsumption.NAME,
                    "severity": TestResourceConsumption.SEVERITY, "findings": []}
        log(f"{TestResourceConsumption.ID} {TestResourceConsumption.NAME}", "info")

        test_endpoints = endpoints[:5] if endpoints else [{'path': '/'}]

        for ep in test_endpoints:
            path = ep.get('path', '/')

            # Rate limiting test: send 20 rapid requests
            responses = []
            for i in range(20):
                resp = session.get(path)
                if resp is not None:
                    responses.append(resp.status_code)
                time.sleep(0.05)

            rate_limited = any(s in [429, 503] for s in responses)
            rate_headers = False

            # Check for rate limit headers
            resp = session.get(path)
            if resp is not None:
                rl_headers = ['X-RateLimit-Limit', 'X-RateLimit-Remaining', 'RateLimit-Limit',
                               'RateLimit-Remaining', 'X-Rate-Limit', 'Retry-After']
                found = [h for h in rl_headers if h.lower() in [k.lower() for k in resp.headers]]
                rate_headers = bool(found)

            if not rate_limited and not rate_headers:
                results["findings"].append({
                    "endpoint": path,
                    "requests_sent": 20,
                    "rate_limited": False,
                    "rate_headers": False,
                    "risk": "No rate limit seen, so guessing and flooding are possible",
                    "remediation": "Implement rate limiting, add X-RateLimit headers, use API gateway"
                })
                log(f"No rate limiting on {path} (20 requests, no 429)", "vuln")
            else:
                log(f"Rate limiting present on {path}", "pass")

            # Large payload test. An API that takes it may store it.
            large_payload = {"data": "A" * 100000}
            resp = session.post(path, json=large_payload) if session.write else None
            if resp is not None and resp.status_code in [200, 201]:
                results["findings"].append({
                    "endpoint": path,
                    "risk": "A 100 KB body is accepted, so there may be no size limit",
                    "remediation": "Set maximum request body size, validate input length"
                })
                log(f"Large payload accepted at {path}", "warn")

            # Pagination abuse
            resp = session.get(path, params={"limit": 999999, "page_size": 999999, "per_page": 999999})
            if resp is not None and resp.status_code == 200:
                try:
                    body = resp.json()
                    if isinstance(body, list) and len(body) > 100:
                        results["findings"].append({
                            "endpoint": path,
                            "risk": "A very large page size is accepted and returns too many records",
                            "remediation": "Enforce maximum page size server-side"
                        })
                        log(f"Pagination bypass at {path}: {len(body)} records", "vuln")
                except Exception:
                    pass

        if not results["findings"]:
            log("Rate limiting and resource controls appear adequate", "pass")
        return results


# ═══════════════════════════════════════════════════════════════════════
# API5:2023 - Broken Function Level Authorization
# ═══════════════════════════════════════════════════════════════════════
class TestBFLA:
    """API5: Tests for horizontal/vertical privilege escalation."""

    ID = "API5:2023"
    NAME = "Broken Function Level Authorization"
    SEVERITY = "CRITICAL"

    @staticmethod
    def run(session, endpoints):
        results = {"test": TestBFLA.ID, "name": TestBFLA.NAME, "severity": TestBFLA.SEVERITY, "findings": []}
        log(f"{TestBFLA.ID} {TestBFLA.NAME}", "info")

        admin_paths = ['/admin', '/api/admin', '/api/v1/admin', '/admin/users', '/admin/config',
                       '/api/admin/settings', '/management', '/internal', '/debug', '/actuator',
                       '/actuator/health', '/actuator/env', '/swagger-ui.html', '/api-docs',
                       '/graphql', '/.env', '/config', '/api/config', '/metrics', '/health',
                       '/status', '/info', '/api/internal', '/v1/admin', '/v2/admin']

        for path in admin_paths:
            for method in ['GET', 'POST', 'PUT', 'DELETE'] if session.write else ['GET']:
                resp = session.request(method, path)
                if resp is not None and resp.status_code == 200:
                    results["findings"].append({
                        "endpoint": path,
                        "method": method,
                        "status": 200,
                        "risk": f"Administrative endpoint accessible via {method}",
                        "remediation": "Restrict admin functions to authorized roles only"
                    })
                    log(f"Admin endpoint accessible: {method} {path}", "vuln")
                    break
                elif resp is not None and resp.status_code == 403:
                    log(f"Properly restricted: {method} {path}", "pass")
                    break

        # HTTP method tampering
        for ep in endpoints[:5]:
            path = ep.get('path', '')
            original_method = ep.get('method', 'GET')
            if original_method == 'GET' and not session.write:
                continue
            test_methods = ['DELETE', 'PUT', 'PATCH'] if original_method == 'GET' else ['GET']
            for method in test_methods:
                resp = session.request(method, path)
                if resp is not None and resp.status_code in [200, 201, 204]:
                    results["findings"].append({
                        "endpoint": path,
                        "original_method": original_method,
                        "test_method": method,
                        "risk": f"Unexpected {method} method allowed on {original_method} endpoint",
                        "remediation": "Restrict HTTP methods per endpoint"
                    })
                    log(f"Method tampering: {method} {path} returned {resp.status_code}", "warn")

        if not results["findings"]:
            log("No function-level authorization issues detected", "pass")
        return results


# ═══════════════════════════════════════════════════════════════════════
# API6:2023 - Unrestricted Access to Sensitive Business Flows
# ═══════════════════════════════════════════════════════════════════════
class TestSensitiveFlows:
    """API6: Tests for abuse of business logic flows."""

    ID = "API6:2023"
    NAME = "Unrestricted Access to Sensitive Business Flows"
    SEVERITY = "MEDIUM"

    @staticmethod
    def run(session, endpoints):
        results = {"test": TestSensitiveFlows.ID, "name": TestSensitiveFlows.NAME,
                    "severity": TestSensitiveFlows.SEVERITY, "findings": []}
        log(f"{TestSensitiveFlows.ID} {TestSensitiveFlows.NAME}", "info")

        sensitive_patterns = ['purchase', 'checkout', 'transfer', 'payment', 'order',
                              'register', 'signup', 'reset', 'forgot', 'verify', 'otp',
                              'coupon', 'discount', 'redeem', 'vote', 'comment', 'review']

        for ep in endpoints:
            path = ep.get('path', '').lower()
            if any(p in path for p in sensitive_patterns):
                # Check if CAPTCHA or anti-automation is required
                resp = session.get(path)
                if resp is not None:
                    body_str = resp.text.lower()
                    has_captcha = any(c in body_str for c in ['captcha', 'recaptcha', 'hcaptcha', 'turnstile'])
                    has_csrf = any(h.lower() in [k.lower() for k in resp.headers]
                                  for h in ['X-CSRF-Token', 'X-XSRF-Token'])

                    if not has_captcha and not has_csrf:
                        matched = [p for p in sensitive_patterns if p in path]
                        results["findings"].append({
                            "endpoint": path,
                            "matched_patterns": matched,
                            "captcha": has_captcha,
                            "csrf": has_csrf,
                            "risk": "Sensitive flow without anti-automation controls",
                            "remediation": "Add CAPTCHA, rate limiting, or step-up auth for sensitive operations"
                        })
                        log(f"Sensitive flow unprotected: {path} (no CAPTCHA/CSRF)", "warn")

        if not results["findings"]:
            log("No unprotected sensitive business flows detected", "pass")
        return results


# ═══════════════════════════════════════════════════════════════════════
# API7:2023 - Server Side Request Forgery (SSRF)
# ═══════════════════════════════════════════════════════════════════════
class TestSSRF:
    """API7: Tests for SSRF vulnerabilities."""

    ID = "API7:2023"
    NAME = "Server Side Request Forgery (SSRF)"
    SEVERITY = "HIGH"

    @staticmethod
    def run(session, endpoints):
        results = {"test": TestSSRF.ID, "name": TestSSRF.NAME, "severity": TestSSRF.SEVERITY, "findings": []}
        log(f"{TestSSRF.ID} {TestSSRF.NAME}", "info")

        ssrf_params = ['url', 'uri', 'link', 'href', 'src', 'source', 'redirect', 'redirect_url',
                       'callback', 'webhook', 'proxy', 'target', 'dest', 'destination', 'fetch',
                       'load', 'image', 'img', 'file', 'path', 'page', 'feed', 'host', 'site']

        internal_targets = ['http://127.0.0.1', 'http://localhost', 'http://0.0.0.0']

        # Signs of an internal page
        indicators = ['ami-id', 'instance-id', 'local-ipv4', 'metadata', 'root', 'localhost', '127.0.0.1']

        for ep in endpoints:
            path = ep.get('path', '')
            usual = usual_text(session, path)
            for param in ssrf_params:
                for target in internal_targets:
                    resp = session.get(path, params={param: target})
                    if resp is not None and resp.status_code == 200:
                        if new_signs(indicators, resp.text[:500], target, usual):
                            results["findings"].append({
                                "endpoint": path,
                                "parameter": param,
                                "payload": target,
                                "risk": "Possible SSRF: an internal address answers through a URL parameter",
                                "remediation": "Validate and whitelist URLs, block internal IP ranges, disable redirects"
                            })
                            log(f"SSRF: {path}?{param}={target} returned internal data", "vuln")

        if not results["findings"]:
            log("No SSRF vulnerabilities detected", "pass")
        return results


# ═══════════════════════════════════════════════════════════════════════
# API8:2023 - Security Misconfiguration
# ═══════════════════════════════════════════════════════════════════════
class TestMisconfig:
    """API8: Tests for security misconfiguration."""

    ID = "API8:2023"
    NAME = "Security Misconfiguration"
    SEVERITY = "MEDIUM"

    @staticmethod
    def run(session, endpoints):
        results = {"test": TestMisconfig.ID, "name": TestMisconfig.NAME,
                    "severity": TestMisconfig.SEVERITY, "findings": []}
        log(f"{TestMisconfig.ID} {TestMisconfig.NAME}", "info")

        base_resp = session.get('/')
        if base_resp is None:
            log("Could not reach target", "fail")
            return results

        # CORS misconfiguration
        resp = session.get('/', headers={'Origin': 'https://example.com'})
        if resp is not None:
            acao = resp.headers.get('Access-Control-Allow-Origin', '')
            if acao == '*' or acao == 'https://example.com':
                results["findings"].append({
                    "check": "CORS",
                    "value": acao,
                    "risk": "CORS accepts any origin",
                    "remediation": "Whitelist specific trusted origins, avoid wildcard with credentials"
                })
                log(f"CORS misconfiguration: Access-Control-Allow-Origin: {acao}", "vuln")
            else:
                log("CORS properly configured", "pass")

        # Security headers
        security_headers = {
            'Strict-Transport-Security': 'Missing HSTS header',
            'X-Content-Type-Options': 'Missing X-Content-Type-Options',
            'X-Frame-Options': 'Missing clickjacking protection',
            'Content-Security-Policy': 'Missing CSP header',
            'X-XSS-Protection': 'Missing XSS protection header',
            'Cache-Control': 'Missing cache control for API responses',
        }

        for header, risk in security_headers.items():
            if header.lower() not in [h.lower() for h in base_resp.headers]:
                results["findings"].append({
                    "check": "Security Header",
                    "header": header,
                    "risk": risk,
                    "remediation": f"Add {header} header to all API responses"
                })
                log(f"Missing header: {header}", "warn")

        # Server information disclosure
        server = base_resp.headers.get('Server', '')
        powered = base_resp.headers.get('X-Powered-By', '')
        if server:
            results["findings"].append({
                "check": "Information Disclosure",
                "header": "Server",
                "value": server,
                "risk": "Server version disclosed in headers",
                "remediation": "Remove or obfuscate Server header"
            })
            log(f"Server disclosed: {server}", "warn")
        if powered:
            results["findings"].append({
                "check": "Information Disclosure",
                "header": "X-Powered-By",
                "value": powered,
                "risk": "Technology stack disclosed via X-Powered-By",
                "remediation": "Remove X-Powered-By header"
            })
            log(f"X-Powered-By disclosed: {powered}", "warn")

        # Verbose errors
        error_paths = ['/api/undefined', '/api/../../etc/passwd', '/api/' + 'A' * 5000]
        for ep in error_paths:
            resp = session.get(ep)
            if resp is not None and resp.status_code >= 400:
                body = resp.text.lower()
                if any(ind in body for ind in ['stack trace', 'traceback', 'exception',
                                                 'at line', 'sql', 'syntax error', 'debug']):
                    results["findings"].append({
                        "check": "Verbose Errors",
                        "endpoint": ep[:80],
                        "risk": "Detailed error messages expose internal information",
                        "remediation": "Return generic error messages, log details server-side"
                    })
                    log(f"Verbose error response at {ep[:60]}", "vuln")

        # HTTP methods
        resp = session.options('/')
        if resp is not None and 'Allow' in resp.headers:
            allowed = resp.headers['Allow']
            dangerous = [m for m in ['TRACE', 'TRACK', 'DEBUG'] if m in allowed.upper()]
            if dangerous:
                results["findings"].append({
                    "check": "Dangerous Methods",
                    "methods": dangerous,
                    "risk": f"Dangerous HTTP methods enabled: {', '.join(dangerous)}",
                    "remediation": "Disable TRACE, TRACK, and DEBUG methods"
                })
                log(f"Dangerous methods: {', '.join(dangerous)}", "vuln")

        if not results["findings"]:
            log("No security misconfigurations detected", "pass")
        return results


# ═══════════════════════════════════════════════════════════════════════
# API9:2023 - Improper Inventory Management
# ═══════════════════════════════════════════════════════════════════════
class TestInventory:
    """API9: Tests for exposed old/debug/undocumented endpoints."""

    ID = "API9:2023"
    NAME = "Improper Inventory Management"
    SEVERITY = "MEDIUM"

    @staticmethod
    def run(session, endpoints):
        results = {"test": TestInventory.ID, "name": TestInventory.NAME,
                    "severity": TestInventory.SEVERITY, "findings": []}
        log(f"{TestInventory.ID} {TestInventory.NAME}", "info")

        discovery_paths = [
            '/swagger.json', '/swagger.yaml', '/openapi.json', '/openapi.yaml',
            '/api-docs', '/api/docs', '/docs', '/swagger-ui.html', '/swagger-ui/',
            '/redoc', '/api/swagger', '/v1/swagger.json', '/v2/swagger.json',
            '/.well-known/openapi.yaml', '/graphql', '/graphiql', '/playground',
            '/api/v1', '/api/v2', '/api/v3', '/api/beta', '/api/staging',
            '/api/test', '/api/dev', '/api/debug', '/api/internal',
            '/healthz', '/readyz', '/livez', '/health', '/status', '/info',
            '/metrics', '/prometheus', '/actuator', '/actuator/health',
            '/actuator/env', '/actuator/beans', '/actuator/mappings',
            '/debug/pprof', '/debug/vars', '/_debug', '/trace',
            '/.git/config', '/.env', '/robots.txt', '/sitemap.xml',
            '/wp-admin', '/admin', '/phpinfo.php', '/server-status',
        ]

        found = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
            future_map = {executor.submit(session.get, p): p for p in discovery_paths}
            for future in concurrent.futures.as_completed(future_map):
                path = future_map[future]
                try:
                    resp = future.result()
                    if resp is not None and resp.status_code == 200:
                        found.append(path)
                        category = 'documentation' if any(s in path for s in ['swagger', 'openapi', 'docs', 'redoc', 'graphql']) else \
                                   'debug' if any(s in path for s in ['debug', 'actuator', 'pprof', 'phpinfo']) else \
                                   'versioning' if any(s in path for s in ['/v1', '/v2', '/v3', '/beta', '/staging', '/test', '/dev']) else \
                                   'sensitive' if any(s in path for s in ['.git', '.env', 'admin', 'wp-admin']) else 'info'

                        risk_level = 'high' if category in ['debug', 'sensitive'] else 'medium'
                        results["findings"].append({
                            "endpoint": path,
                            "category": category,
                            "risk_level": risk_level,
                            "risk": f"Exposed {category} endpoint accessible",
                            "remediation": "Restrict access to documentation/debug endpoints in production"
                        })
                        log(f"Exposed: {path} [{category}]", "vuln" if risk_level == 'high' else "warn")
                except Exception:
                    pass

        if not results["findings"]:
            log("No exposed inventory/debug endpoints detected", "pass")
        else:
            log(f"Found {len(found)} exposed endpoints", "data")
        return results


# ═══════════════════════════════════════════════════════════════════════
# API10:2023 - Unsafe Consumption of APIs
# ═══════════════════════════════════════════════════════════════════════
class TestUnsafeConsumption:
    """API10: Tests for injection via API inputs."""

    ID = "API10:2023"
    NAME = "Unsafe Consumption of APIs"
    SEVERITY = "HIGH"

    @staticmethod
    def run(session, endpoints):
        results = {"test": TestUnsafeConsumption.ID, "name": TestUnsafeConsumption.NAME,
                    "severity": TestUnsafeConsumption.SEVERITY, "findings": []}
        log(f"{TestUnsafeConsumption.ID} {TestUnsafeConsumption.NAME}", "info")

        # No SQL string writes or deletes, and none holds an OR: inside a DELETE it would match every row
        injection_payloads = {
            "sql": ["' UNION SELECT NULL--", "1' AND '1'='1"],
            "nosql": ['{"$gt":""}', '{"$ne":""}'],
            "xss": ['<script>alert(1)</script>', '"><img src=x onerror=alert(1)>'],
            "ssti": ['{{7*7}}', '${7*7}'],
            "command": ['; ls', '| id'],
            "path": ['../../../etc/passwd', '..\\..\\..\\windows\\system32\\config\\sam'],
        }
        indicators = {
            "sql": ['sql', 'syntax', 'mysql', 'postgresql', 'sqlite', 'oracle', 'mssql'],
            "ssti": ['49'],  # 7*7
            "command": ['uid=', 'root:', '/bin/'],
            "path": ['root:', '[boot loader]', 'passwd'],
            "nosql": ['mongoerror', 'bson'],
        }

        for ep in endpoints[:5]:
            path = ep.get('path', '')
            usual = usual_text(session, path)

            # Test via query parameters
            for category, payloads in injection_payloads.items():
                for payload in payloads:
                    resp = session.get(path, params={"id": payload, "search": payload, "q": payload})
                    if resp is None:
                        continue
                    if category == "xss":
                        # a page that encodes the tag only shows it, and a browser does not run what is in JSON
                        page = "html" in resp.headers.get("Content-Type", "text/html").lower()
                        found = page and payload in resp.text
                    else:
                        found = new_signs(indicators[category], resp.text, payload, usual)
                    if found:
                        results["findings"].append({
                            "endpoint": path,
                            "injection_type": category.upper(),
                            "payload": payload[:50],
                            "risk": f"Possible {category.upper()} injection: a sign of it is in the answer",
                            "remediation": f"Validate and sanitize all input, use parameterized queries"
                        })
                        log(f"{category.upper()} injection: {path} with {payload[:30]}", "vuln")

            # Test via JSON body. What a path does with a POST is not known, so only when asked to.
            for category, payloads in injection_payloads.items() if session.write else []:
                resp = session.post(path, json={"input": payloads[0], "search": payloads[0]})
                if resp is not None and resp.status_code in [200, 201, 500]:
                    body = resp.text.lower()
                    for ind in ['error', 'exception', 'syntax', 'sql', 'stack']:
                        if ind in body and resp.status_code == 500:
                            results["findings"].append({
                                "endpoint": path,
                                "injection_type": category.upper(),
                                "via": "JSON body",
                                "risk": f"The {category} test string causes a server error, so injection is possible",
                                "remediation": "Input validation, WAF, parameterized queries"
                            })
                            log(f"{category.upper()} error at {path} via JSON body", "warn")
                            break

        if not results["findings"]:
            log("No injection vulnerabilities detected", "pass")
        return results


# ═══════════════════════════════════════════════════════════════════════
# REPORTING
# ═══════════════════════════════════════════════════════════════════════
REPORT_CSS = """
:root{--paper:#eef2f5;--card:#ffffff;--ink:#11202c;--soft:#43535f;--line:#cbd6dd;--teal:#0b4a57;--on:#ffffff;--critical:#a8241b;--high:#8a4b08;--medium:#6b5310}
*{box-sizing:border-box}
html,body{overflow-x:clip}
body{margin:0;background:var(--paper);color:var(--ink);font:16px/1.6 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
h1,h2,h3,p,ul,dl,dd{margin:0}
ul{padding:0;list-style:none}
.wrap{max-width:960px;margin:0 auto;padding:0 24px}
header{background:var(--teal);color:var(--on);padding:36px 0}
h1{font-size:30px;line-height:1.3;font-weight:600}
header p{margin-top:8px;overflow-wrap:anywhere}
.sum{display:flex;flex-wrap:wrap;gap:16px 56px;padding:28px 0;border-bottom:1px solid var(--line)}
.sum dt{font-size:15px;color:var(--soft)}
.sum dd{font-size:30px;line-height:1.3;font-weight:600;font-variant-numeric:tabular-nums}
section{padding:28px 0;border-bottom:1px solid var(--line)}
h2{font-size:20px;line-height:1.4;font-weight:600}
.state{margin-top:4px;color:var(--soft)}
.critical{color:var(--critical)}.high{color:var(--high)}.medium{color:var(--medium)}
li{margin-top:16px;padding:20px;background:var(--card);border:1px solid var(--line)}
h3{font-size:16px;font-weight:600}
li p{margin-top:4px}
li dl{display:grid;gap:4px;margin-top:12px;font-size:15px}
li dl div{display:grid;grid-template-columns:140px minmax(0,1fr);gap:16px}
li dt{color:var(--soft)}
li dd{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:14px;overflow-wrap:anywhere}
footer{padding:28px 0 48px;color:var(--soft);font-size:15px}
footer a{color:var(--teal)}
@media (max-width:560px){li dl div{grid-template-columns:minmax(0,1fr);gap:0}}
@media print{li{break-inside:avoid}}
"""

class Reporter:
    """Generate JSON and HTML reports."""

    @staticmethod
    def page(data, total, score):
        """The HTML report. Whatever came back from the API is escaped before it goes in."""
        def e(v):
            return html.escape(", ".join(map(str, v)) if isinstance(v, (list, tuple)) else str(v))
        blocks = ""
        for test in data.get("tests", []):
            found = test.get("findings", [])
            items = ""
            for f in found:
                rest = "".join(f"<div><dt>{e(k.replace('_', ' '))}</dt><dd>{e(v)}</dd></div>"
                               for k, v in f.items() if k not in ("risk", "remediation"))
                items += f"<li><h3>{e(f.get('risk', ''))}</h3><p>Fix: {e(f.get('remediation', ''))}</p><dl>{rest}</dl></li>"
            sev = test.get("severity", "")
            state = f'<span class="{e(sev.lower())}">{e(sev.title())}</span>, {len(found)} finding{"" if len(found) == 1 else "s"}' if found else "Nothing found"
            blocks += f"<section><h2>{e(test['test'])} {e(test['name'])}</h2><p class=\"state\">{state}</p>{f'<ul>{items}</ul>' if items else ''}</section>\n"
        when = str(data.get("timestamp", ""))[:16].replace("T", " ")
        how = "Requests that can change data were sent too." if data.get("write") else "Only reading requests were sent on the paths, so what they accept in a POST, PUT, PATCH or DELETE is not in this report."
        return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>APIShield report, {e(data.get('target', ''))}</title><style>{REPORT_CSS}</style></head>
<body>
<header><div class="wrap"><h1>API security report</h1><p>{e(data.get('target', ''))}, {e(when)}</p></div></header>
<main class="wrap">
<dl class="sum"><div><dt>Score</dt><dd>{score}%</dd></div><div><dt>Findings</dt><dd>{total}</dd></div><div><dt>Tests run</dt><dd>{len(data.get('tests', []))}</dd></div></dl>
{blocks}</main>
<footer class="wrap"><p>{how}</p><p>The score is 100 less 5 for each finding. Check every finding by hand before you act on it.</p><p>APIShield {VERSION}, <a href="https://github.com/SiteQ8/APIShield">github.com/SiteQ8/APIShield</a></p></footer>
</body></html>"""

    @staticmethod
    def save(data, target):
        OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
        ts = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
        safe = re.sub(r'[^\w\-.]', '_', target)

        jpath = OUTPUT_DIR / f"apishield-{safe}-{ts}.json"
        with open(jpath, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2, default=str)
        log(f"JSON report: {jpath}", "pass")

        total_vulns = sum(len(t.get("findings", [])) for t in data.get("tests", []))
        score = max(0, 100 - (total_vulns * 5))
        hpath = OUTPUT_DIR / f"apishield-{safe}-{ts}.html"
        with open(hpath, 'w', encoding='utf-8') as f:
            f.write(Reporter.page(data, total_vulns, score))
        log(f"HTML report: {hpath}", "pass")
        return total_vulns, score


# ═══════════════════════════════════════════════════════════════════════
# MAIN
# ═══════════════════════════════════════════════════════════════════════
def main():
    parser = argparse.ArgumentParser(
        description="APIShield: tests a REST API against the OWASP API Security Top 10 (2023)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Tests:
  API1   Broken Object Level Authorization (BOLA/IDOR)
  API2   Broken Authentication
  API3   Broken Object Property Level Authorization
  API4   Unrestricted Resource Consumption (Rate Limiting)
  API5   Broken Function Level Authorization (Privilege Escalation)
  API6   Unrestricted Access to Sensitive Business Flows
  API7   Server Side Request Forgery (SSRF)
  API8   Security Misconfiguration (CORS, Headers, Errors)
  API9   Improper Inventory Management (Exposed Endpoints)
  API10  Unsafe Consumption of APIs (Injection)

Examples:
  apishield.py -u https://api.example.com
  apishield.py -u https://api.example.com -e /users,/orders
  apishield.py -u https://api.example.com -H "Authorization: Bearer TOKEN"
  apishield.py -u https://api.example.com --tests API1,API4,API8
  apishield.py -u https://test-copy.example.com -e /orders --write
        """
    )
    parser.add_argument("-u", "--url", required=True, help="Base URL of the API")
    parser.add_argument("-e", "--endpoints", help="Comma-separated endpoint paths to test")
    parser.add_argument("-H", "--header", action="append", help="Custom header (e.g., 'Authorization: Bearer token')")
    parser.add_argument("--tests", help="Specific tests to run (e.g., API1,API4,API8)")
    parser.add_argument("--write", action="store_true",
                        help="Also send requests that can change data: POST, PUT, PATCH and DELETE on your paths. "
                             "An API that accepts them can lose data, so keep this for a test copy")
    parser.add_argument("--timeout", type=int, default=10, help="Request timeout (default: 10s)")
    parser.add_argument("--no-verify", action="store_true", help="Skip TLS verification")
    parser.add_argument("--version", action="version", version=f"APIShield v{VERSION}")

    args = parser.parse_args()
    print(BANNER)

    # Parse headers
    headers = {}
    if args.header:
        for h in args.header:
            key, _, val = h.partition(':')
            headers[key.strip()] = val.strip()

    # Parse endpoints
    endpoints = []
    if args.endpoints:
        for ep in args.endpoints.split(','):
            ep = ep.strip()
            if ep:
                endpoints.append({"path": ep, "method": "GET"})
    else:
        # Default discovery endpoints
        endpoints = [{"path": "/", "method": "GET"},
                     {"path": "/api", "method": "GET"},
                     {"path": "/api/v1", "method": "GET"},
                     {"path": "/users", "method": "GET"},
                     {"path": "/api/users", "method": "GET"}]

    session = Session(args.url, headers=headers, timeout=args.timeout, verify=not args.no_verify, write=args.write)

    # Verify connectivity
    resp = session.get('/')
    if resp is None:
        log(f"Cannot connect to {args.url}", "fail")
        sys.exit(1)
    log(f"Target: {args.url}, status {resp.status_code}", "pass")
    log("Sending POST, PUT, PATCH and DELETE as well. The API can lose data" if args.write
        else "Reading only. --write also sends POST, PUT, PATCH and DELETE, for a test copy", "warn" if args.write else "info")

    # Select tests
    ALL_TESTS = {
        'API1': TestBOLA, 'API2': TestBrokenAuth, 'API3': TestBOPLA,
        'API4': TestResourceConsumption, 'API5': TestBFLA, 'API6': TestSensitiveFlows,
        'API7': TestSSRF, 'API8': TestMisconfig, 'API9': TestInventory,
        'API10': TestUnsafeConsumption,
    }

    tests_to_run = ALL_TESTS
    if args.tests:
        selected = [t.strip().upper() for t in args.tests.split(',')]
        tests_to_run = {k: v for k, v in ALL_TESTS.items() if k in selected}

    # Execute
    all_results = {"target": args.url, "timestamp": datetime.datetime.now().isoformat(),
                   "version": VERSION, "write": args.write, "tests": []}

    for test_id, test_class in tests_to_run.items():
        print(f"\n{'='*60}")
        result = test_class.run(session, endpoints)
        all_results["tests"].append(result)

    # Report
    print(f"\n{'='*60}")
    total_vulns, score = Reporter.save(all_results, urlparse(args.url).netloc)

    # Summary
    print(f"\n{C.BOLD}{'='*60}{C.N}")
    print(f"  APIShield Scan Complete")
    print(f"{'='*60}")
    print(f"  Target:          {args.url}")
    print(f"  Tests Executed:  {len(all_results['tests'])}")
    print(f"  Vulnerabilities: {total_vulns}")
    score_color = C.G if score >= 80 else C.Y if score >= 60 else C.R
    print(f"  Security Score:  {score_color}{score}%{C.N}")
    print(f"  Reports:         {OUTPUT_DIR}/")
    print(f"{'='*60}\n")


if __name__ == "__main__":
    main()
