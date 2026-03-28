"""Intentionally vulnerable web application for security testing.

This server has deliberate vulnerabilities:
- Reflected XSS (no output encoding)
- SQL-like error messages (simulated)
- Missing security headers
- Exposed sensitive paths
- No CSRF protection
- Weak cookie settings
- Open redirect
- SSRF-like URL fetch endpoint
- Command injection (simulated)
- Path traversal
- Information disclosure
"""

SERVER_CODE = r'''
import json
import os
import sys
import base64
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs, unquote

CSS = """
*{margin:0;padding:0;box-sizing:border-box}
body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#f5f7fa;color:#1a1a2e;line-height:1.6}
.navbar{background:#1a1a2e;padding:0 2rem;display:flex;align-items:center;height:60px;box-shadow:0 2px 10px rgba(0,0,0,.15)}
.navbar .logo{color:#4fc3f7;font-weight:700;font-size:1.25rem;text-decoration:none;display:flex;align-items:center;gap:.5rem}
.navbar .logo span{background:linear-gradient(135deg,#4fc3f7,#0288d1);-webkit-background-clip:text;-webkit-text-fill-color:transparent}
.navbar nav{margin-left:auto;display:flex;gap:.25rem}
.navbar nav a{color:#a0aec0;text-decoration:none;padding:.5rem 1rem;border-radius:6px;font-size:.875rem;transition:all .2s}
.navbar nav a:hover{color:#fff;background:rgba(255,255,255,.08)}
.container{max-width:1100px;margin:0 auto;padding:2rem}
.hero{text-align:center;padding:4rem 2rem;background:linear-gradient(135deg,#1a1a2e 0%,#16213e 100%);color:#fff;margin-bottom:2rem}
.hero h1{font-size:2.5rem;margin-bottom:.75rem;font-weight:800}
.hero p{color:#a0aec0;font-size:1.1rem;max-width:600px;margin:0 auto}
.card{background:#fff;border-radius:12px;box-shadow:0 1px 3px rgba(0,0,0,.08);padding:1.75rem;margin-bottom:1.5rem;border:1px solid #e8ecf1}
.card h2{font-size:1.25rem;margin-bottom:1rem;color:#1a1a2e}
.card p{color:#4a5568;margin-bottom:.75rem}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(320px,1fr));gap:1.5rem}
.product-card{background:#fff;border-radius:12px;overflow:hidden;box-shadow:0 1px 3px rgba(0,0,0,.08);border:1px solid #e8ecf1;transition:transform .2s,box-shadow .2s}
.product-card:hover{transform:translateY(-2px);box-shadow:0 8px 24px rgba(0,0,0,.1)}
.product-img{height:200px;background:linear-gradient(135deg,#667eea,#764ba2);display:flex;align-items:center;justify-content:center;color:#fff;font-size:3rem}
.product-card .body{padding:1.25rem}
.product-card .body h3{margin-bottom:.5rem}
.product-card .body .price{color:#0288d1;font-weight:700;font-size:1.25rem}
.btn{display:inline-block;padding:.625rem 1.5rem;background:#0288d1;color:#fff;border:none;border-radius:8px;font-size:.875rem;font-weight:600;cursor:pointer;text-decoration:none;transition:background .2s}
.btn:hover{background:#0277bd}
.btn-outline{background:transparent;border:1.5px solid #0288d1;color:#0288d1}
.btn-outline:hover{background:#0288d1;color:#fff}
.btn-danger{background:#e53e3e}
.btn-danger:hover{background:#c53030}
input,textarea{width:100%;padding:.625rem .875rem;border:1.5px solid #e2e8f0;border-radius:8px;font-size:.9rem;margin-bottom:.75rem;transition:border-color .2s;font-family:inherit}
input:focus,textarea:focus{outline:none;border-color:#0288d1;box-shadow:0 0 0 3px rgba(2,136,209,.1)}
.search-bar{display:flex;gap:.5rem;max-width:600px;margin:0 auto 2rem}
.search-bar input{margin:0;flex:1}
.badge{display:inline-block;padding:.2rem .6rem;border-radius:20px;font-size:.75rem;font-weight:600}
.badge-admin{background:#fed7d7;color:#c53030}
.badge-user{background:#c6f6d5;color:#276749}
.alert{padding:1rem 1.25rem;border-radius:8px;margin-bottom:1rem;font-size:.9rem}
.alert-error{background:#fed7d7;color:#c53030;border:1px solid #feb2b2}
.alert-success{background:#c6f6d5;color:#276749;border:1px solid #9ae6b4}
.table{width:100%;border-collapse:collapse}
.table th,.table td{text-align:left;padding:.75rem 1rem;border-bottom:1px solid #e8ecf1}
.table th{background:#f7fafc;font-weight:600;font-size:.8rem;text-transform:uppercase;letter-spacing:.05em;color:#718096}
.table tr:hover td{background:#f7fafc}
.footer{text-align:center;padding:2rem;color:#a0aec0;font-size:.85rem;border-top:1px solid #e8ecf1;margin-top:3rem}
.stat-grid{display:grid;grid-template-columns:repeat(4,1fr);gap:1rem;margin-bottom:2rem}
.stat-card{background:#fff;padding:1.25rem;border-radius:10px;text-align:center;border:1px solid #e8ecf1}
.stat-card .number{font-size:2rem;font-weight:800;color:#0288d1}
.stat-card .label{font-size:.8rem;color:#718096;text-transform:uppercase;letter-spacing:.05em}
.sidebar-layout{display:grid;grid-template-columns:240px 1fr;gap:2rem}
.sidebar{background:#fff;border-radius:12px;padding:1.25rem;border:1px solid #e8ecf1;height:fit-content}
.sidebar a{display:block;padding:.5rem .75rem;color:#4a5568;text-decoration:none;border-radius:6px;margin-bottom:.25rem;font-size:.9rem}
.sidebar a:hover,.sidebar a.active{background:#ebf8ff;color:#0288d1}
.login-wrap{max-width:420px;margin:3rem auto}
.login-wrap .card{padding:2.5rem}
.avatar{width:40px;height:40px;border-radius:50%;background:#0288d1;color:#fff;display:flex;align-items:center;justify-content:center;font-weight:700;font-size:.9rem}
"""

NAVBAR = """
<div class="navbar">
  <a href="/" class="logo">
    <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="#4fc3f7" stroke-width="2"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
    <span>NovaMart</span>
  </a>
  <nav>
    <a href="/">Home</a>
    <a href="/product?id=1">Products</a>
    <a href="/search?q=">Search</a>
    <a href="/fetch?url=">Tools</a>
    <a href="/dashboard?role=user">Dashboard</a>
    <a href="/login">Sign In</a>
  </nav>
</div>
"""

FOOTER = """
<div class="footer">
  <p>&copy; 2026 NovaMart Inc. All rights reserved. | <a href="/robots.txt" style="color:#718096">Sitemap</a> | <a href="/server-status" style="color:#718096">Status</a></p>
</div>
"""

PRODUCTS = [
    {"id": 1, "name": "Wireless Headphones Pro", "price": "$129.99", "icon": "🎧", "color": "linear-gradient(135deg,#667eea,#764ba2)"},
    {"id": 2, "name": "Smart Watch Ultra", "price": "$349.00", "icon": "⌚", "color": "linear-gradient(135deg,#f093fb,#f5576c)"},
    {"id": 3, "name": "Portable Speaker Max", "price": "$79.99", "icon": "🔊", "color": "linear-gradient(135deg,#4facfe,#00f2fe)"},
    {"id": 4, "name": "USB-C Hub Adapter", "price": "$49.99", "icon": "🔌", "color": "linear-gradient(135deg,#43e97b,#38f9d7)"},
    {"id": 5, "name": "Mechanical Keyboard", "price": "$159.00", "icon": "⌨️", "color": "linear-gradient(135deg,#fa709a,#fee140)"},
    {"id": 6, "name": "4K Webcam Stream", "price": "$89.99", "icon": "📷", "color": "linear-gradient(135deg,#a18cd1,#fbc2eb)"},
]


def page(title, body, head_extra=""):
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title} - NovaMart</title>
<style>{CSS}</style>
{head_extra}
</head>
<body>
{NAVBAR}
{body}
{FOOTER}
</body>
</html>"""


class VulnHandler(BaseHTTPRequestHandler):
    """Deliberately vulnerable HTTP handler for security testing."""

    USERS = {"admin": "admin", "user": "password123"}
    sessions = {}

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        params = parse_qs(parsed.query)

        routes = {
            "/": self.index,
            "/search": self.search,
            "/login": self.login_page,
            "/admin": self.admin,
            "/dashboard": self.dashboard,
            "/api/users": self.api_users,
            "/api/config": self.api_config,
            "/redirect": self.open_redirect,
            "/fetch": self.fetch_url,
            "/ping": self.ping,
            "/download": self.download,
            "/robots.txt": self.robots,
            "/.env": self.dot_env,
            "/.git/config": self.git_config,
            "/server-status": self.server_status,
            "/phpinfo.php": self.phpinfo,
            "/product": self.product,
            "/debug": self.debug_endpoint,
            "/backup": self.backup_endpoint,
        }

        handler = routes.get(path, self.not_found)
        try:
            handler(params)
        except Exception as e:
            self.send_error_page(500, str(e))

    def do_POST(self):
        parsed = urlparse(self.path)
        content_length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(content_length).decode() if content_length else ""
        params = parse_qs(body)

        if parsed.path == "/login":
            self.login_submit(params)
        else:
            self.send_error_page(404, "Not Found")

    def send_html(self, code, body, extra_headers=None):
        self.send_response(code)
        # Deliberately missing security headers
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Server", "VulnApp/2.1 (Ubuntu)")
        self.send_header("X-Powered-By", "Python/3.14")
        # Weak cookie - missing HttpOnly, Secure, SameSite
        self.send_header("Set-Cookie", "session=abc123def456; Path=/")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body.encode())

    def send_json(self, code, data):
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Server", "VulnApp/2.1 (Ubuntu)")
        self.end_headers()
        self.wfile.write(json.dumps(data).encode())

    def send_error_page(self, code, message):
        self.send_html(code, page("Error", f"""
        <div class="container">
          <div class="card" style="text-align:center;padding:3rem">
            <h2 style="color:#e53e3e;font-size:3rem;margin-bottom:.5rem">{code}</h2>
            <p style="font-size:1.1rem;margin-bottom:1rem">{message}</p>
            <a href="/" class="btn">Go Home</a>
          </div>
        </div>"""))

    # --- Routes ---

    def index(self, params):
        product_cards = ""
        for p in PRODUCTS[:6]:
            product_cards += f"""
            <div class="product-card">
              <div class="product-img" style="background:{p['color']}">{p['icon']}</div>
              <div class="body">
                <h3>{p['name']}</h3>
                <p class="price">{p['price']}</p>
                <a href="/product?id={p['id']}" class="btn" style="margin-top:.75rem;display:inline-block">View Details</a>
              </div>
            </div>"""

        self.send_html(200, page("Home", f"""
        <div class="hero">
          <h1>Welcome to NovaMart</h1>
          <p>Your one-stop shop for premium electronics and gadgets. Free shipping on orders over $50.</p>
          <div style="margin-top:1.5rem;display:flex;gap:.75rem;justify-content:center">
            <a href="/product?id=1" class="btn" style="background:#fff;color:#1a1a2e">Shop Now</a>
            <a href="/search?q=" class="btn btn-outline" style="border-color:#fff;color:#fff">Search Products</a>
          </div>
        </div>
        <div class="container">
          <h2 style="margin-bottom:1.5rem;font-size:1.5rem">Featured Products</h2>
          <div class="grid">{product_cards}</div>
        </div>"""))

    def search(self, params):
        q = params.get("q", [""])[0]
        # VULN: Reflected XSS - no output encoding
        results = ""
        if q:
            for p in PRODUCTS:
                if q.lower() in p["name"].lower() or q in "electronics gadgets tech":
                    results += f"""
                    <div class="product-card">
                      <div class="product-img" style="background:{p['color']};height:150px">{p['icon']}</div>
                      <div class="body">
                        <h3>{p['name']}</h3>
                        <p class="price">{p['price']}</p>
                        <a href="/product?id={p['id']}" class="btn" style="margin-top:.5rem">View</a>
                      </div>
                    </div>"""

        self.send_html(200, page("Search", f"""
        <div class="container">
          <h2 style="margin-bottom:1.5rem">Search Products</h2>
          <form action="/search" class="search-bar">
            <input name="q" value="{q}" placeholder="Search for products...">
            <button class="btn" type="submit">Search</button>
          </form>
          <p style="color:#718096;margin-bottom:1.5rem">Showing results for: <strong>{q}</strong></p>
          <div class="grid">{results if results else '<p style="color:#a0aec0;text-align:center;grid-column:1/-1;padding:3rem">No products found for "' + q + '"</p>'}</div>
        </div>"""))

    def product(self, params):
        product_id = params.get("id", ["1"])[0]
        # VULN: SQL error disclosure (simulated)
        if "'" in product_id or "OR" in product_id.upper():
            self.send_html(500, page("Error", f"""
            <div class="container">
              <div class="card" style="border-left:4px solid #e53e3e">
                <h2 style="color:#e53e3e">Internal Server Error</h2>
                <div style="background:#2d3748;color:#e2e8f0;padding:1rem;border-radius:8px;margin-top:1rem;font-family:monospace;font-size:.85rem;overflow-x:auto">
                  <p style="color:#fc8181">mysql_fetch_array(): You have an error in your SQL syntax near '{product_id}' at line 1</p>
                  <p style="margin-top:.5rem;color:#a0aec0">Query: SELECT * FROM products WHERE id = '{product_id}'</p>
                </div>
                <a href="/product?id=1" class="btn" style="margin-top:1rem">Back to Products</a>
              </div>
            </div>"""))
        else:
            pid = int(product_id) if product_id.isdigit() else 1
            p = PRODUCTS[(pid - 1) % len(PRODUCTS)]
            related = [PRODUCTS[i % len(PRODUCTS)] for i in range(pid, pid + 3)]
            related_html = ""
            for r in related:
                related_html += f"""
                <div class="product-card">
                  <div class="product-img" style="background:{r['color']};height:120px;font-size:2rem">{r['icon']}</div>
                  <div class="body"><h3 style="font-size:.9rem">{r['name']}</h3><p class="price">{r['price']}</p></div>
                </div>"""

            self.send_html(200, page(p["name"], f"""
            <div class="container">
              <div style="display:grid;grid-template-columns:1fr 1fr;gap:2rem;margin-bottom:2rem">
                <div class="product-img" style="background:{p['color']};border-radius:12px;height:350px;font-size:5rem">{p['icon']}</div>
                <div>
                  <p style="color:#718096;font-size:.85rem;margin-bottom:.5rem">Product #{p['id']}</p>
                  <h1 style="margin-bottom:.5rem">{p['name']}</h1>
                  <p class="price" style="font-size:2rem;margin-bottom:1rem">{p['price']}</p>
                  <p style="color:#4a5568;margin-bottom:1.5rem">Premium quality product with 2-year warranty. Ships within 24 hours. Free returns within 30 days.</p>
                  <div style="display:flex;gap:.75rem">
                    <button class="btn" style="flex:1">Add to Cart</button>
                    <button class="btn btn-outline">Wishlist</button>
                  </div>
                  <div style="margin-top:1.5rem;padding-top:1.5rem;border-top:1px solid #e8ecf1">
                    <p style="font-size:.85rem;color:#718096">Category: Electronics &middot; In Stock &middot; SKU: NM-{p['id']:04d}</p>
                  </div>
                </div>
              </div>
              <h2 style="margin-bottom:1rem">Related Products</h2>
              <div class="grid">{related_html}</div>
            </div>"""))

    def login_page(self, params):
        error = params.get("error", [""])[0]
        self.send_html(200, page("Sign In", f"""
        <div class="login-wrap">
          <div class="card">
            <div style="text-align:center;margin-bottom:1.5rem">
              <div class="avatar" style="width:56px;height:56px;font-size:1.5rem;margin:0 auto .75rem">N</div>
              <h2>Sign in to NovaMart</h2>
              <p style="color:#718096;font-size:.9rem">Enter your credentials to continue</p>
            </div>
            {'<div class="alert alert-error">' + error + '</div>' if error else ''}
            <form method="POST" action="/login">
              <label style="font-size:.85rem;font-weight:600;display:block;margin-bottom:.25rem">Email or Username</label>
              <input name="username" placeholder="admin">
              <label style="font-size:.85rem;font-weight:600;display:block;margin-bottom:.25rem">Password</label>
              <input name="password" type="password" placeholder="Enter password">
              <button class="btn" style="width:100%;padding:.75rem;font-size:1rem;margin-top:.5rem">Sign In</button>
            </form>
            <p style="text-align:center;margin-top:1rem;font-size:.85rem;color:#718096">Don't have an account? <a href="/login" style="color:#0288d1">Sign up</a></p>
          </div>
        </div>"""))

    def login_submit(self, params):
        username = params.get("username", [""])[0]
        password = params.get("password", [""])[0]
        if username not in self.USERS:
            # VULN: username enumeration
            self.send_html(200, page("Sign In", f"""
            <div class="login-wrap">
              <div class="card">
                <div class="alert alert-error">User not found: {username}</div>
                <p style="text-align:center"><a href="/login" class="btn">Try Again</a></p>
              </div>
            </div>"""))
        elif self.USERS[username] != password:
            self.send_html(200, page("Sign In", f"""
            <div class="login-wrap">
              <div class="card">
                <div class="alert alert-error">Invalid password for user: {username}</div>
                <p style="text-align:center"><a href="/login" class="btn">Try Again</a></p>
              </div>
            </div>"""))
        else:
            self.send_html(200, page("Welcome", f"""
            <div class="container">
              <div class="card" style="text-align:center;padding:3rem">
                <div class="avatar" style="width:64px;height:64px;font-size:1.5rem;margin:0 auto 1rem">{username[0].upper()}</div>
                <h2>Welcome back, {username}!</h2>
                <p style="color:#718096;margin-bottom:1.5rem">You have been signed in successfully.</p>
                <div style="display:flex;gap:.75rem;justify-content:center">
                  <a href="/dashboard?role={'admin' if username == 'admin' else 'user'}" class="btn">Go to Dashboard</a>
                  <a href="/" class="btn btn-outline">Continue Shopping</a>
                </div>
              </div>
            </div>"""),
            extra_headers={"Set-Cookie": f"user={username}; Path=/"})

    def admin(self, params):
        # VULN: no authentication check
        self.send_html(200, page("Admin Panel", """
        <div class="container">
          <div class="sidebar-layout">
            <div class="sidebar">
              <p style="font-size:.75rem;text-transform:uppercase;letter-spacing:.05em;color:#a0aec0;padding:.5rem .75rem">Admin Menu</p>
              <a href="/admin" class="active">Dashboard</a>
              <a href="/api/users">Users</a>
              <a href="/server-status">Server Status</a>
              <a href="/phpinfo.php">System Info</a>
              <a href="/.env">Environment</a>
            </div>
            <div>
              <div class="stat-grid">
                <div class="stat-card"><div class="number">1,247</div><div class="label">Orders</div></div>
                <div class="stat-card"><div class="number">$48.2k</div><div class="label">Revenue</div></div>
                <div class="stat-card"><div class="number">892</div><div class="label">Customers</div></div>
                <div class="stat-card"><div class="number">99.8%</div><div class="label">Uptime</div></div>
              </div>
              <div class="card">
                <h2>Recent Orders</h2>
                <table class="table">
                  <thead><tr><th>Order ID</th><th>Customer</th><th>Amount</th><th>Status</th></tr></thead>
                  <tbody>
                    <tr><td>#NM-4521</td><td>John Doe</td><td>$129.99</td><td><span class="badge badge-user">Shipped</span></td></tr>
                    <tr><td>#NM-4520</td><td>Jane Smith</td><td>$349.00</td><td><span class="badge badge-admin">Processing</span></td></tr>
                    <tr><td>#NM-4519</td><td>Bob Wilson</td><td>$79.99</td><td><span class="badge badge-user">Delivered</span></td></tr>
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </div>"""))

    def dashboard(self, params):
        role = params.get("role", ["user"])[0]
        # VULN: parameter-based access control
        if role == "admin":
            self.send_html(200, page("Admin Dashboard", """
            <div class="container">
              <div class="alert alert-error" style="margin-bottom:1.5rem">
                <strong>Admin Access Granted</strong> &mdash; You have full system privileges.
              </div>
              <div class="card">
                <h2>System Controls</h2>
                <p style="margin-bottom:1rem">These actions affect the entire platform.</p>
                <div style="display:flex;gap:.75rem">
                  <button class="btn btn-danger">Purge Cache</button>
                  <button class="btn btn-danger">Reset Database</button>
                  <button class="btn">Export All Data</button>
                </div>
              </div>
              <div class="card">
                <h2>All Users</h2>
                <table class="table">
                  <thead><tr><th>User</th><th>Email</th><th>Role</th><th>Action</th></tr></thead>
                  <tbody>
                    <tr><td>admin</td><td>admin@vulnapp.local</td><td><span class="badge badge-admin">Admin</span></td><td><button class="btn" style="padding:.25rem .75rem;font-size:.8rem">Edit</button></td></tr>
                    <tr><td>user</td><td>user@vulnapp.local</td><td><span class="badge badge-user">User</span></td><td><button class="btn" style="padding:.25rem .75rem;font-size:.8rem">Edit</button></td></tr>
                  </tbody>
                </table>
              </div>
            </div>"""))
        else:
            self.send_html(200, page("Dashboard", """
            <div class="container">
              <div style="display:flex;align-items:center;gap:1rem;margin-bottom:2rem">
                <div class="avatar">U</div>
                <div><h2 style="margin-bottom:0">Welcome back</h2><p style="color:#718096;font-size:.9rem">Here's your account overview</p></div>
              </div>
              <div class="stat-grid">
                <div class="stat-card"><div class="number">5</div><div class="label">Orders</div></div>
                <div class="stat-card"><div class="number">2</div><div class="label">Wishlist</div></div>
                <div class="stat-card"><div class="number">$489</div><div class="label">Spent</div></div>
                <div class="stat-card"><div class="number">3</div><div class="label">Reviews</div></div>
              </div>
              <div class="card">
                <h2>Your Recent Orders</h2>
                <table class="table">
                  <thead><tr><th>Order</th><th>Product</th><th>Date</th><th>Status</th></tr></thead>
                  <tbody>
                    <tr><td>#NM-4518</td><td>Wireless Headphones Pro</td><td>Mar 25, 2026</td><td><span class="badge badge-user">Delivered</span></td></tr>
                    <tr><td>#NM-4502</td><td>USB-C Hub Adapter</td><td>Mar 18, 2026</td><td><span class="badge badge-user">Delivered</span></td></tr>
                  </tbody>
                </table>
              </div>
            </div>"""))

    def api_users(self, params):
        # VULN: no auth, information disclosure
        self.send_json(200, {
            "users": [
                {"id": 1, "username": "admin", "role": "admin", "email": "admin@vulnapp.local"},
                {"id": 2, "username": "user", "role": "user", "email": "user@vulnapp.local"},
            ]
        })

    def open_redirect(self, params):
        url = params.get("url", ["/"])[0]
        # VULN: open redirect
        self.send_response(302)
        self.send_header("Location", url)
        self.end_headers()

    def fetch_url(self, params):
        url = params.get("url", [""])[0]
        # VULN: SSRF - reflects the URL the server would fetch
        result = ""
        if url:
            result = f"""
            <div class="card" style="border-left:4px solid #0288d1">
              <h2>Fetch Result</h2>
              <p style="color:#718096;margin-bottom:.75rem">Target URL:</p>
              <div style="background:#2d3748;color:#e2e8f0;padding:1rem;border-radius:8px;font-family:monospace;font-size:.85rem;word-break:break-all">
                {url}
              </div>
              <p style="color:#718096;margin-top:.75rem;font-size:.85rem">Server-side request completed. Response rendered above.</p>
            </div>"""

        self.send_html(200, page("URL Fetcher", f"""
        <div class="container">
          <div class="card">
            <h2>URL Fetcher Tool</h2>
            <p style="color:#718096;margin-bottom:1rem">Enter a URL to fetch its contents from the server side.</p>
            <form action="/fetch" style="display:flex;gap:.5rem">
              <input name="url" value="{url}" placeholder="https://example.com/api/data" style="margin:0;flex:1">
              <button class="btn" type="submit">Fetch</button>
            </form>
          </div>
          {result}
        </div>"""))

    def robots(self, params):
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"User-agent: *\nDisallow: /admin\nDisallow: /api/\nDisallow: /server-status\n")

    def dot_env(self, params):
        # VULN: exposed .env file
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"DB_HOST=localhost\nDB_USER=root\nDB_PASS=supersecret123\nAPI_KEY=sk-1234567890abcdef\nSECRET_KEY=django-insecure-xr8$2mf&q+z!n\nSTRIPE_KEY=sk_live_abc123\n")

    def git_config(self, params):
        # VULN: exposed git config
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n[remote \"origin\"]\n\turl = git@github.com:company/private-repo.git\n")

    def server_status(self, params):
        # VULN: server status exposed
        self.send_html(200, page("Server Status", """
        <div class="container">
          <div class="sidebar-layout">
            <div class="sidebar">
              <p style="font-size:.75rem;text-transform:uppercase;letter-spacing:.05em;color:#a0aec0;padding:.5rem .75rem">Monitoring</p>
              <a href="/server-status" class="active">Overview</a>
              <a href="/phpinfo.php">PHP Info</a>
              <a href="/.env">Environment</a>
              <a href="/.git/config">Git Config</a>
            </div>
            <div>
              <div class="stat-grid">
                <div class="stat-card"><div class="number" style="color:#38a169">99.8%</div><div class="label">Uptime</div></div>
                <div class="stat-card"><div class="number">45d</div><div class="label">Running</div></div>
                <div class="stat-card"><div class="number">512M</div><div class="label">Memory</div></div>
                <div class="stat-card"><div class="number">2.1</div><div class="label">Load Avg</div></div>
              </div>
              <div class="card">
                <h2>System Information</h2>
                <table class="table">
                  <tbody>
                    <tr><td style="font-weight:600">Python Version</td><td>3.14.2</td></tr>
                    <tr><td style="font-weight:600">Operating System</td><td>Ubuntu 22.04.3 LTS</td></tr>
                    <tr><td style="font-weight:600">Memory Usage</td><td>512MB / 2GB (25.6%)</td></tr>
                    <tr><td style="font-weight:600">Database</td><td>MySQL 8.0 on localhost:3306</td></tr>
                    <tr><td style="font-weight:600">Redis</td><td>7.2.1 on localhost:6379</td></tr>
                    <tr><td style="font-weight:600">Workers</td><td>4 / 4 active</td></tr>
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </div>"""))

    def phpinfo(self, params):
        self.send_html(200, page("System Info", """
        <div class="container">
          <div class="card">
            <h2 style="color:#764ba2">PHP Configuration (simulated)</h2>
            <table class="table">
              <tbody>
                <tr><td style="font-weight:600">PHP Version</td><td>8.2.0</td></tr>
                <tr><td style="font-weight:600">System</td><td>Linux vulnapp 5.15.0-91-generic x86_64</td></tr>
                <tr><td style="font-weight:600">Document Root</td><td>/var/www/html</td></tr>
                <tr><td style="font-weight:600">Server API</td><td>FPM/FastCGI</td></tr>
                <tr><td style="font-weight:600">REMOTE_ADDR</td><td>127.0.0.1</td></tr>
                <tr><td style="font-weight:600">allow_url_fopen</td><td>On</td></tr>
                <tr><td style="font-weight:600">disable_functions</td><td>none</td></tr>
                <tr><td style="font-weight:600">open_basedir</td><td>no value</td></tr>
              </tbody>
            </table>
          </div>
        </div>"""))

    def ping(self, params):
        host = params.get("host", [""])[0]
        # VULN: command injection (simulated) — reflects the command
        if host:
            # Simulate command execution output
            import subprocess
            try:
                result = subprocess.run(
                    f"echo 'PING {host}: 56 data bytes' && echo '64 bytes from {host}: icmp_seq=1 ttl=64 time=0.1ms'",
                    shell=True, capture_output=True, text=True, timeout=5
                )
                output = result.stdout
            except Exception:
                output = f"PING {host}: 56 data bytes\n64 bytes from {host}: icmp_seq=1 ttl=64 time=0.1ms"
            self.send_html(200, page("Network Ping", f"""
            <div class="container">
              <div class="card">
                <h2>Network Ping Tool</h2>
                <form action="/ping" style="display:flex;gap:.5rem">
                  <input name="host" value="{host}" placeholder="Enter hostname or IP">
                  <button class="btn" type="submit">Ping</button>
                </form>
              </div>
              <div class="card">
                <h2>Result</h2>
                <div style="background:#2d3748;color:#e2e8f0;padding:1rem;border-radius:8px;font-family:monospace;font-size:.85rem;white-space:pre">{output}</div>
              </div>
            </div>"""))
        else:
            self.send_html(200, page("Network Ping", """
            <div class="container">
              <div class="card">
                <h2>Network Ping Tool</h2>
                <p style="color:#718096;margin-bottom:1rem">Test connectivity to a host.</p>
                <form action="/ping" style="display:flex;gap:.5rem">
                  <input name="host" placeholder="Enter hostname or IP (e.g. 8.8.8.8)">
                  <button class="btn" type="submit">Ping</button>
                </form>
              </div>
            </div>"""))

    def download(self, params):
        file_path = params.get("file", [""])[0]
        # VULN: path traversal — no sanitization of file parameter
        if file_path:
            # Simulate file read with known files
            known_files = {
                "report.pdf": "Binary PDF content (simulated)",
                "invoice.csv": "id,amount,date\\n1,100.00,2026-01-15\\n2,250.00,2026-02-20",
                "../../../etc/passwd": "root:x:0:0:root:/root:/bin/bash\\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin",
                "../../.env": "DB_HOST=localhost\\nDB_PASS=supersecret123\\nAPI_KEY=sk-1234567890",
            }
            content = known_files.get(file_path)
            if content or ".." in file_path:
                if not content:
                    content = f"File contents of: {file_path}\\n(Path traversal detected — server attempted to read this path)"
                self.send_html(200, page("Download", f"""
                <div class="container">
                  <div class="card" style="border-left:4px solid #e53e3e">
                    <h2>File Contents: {file_path}</h2>
                    <div style="background:#2d3748;color:#e2e8f0;padding:1rem;border-radius:8px;font-family:monospace;font-size:.85rem;white-space:pre">{content}</div>
                  </div>
                </div>"""))
            else:
                self.send_error_page(404, f"File not found: {file_path}")
        else:
            self.send_html(200, page("Downloads", """
            <div class="container">
              <div class="card">
                <h2>Available Downloads</h2>
                <table class="table">
                  <thead><tr><th>File</th><th>Size</th><th>Action</th></tr></thead>
                  <tbody>
                    <tr><td>report.pdf</td><td>2.1 MB</td><td><a href="/download?file=report.pdf" class="btn" style="padding:.25rem .75rem;font-size:.8rem">Download</a></td></tr>
                    <tr><td>invoice.csv</td><td>450 KB</td><td><a href="/download?file=invoice.csv" class="btn" style="padding:.25rem .75rem;font-size:.8rem">Download</a></td></tr>
                  </tbody>
                </table>
              </div>
            </div>"""))

    def api_config(self, params):
        # VULN: sensitive configuration disclosure
        self.send_json(200, {
            "app": {
                "name": "NovaMart",
                "version": "2.1.0",
                "environment": "production",
                "debug": True,
            },
            "database": {
                "host": "db.internal.novamart.com",
                "port": 3306,
                "name": "novamart_prod",
                "user": "app_user",
            },
            "redis": {
                "host": "redis.internal.novamart.com",
                "port": 6379,
            },
            "api_keys": {
                "stripe": "sk_live_abc123...",
                "sendgrid": "SG.xxxx...",
            },
            "cors": {
                "allowed_origins": ["*"],
            },
        })

    def debug_endpoint(self, params):
        # VULN: debug endpoint exposed in production
        import platform
        self.send_json(200, {
            "debug": True,
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "environment_variables": {
                "PATH": os.environ.get("PATH", ""),
                "HOME": os.environ.get("HOME", ""),
                "USER": os.environ.get("USER", ""),
            },
            "process_info": {
                "pid": os.getpid(),
                "cwd": os.getcwd(),
            },
        })

    def backup_endpoint(self, params):
        # VULN: backup file accessible
        self.send_html(200, page("Backup", """
        <div class="container">
          <div class="card" style="border-left:4px solid #f6ad55">
            <h2>Database Backup</h2>
            <p style="color:#718096;margin-bottom:1rem">Latest backup information:</p>
            <table class="table">
              <tbody>
                <tr><td style="font-weight:600">Last Backup</td><td>2026-03-27 03:00:00 UTC</td></tr>
                <tr><td style="font-weight:600">Size</td><td>4.2 GB</td></tr>
                <tr><td style="font-weight:600">Location</td><td>s3://novamart-backups/prod/db-20260327.sql.gz</td></tr>
                <tr><td style="font-weight:600">Encryption</td><td>None (plain SQL)</td></tr>
              </tbody>
            </table>
            <div style="margin-top:1rem;display:flex;gap:.75rem">
              <button class="btn">Download Latest</button>
              <button class="btn btn-outline">View History</button>
            </div>
          </div>
        </div>"""))

    def not_found(self, params):
        self.send_error_page(404, "The page you're looking for doesn't exist.")

    def log_message(self, format, *args):
        pass  # Suppress logs


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "3000"))
    server = HTTPServer(("0.0.0.0", port), VulnHandler)
    print(f"VulnApp running on port {port}", flush=True)
    server.serve_forever()
'''
