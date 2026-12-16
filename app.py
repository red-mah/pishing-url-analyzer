import html
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

SUSPICIOUS_TLDS = {".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top"}
SUSPICIOUS_KEYWORDS = {"login", "verify", "update", "secure", "account", "bank", "free", "bonus"}


def is_ip_address(host: str) -> bool:
    return bool(re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host))


def analyze_url(url: str) -> dict:
    raw_url = url.strip()
    normalized_url = raw_url if raw_url.startswith(("http://", "https://")) else "http://" + raw_url

    parsed = urlparse(normalized_url)
    host = (parsed.hostname or "").lower()
    path_and_query = f"{parsed.path}?{parsed.query}".lower()
    full_url = normalized_url.lower()

    score = 0
    reasons = []

    if len(normalized_url) > 75:
        score += 15
        reasons.append("URL length exceeds 75 characters")

    if parsed.scheme != "https":
        score += 20
        reasons.append("Does not use HTTPS")

    if is_ip_address(host):
        score += 35
        reasons.append("Uses a raw IP address instead of a domain name")

    if "@" in normalized_url:
        score += 25
        reasons.append("Contains '@' symbol which may obscure the real destination")

    if host.count("-") >= 2:
        score += 15
        reasons.append("Multiple hyphens in the domain name")

    if host.count(".") >= 4:
        score += 15
        reasons.append("Excessive number of subdomains")

    for tld in SUSPICIOUS_TLDS:
        if host.endswith(tld):
            score += 20
            reasons.append(f"Suspicious top-level domain ({tld})")
            break

    matched_keywords = [kw for kw in SUSPICIOUS_KEYWORDS if kw in path_and_query or kw in host]
    if matched_keywords:
        score += min(25, len(matched_keywords) * 10)
        reasons.append("Contains phishing-related keywords: " + ", ".join(matched_keywords))

    if re.search(r"https?://.*https?://", full_url):
        score += 25
        reasons.append("Multiple URLs embedded within a single URL")

    score = min(score, 100)

    if score >= 50:
        verdict = "High Risk"
        badge = "danger"
    elif score >= 25:
        verdict = "Suspicious"
        badge = "warning"
    else:
        verdict = "Low Risk"
        badge = "safe"

    return {
        "url": normalized_url,
        "score": score,
        "verdict": verdict,
        "badge": badge,
        "reasons": reasons,
    }


def render_page(result: dict | None = None, error: str | None = None) -> str:
    body_parts = []

    if error:
        body_parts.append(f'<div class="error">{html.escape(error)}</div>')

    if result:
        safe_url = html.escape(result["url"])
        safe_verdict = html.escape(result["verdict"])
        safe_badge = html.escape(result["badge"])
        if result["reasons"]:
            items = "".join(f"<li>{html.escape(r)}</li>" for r in result["reasons"])
            reasons_html = f'<div style="margin-top: 14px;"><strong>Indicators Found:</strong></div><ul>{items}</ul>'
        else:
            reasons_html = '<div style="margin-top: 14px; color: #86efac;">No obvious phishing indicators detected.</div>'

        body_parts.append(f"""
        <div class="card">
          <div><strong>Target:</strong> {safe_url}</div>
          <div style="margin-top: 8px;">
            <strong>Risk Score:</strong> {result["score"]} / 100
            <span class="badge {safe_badge}">{safe_verdict}</span>
          </div>
          {reasons_html}
        </div>
        """)

    extra_html = "\n".join(body_parts)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Phishing URL Analyzer</title>
  <style>
    body {{
      font-family: Arial, sans-serif;
      background: #0f172a;
      color: #e2e8f0;
      margin: 0;
      padding: 40px 16px;
    }}
    .container {{
      max-width: 680px;
      margin: 0 auto;
      background: #1e293b;
      padding: 28px;
      border-radius: 12px;
      box-shadow: 0 10px 25px rgba(0, 0, 0, 0.35);
    }}
    h1 {{ margin-top: 0; font-size: 24px; color: #38bdf8; }}
    p.subtitle {{ color: #94a3b8; margin-bottom: 20px; }}
    form {{ display: flex; gap: 10px; flex-wrap: wrap; }}
    input[type="text"] {{
      flex: 1; min-width: 240px; padding: 12px 14px;
      border-radius: 8px; border: 1px solid #334155;
      background: #0f172a; color: #f8fafc; font-size: 15px;
    }}
    button {{
      padding: 12px 20px; border: none; border-radius: 8px;
      background: #0284c7; color: white; font-weight: bold; cursor: pointer;
    }}
    button:hover {{ background: #0369a1; }}
    .error {{ margin-top: 16px; color: #f87171; }}
    .card {{
      margin-top: 24px; padding: 20px; border-radius: 10px;
      background: #0f172a; border: 1px solid #334155;
    }}
    .badge {{
      display: inline-block; padding: 4px 10px; border-radius: 999px;
      font-size: 13px; font-weight: bold;
    }}
    .safe {{ background: #14532d; color: #86efac; }}
    .warning {{ background: #713f12; color: #fde047; }}
    .danger {{ background: #7f1d1d; color: #fca5a5; }}
    ul {{ margin: 10px 0 0; padding-left: 20px; color: #cbd5e1; }}
    li {{ margin-bottom: 6px; }}
  </style>
</head>
<body>
  <div class="container">
    <h1>Phishing URL Analyzer</h1>
    <p class="subtitle">Inspect a URL for common phishing indicators and view a risk breakdown.</p>
    <form method="POST">
      <input type="text" name="url" placeholder="https://example.com/login" required />
      <button type="submit">Analyze</button>
    </form>
    {extra_html}
  </div>
</body>
</html>"""


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        page = render_page().encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(page)))
        self.end_headers()
        self.wfile.write(page)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode("utf-8", errors="ignore")
        params = parse_qs(body)
        url_input = (params.get("url", [""])[0] or "").strip()

        if not url_input:
            page = render_page(error="Please enter a URL to analyze.").encode("utf-8")
        else:
            page = render_page(result=analyze_url(url_input)).encode("utf-8")

        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(page)))
        self.end_headers()
        self.wfile.write(page)


if __name__ == "__main__":
    server = HTTPServer(("127.0.0.1", 8000), Handler)
    print("Running at http://127.0.0.1:8000")
    server.serve_forever()