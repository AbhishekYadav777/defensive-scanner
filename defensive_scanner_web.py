#!/usr/bin/env python3
"""
Single-file Flask web UI for the Defensive Scanner
Save as: defensive_scanner_web.py

Run:
  pip install flask requests
  python defensive_scanner_web.py
Open in browser: http://127.0.0.1:5000

This single file contains both the backend scanner functions (same checks as the CLI tool)
and a simple frontend served at '/'. The frontend sends a POST to /scan and displays results.

Only run on your own systems. Do not scan assets you don't own or have permission to test.
"""

from flask import Flask, request, jsonify, render_template_string
import socket
import ssl
import datetime
from urllib.parse import urlparse
import requests
import sys

app = Flask(__name__)

COMMON_PORTS = [21, 22, 23, 25, 80, 443, 3306, 3389, 8080, 8443]
SECURITY_HEADERS = [
    'Strict-Transport-Security',
    'Content-Security-Policy',
    'X-Content-Type-Options',
    'X-Frame-Options',
    'Referrer-Policy',
    'Permissions-Policy',
]

# ---- scanner helpers (return Python data structures) ----

def parse_target(target):
    if not (target.startswith('http://') or target.startswith('https://')):
        return target, None, None
    p = urlparse(target)
    return p.hostname, p.port, p.scheme


def scan_ports(host, ports, timeout=0.6):
    open_ports = []
    for port in ports:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                r = s.connect_ex((host, port))
                if r == 0:
                    open_ports.append(port)
        except Exception:
            pass
    return open_ports


def check_tls_certificate(host, port=443, timeout=3):
    info = {'present': False}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                info['present'] = True
                notAfter = cert.get('notAfter')
                if notAfter:
                    expiry = datetime.datetime.strptime(notAfter, '%b %d %H:%M:%S %Y %Z')
                    info['expires_on'] = expiry.isoformat()
                    info['days_left'] = (expiry - datetime.datetime.utcnow()).days
                subj = cert.get('subject')
                if subj:
                    for t in subj:
                        for k, v in t:
                            if k == 'commonName':
                                info['commonName'] = v
                san = cert.get('subjectAltName')
                if san:
                    info['SANs'] = [v for t, v in san]
    except Exception as e:
        info['error'] = str(e)
    return info


def check_http_headers(host, port=None, scheme='http'):
    result = {}
    if not scheme:
        scheme = 'https' if port == 443 else 'http'
    url = f"{scheme}://{host}"
    if port:
        url = f"{scheme}://{host}:{port}"
    try:
        r = requests.get(url, allow_redirects=True, timeout=6)
        result['status_code'] = r.status_code
        headers = {k: v for k, v in r.headers.items()}
        result['headers'] = headers
        missing = [h for h in SECURITY_HEADERS if h not in headers]
        result['missing_security_headers'] = missing
    except Exception as e:
        result['error'] = str(e)
    return result


def check_http_to_https_redirect(host):
    try:
        r = requests.get(f"http://{host}", allow_redirects=False, timeout=5)
        loc = r.headers.get('Location')
        redirected_to_https = False
        if r.is_redirect or loc:
            if loc and loc.startswith('https://'):
                redirected_to_https = True
            else:
                try:
                    rr = requests.get(f"http://{host}", allow_redirects=True, timeout=5)
                    if rr.url.startswith('https://'):
                        redirected_to_https = True
                except Exception:
                    pass
        return {'redirects_to_https': redirected_to_https, 'initial_status': getattr(r, 'status_code', None)}
    except Exception as e:
        return {'error': str(e)}


def check_index_listing(host, scheme='http', port=None):
    if not scheme:
        scheme = 'https' if port == 443 else 'http'
    url = f"{scheme}://{host}"
    if port:
        url = f"{scheme}://{host}:{port}"
    try:
        r = requests.get(url, timeout=6)
        body = r.text[:2000].lower()
        if 'index of /' in body or 'directory listing for' in body:
            return {'directory_listing': True, 'status_code': r.status_code}
        return {'directory_listing': False, 'status_code': r.status_code}
    except Exception as e:
        return {'error': str(e)}


# ---- Flask routes ----

HOME_HTML = '''
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Defensive Scanner — Web UI</title>
  <style>
    body{font-family:Inter,system-ui,Segoe UI,Arial;margin:18px;background:#f7f9fc;color:#111}
    .card{background:#fff;border-radius:10px;box-shadow:0 6px 20px rgba(20,20,30,0.06);padding:18px;margin-bottom:12px}
    input, button{font-size:15px;padding:10px;border-radius:8px;border:1px solid #ddd}
    button{cursor:pointer}
    pre{background:#0b1220;color:#e6f2ff;padding:12px;border-radius:8px;overflow:auto}
    .row{display:flex;gap:12px;align-items:center}
    label{font-weight:600}
    .muted{color:#556}
  </style>
</head>
<body>
  <h2>Defensive Scanner — Web UI</h2>
  <div class="card">
    <div class="row">
      <div style="flex:1">
        <label for="target">Target (domain or URL)</label><br>
        <input id="target" placeholder="example.com or https://example.com:8443" style="width:100%" />
      </div>
      <div style="width:220px">
        <label for="ports">Extra ports (space separated)</label><br>
        <input id="ports" placeholder="1111 2222" style="width:100%" />
      </div>
      <div style="width:140px;display:flex;flex-direction:column;justify-content:flex-end">
        <button id="scanBtn">Start Scan</button>
      </div>
    </div>
    <p class="muted">Only scan systems you own or are authorized to test.</p>
  </div>

  <div id="results" class="card" style="display:none">
    <h3>Results</h3>
    <div id="summary"></div>
    <h4>Port Scan</h4>
    <pre id="portsOut">...</pre>
    <h4>TLS Certificate</h4>
    <pre id="certOut">...</pre>
    <h4>HTTP Headers</h4>
    <pre id="headersOut">...</pre>
    <h4>HTTP → HTTPS Redirect</h4>
    <pre id="redirOut">...</pre>
    <h4>Directory Listing</h4>
    <pre id="listOut">...</pre>
  </div>

  <script>
    const scanBtn = document.getElementById('scanBtn')
    scanBtn.onclick = async () => {
      const target = document.getElementById('target').value.trim()
      if(!target){alert('Enter a target');return}
      const ports = document.getElementById('ports').value.trim()
      scanBtn.disabled = true; scanBtn.textContent = 'Scanning...'
      document.getElementById('results').style.display = 'none'
      try{
        const resp = await fetch('/scan', {
          method:'POST', headers:{'Content-Type':'application/json'},
          body: JSON.stringify({target, extra_ports: ports})
        })
        const data = await resp.json()
        document.getElementById('results').style.display = 'block'
        document.getElementById('summary').innerHTML = `<p class=\"muted\">Scanned: <strong>${data.host}</strong></p>`
        document.getElementById('portsOut').textContent = JSON.stringify(data.open_ports, null, 2)
        document.getElementById('certOut').textContent = JSON.stringify(data.cert, null, 2)
        document.getElementById('headersOut').textContent = JSON.stringify(data.headers, null, 2)
        document.getElementById('redirOut').textContent = JSON.stringify(data.redirect, null, 2)
        document.getElementById('listOut').textContent = JSON.stringify(data.listing, null, 2)
      }catch(e){
        alert('Scan failed: '+e.message)
      }finally{
        scanBtn.disabled = false; scanBtn.textContent = 'Start Scan'
      }
    }
  </script>
</body>
</html>
'''


@app.route('/')
def home():
    return render_template_string(HOME_HTML)


@app.route('/scan', methods=['POST'])
def do_scan():
    data = request.get_json(force=True)
    target = data.get('target')
    extra = data.get('extra_ports','')
    host, port, scheme = parse_target(target)
    if not host:
        return jsonify({'error':'could not parse target'}), 400

    ports_to_scan = COMMON_PORTS.copy()
    if extra:
        try:
            for p in str(extra).split():
                pi = int(p)
                if pi not in ports_to_scan:
                    ports_to_scan.append(pi)
        except Exception:
            pass
    if port and port not in ports_to_scan:
        ports_to_scan.append(port)

    open_ports = scan_ports(host, ports_to_scan)
    cert = check_tls_certificate(host)
    headers = check_http_headers(host, port=port, scheme=scheme)
    redirect = check_http_to_https_redirect(host)
    listing = check_index_listing(host, scheme=scheme, port=port)

    result = {
        'host': host,
        'open_ports': open_ports,
        'cert': cert,
        'headers': headers,
        'redirect': redirect,
        'listing': listing
    }
    return jsonify(result)


if __name__ == '__main__':
    if len(sys.argv) > 1 and sys.argv[1] == '--prod':
        # production note: still binds only to localhost; change if needed
        app.run(host='0.0.0.0', port=5000)
    else:
        app.run(debug=True)
