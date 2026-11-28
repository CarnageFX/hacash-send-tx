#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
#
# Hacash Send TX
# ==============
# Broadcast an ALREADY SIGNED Hacash transaction (the "txbody" hex produced by an
# offline wallet) through YOUR OWN full node, with a preview of what it does.
#
# Why this needs a small local helper and is not just an .html file:
#   the Hacash full node API sends no CORS headers, so a web page opened in a
#   browser is not allowed to read the node's answers. This script serves the page
#   and forwards a short, fixed list of API calls to the node. Nothing else.
#
# What this program does:
#   * listens on 127.0.0.1 only (not reachable from your network)
#   * serves one page (the PAGE text at the bottom of this file)
#   * forwards ONLY the calls listed in ALLOWED to the node you chose (--node)
#
# What it never does:
#   * it never asks for a private key, password or mnemonic, and it refuses input that
#     is too short to be a signed transaction, so a key pasted by mistake stays here
#   * it does not build or sign transactions (the node's /util/transaction/sign
#     endpoint is deliberately NOT in the allow-list)
#   * it contacts no host other than your node: no CDN, fonts, analytics, updates,
#     and the page contains no links to other sites
#   * it writes no files and logs no transaction bodies
#
# Trust model, in short:
#   * The preview is the node's own description of the transaction, so use a node you
#     trust, ideally your own. Neither the node nor this tool can change a signed
#     transaction; what you signed in the offline wallet is what can be broadcast.
#   * The node receives the whole signed transaction already when you press "Check
#     transaction". With your own node that is the point; a node run by someone else
#     could broadcast it at that moment. The page says so when --node is not local.
#   * Other programs on this computer can reach the node API directly anyway. This
#     helper exposes a strict subset of that API and adds no new power.
#
# Written against the public documentation:
#   API    : github.com/hacash/doc       server/fullnode_api_doc_v2.md
#   config : github.com/hacash/fullnode  config.md  ([server] enable, listen_port)
#
# Requirements: Python 3.8+ and nothing else (standard library only).
# Tested with:  Hacash fullnode v1.4.0 (github.com/hacash/fullnode, tag 1.4.0).
#
# Usage:
#   python3 hacash_send.py                       # looks for the node on 127.0.0.1:8082, then :8081
#   python3 hacash_send.py --node http://127.0.0.1:9000
#   python3 hacash_send.py --port 9000 --no-browser
#
# The whole program is this one file. Please read it before you run it.

import argparse
import html
import ipaddress
import json
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSION = "1.3.0"

# Smallest and largest transaction body accepted, in bytes (sent as hex, 2 chars per byte).
# A signed transaction is longer than 100 bytes (header, fee and one signature alone are
# about 130). A 32-byte private key or a hash is shorter, so it is never forwarded.
MIN_TX_BYTES = 100
MAX_TX_BYTES = 32768
# Largest answer read back from the node, in bytes.
MAX_REPLY_BYTES = 1024 * 1024

# The ONLY node endpoints this helper will forward, with the query parameters allowed
# for each. Everything else is refused with HTTP 403.
# Left out on purpose: /util/transaction/sign and /operate/fee/raise (both take a private
# key) and the set_fee / sign_address parameters of /util/transaction/check.
ALLOWED = {
    ("GET", "/query/latest"): (),
    ("GET", "/query/block/intro"): ("height", "unit"),
    ("GET", "/query/balance"): ("address", "unit"),
    ("GET", "/query/fee/average"): ("consumption", "unit"),
    ("GET", "/query/transaction"): ("hash", "unit"),
    ("POST", "/util/transaction/check"): ("hexbody", "unit", "description", "signature"),
    ("POST", "/submit/transaction"): ("hexbody",),
}

HEX_BODY = re.compile(rb"[0-9a-fA-F]+")       # a POST body must be hex digits, nothing else
QUERY_VALUE = re.compile(r"[0-9A-Za-z]{1,80}")  # query values: plain letters and digits only

# The browser may load nothing from anywhere else and may only talk back to this helper.
CONTENT_SECURITY_POLICY = (
    "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
    "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow a redirect: the helper talks to the configured node and to nothing else."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


# ProxyHandler({}) = ignore any system/environment HTTP proxy, connect to the node directly.
NODE_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

# Where the node is looked for when --node is not given: 8082 is the default listen_port
# in the fullnode config documentation, 8081 is the port used in the API documentation.
DEFAULT_NODE_URLS = ("http://127.0.0.1:8082", "http://127.0.0.1:8081")


def find_node():
    """Return the first default URL where a node answers /query/latest, else the first URL."""
    for url in DEFAULT_NODE_URLS:
        try:
            with NODE_OPENER.open(url + "/query/latest", timeout=3) as answer:
                data = json.loads(answer.read(MAX_REPLY_BYTES))
                if isinstance(data, dict) and data.get("ret") == 0 and isinstance(data.get("height"), int):
                    return url
        except Exception:
            pass
    return DEFAULT_NODE_URLS[0]


class Handler(BaseHTTPRequestHandler):
    server_version = "HacashSendTX/" + VERSION
    sys_version = ""

    # -- logging: time, method, path and status only. Never query strings or bodies.
    def log_request(self, code="-", size="-"):
        path = urllib.parse.urlsplit(self.path).path
        print("%s  %-4s %-32s %s" % (time.strftime("%H:%M:%S"), self.command, path, code), flush=True)

    def log_message(self, fmt, *args):
        pass

    # -- replies
    def reply(self, status, content_type, data, extra_headers=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        for name, value in (extra_headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def reply_error(self, status, message):
        self.reply(status, "application/json", json.dumps({"ret": 1, "err": message}).encode())

    # -- protection against other web sites
    def host_is_local(self):
        # A page on another site cannot make the browser send "Host: 127.0.0.1:<port>"
        # for a name it controls, so this blocks DNS-rebinding attacks.
        return self.headers.get("Host", "") in self.server.allowed_hosts

    def from_our_page(self):
        # Every forwarded call must carry a custom header, which a plain link, an HTML form or a
        # cross-site "simple" request cannot send. If the browser states an Origin, it must be
        # this helper. So another web site cannot use the helper through your browser.
        if self.headers.get("X-Hacash-Send") != "1":
            return False
        origin = self.headers.get("Origin")
        return origin is None or origin in self.server.allowed_origins

    # -- GET: the page itself, or a read-only node query
    def do_GET(self):
        if not self.host_is_local():
            return self.reply_error(403, "request refused: unexpected Host header")
        url = urllib.parse.urlsplit(self.path)
        if url.path == "/":
            return self.reply(200, "text/html; charset=utf-8", self.server.page,
                              {"Content-Security-Policy": CONTENT_SECURITY_POLICY, "X-Frame-Options": "DENY"})
        if url.path.startswith("/node/"):
            if not self.from_our_page():
                return self.reply_error(403, "request refused: not sent by this page")
            return self.forward("GET", url, None)
        self.reply_error(404, "not found")

    # -- POST: check or submit a signed transaction body
    def do_POST(self):
        if not self.host_is_local():
            return self.reply_error(403, "request refused: unexpected Host header")
        if not self.from_our_page():
            return self.reply_error(403, "request refused: not sent by this page")
        url = urllib.parse.urlsplit(self.path)
        if not url.path.startswith("/node/"):
            return self.reply_error(404, "not found")
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            return self.reply_error(400, "missing Content-Length")
        if length < 2 * MIN_TX_BYTES or length > 2 * MAX_TX_BYTES:
            return self.reply_error(400, "txbody must be %d to %d bytes" % (MIN_TX_BYTES, MAX_TX_BYTES))
        body = self.rfile.read(length)
        if len(body) % 2 or not HEX_BODY.fullmatch(body):
            return self.reply_error(400, "txbody is not valid hex")
        self.forward("POST", url, body)

    # -- the forwarder: allow-listed endpoint + allow-listed parameters -> node
    def forward(self, method, url, body):
        node_path = url.path[len("/node"):]
        allowed_params = ALLOWED.get((method, node_path))
        if allowed_params is None:
            return self.reply_error(403, "endpoint not allowed: %s %s" % (method, node_path))
        pairs = urllib.parse.parse_qsl(url.query, keep_blank_values=True)
        for name, value in pairs:
            if name not in allowed_params or not QUERY_VALUE.fullmatch(value):
                return self.reply_error(400, "query parameter not allowed: %s" % name)
        target = self.server.node_url + node_path
        if pairs:
            target += "?" + urllib.parse.urlencode(pairs)
        request = urllib.request.Request(target, data=body, method=method)
        # HTTP 502 from here means "no usable answer from the node". For a submit the page
        # treats that as an unknown outcome, never as a refusal: the node may have taken it.
        try:
            with NODE_OPENER.open(request, timeout=30) as answer:
                data = answer.read(MAX_REPLY_BYTES)
        except urllib.error.HTTPError as error:
            return self.reply_error(502, "node answered HTTP %d" % error.code)
        except Exception as error:  # connection refused, timeout, ...
            return self.reply_error(502, "node unreachable at %s (%s)" % (self.server.node_url, error))
        # The node's answer is passed back unchanged.
        self.reply(200, "application/json", data)


def is_this_computer(host):
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host or "").is_loopback
    except ValueError:
        return False


def main():
    parser = argparse.ArgumentParser(
        description="Broadcast an already signed Hacash transaction through your own full node.")
    parser.add_argument("--node", default=None,
                        help="URL of your full node API. Without it, http://127.0.0.1:8082 (the v1.4.0 "
                             "default) and then :8081 are tried. The port is 'listen_port' under [server] "
                             "in hacash.config.ini; the API must be switched on there with 'enable = true'.")
    parser.add_argument("--port", type=int, default=8765,
                        help="local port for this page (default: %(default)s)")
    parser.add_argument("--no-browser", action="store_true",
                        help="do not open the page in the browser automatically")
    args = parser.parse_args()

    node_url = (args.node or find_node()).rstrip("/")
    parts = urllib.parse.urlsplit(node_url)
    try:
        bad_url = (parts.scheme not in ("http", "https") or not parts.hostname or parts.path or parts.query
                   or parts.fragment or parts.username or parts.password or parts.port == 0)
    except ValueError:                           # the port is not a number
        bad_url = True
    if bad_url:
        parser.error("--node must look like http://127.0.0.1:8082 (no path, no user name or password)")

    try:
        server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    except (OSError, OverflowError) as error:
        parser.exit(1, "cannot listen on 127.0.0.1:%d (%s). Already running? Try --port.\n"
                    % (args.port, error))
    server.node_url = node_url
    server.allowed_hosts = {"127.0.0.1:%d" % args.port, "localhost:%d" % args.port}
    server.allowed_origins = {"http://" + host for host in server.allowed_hosts}
    remote_note = ""
    if not is_this_computer(parts.hostname):
        remote_note = ('<div class="msg on warn" style="margin:0 0 14px">This node is not on this computer. It receives the whole '
                       'signed transaction as soon as you press "Check transaction" and could broadcast it '
                       'itself, and the preview is its own claim. Use it only if you trust it.%s</div>'
                       % (" The connection is not encrypted." if parts.scheme == "http" else ""))
    server.page = (PAGE.replace("__NODE_URL__", html.escape(node_url))
                       .replace("__REMOTE_NOTE__", remote_note)
                       .replace("__VERSION__", VERSION).encode("utf-8"))

    page_url = "http://127.0.0.1:%d/" % args.port
    print("Hacash Send TX %s" % VERSION)
    print("  page : %s   (this computer only)" % page_url)
    print("  node : %s" % node_url)
    if remote_note:
        print("  note : this node is not on this computer; it sees every txbody you check")
    print("  stop : Ctrl+C")
    print()
    if not args.no_browser:
        threading.Timer(0.6, webbrowser.open, [page_url]).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")


# ---------------------------------------------------------------------------------------
# The page. Plain HTML, CSS and JavaScript, no libraries, nothing loaded from the network.
# All values coming from the node are written with textContent (never as HTML).
# ---------------------------------------------------------------------------------------
PAGE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Hacash Send TX</title>
<style>
  :root {
    --bg: #0b0d1f; --card: #151938; --line: rgba(255,255,255,.09);
    --ink: #eef0ff; --ink2: #b4b9dc; --mut: #8a8fb5;
    --accent: #7c5cff; --warn: #fab219; --bad: #ef4444; --ok: #22c55e;
  }
  * { box-sizing: border-box; }
  html, body {
    margin: 0; background: var(--bg); color: var(--ink);
    font: 14px/1.45 "Segoe UI", system-ui, -apple-system, Roboto, Arial, sans-serif;
  }
  .wrap { max-width: 940px; margin: 0 auto; padding: 18px 18px 40px; }
  header { display: flex; flex-wrap: wrap; align-items: baseline; gap: 6px 16px; margin-bottom: 14px; }
  h1 { margin: 0; font-size: 18px; letter-spacing: .08em; }
  .status { margin-left: auto; font-size: 13px; color: var(--ink2); }
  .dot { display: inline-block; width: 9px; height: 9px; border-radius: 50%; background: var(--mut); margin-right: 6px; }
  .dot.ok { background: var(--ok); } .dot.bad { background: var(--bad); } .dot.warn { background: var(--warn); }
  .card { background: var(--card); border: 1px solid var(--line); border-radius: 14px; padding: 16px 18px; margin-bottom: 14px; }
  .card h2 { margin: 0 0 10px; font-size: 12px; letter-spacing: .1em; text-transform: uppercase; color: var(--ink2); }
  textarea {
    width: 100%; min-height: 130px; resize: vertical; background: rgba(0,0,0,.3); color: var(--ink);
    border: 1px solid var(--line); border-radius: 10px; padding: 10px 12px;
    font: 12.5px/1.45 Consolas, Menlo, monospace; word-break: break-all;
  }
  textarea:focus { outline: none; border-color: var(--accent); }
  .row { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-top: 10px; }
  button {
    font: inherit; font-weight: 700; font-size: 13px; color: #fff; background: var(--accent);
    border: 0; border-radius: 999px; padding: 9px 18px; cursor: pointer;
  }
  button.red { background: #dc2626; }
  button.ghost { background: rgba(255,255,255,.08); color: var(--ink2); }
  button[disabled] { opacity: .35; cursor: not-allowed; }
  .note { font-size: 12px; color: var(--mut); }
  .msg { display: none; margin-top: 12px; padding: 10px 14px; border-radius: 10px; font-size: 13px; word-break: break-word; }
  .msg.on { display: block; }
  .msg.err  { background: rgba(239,68,68,.13);  border: 1px solid rgba(239,68,68,.45);  color: #fecaca; }
  .msg.ok   { background: rgba(34,197,94,.13);  border: 1px solid rgba(34,197,94,.45);  color: #bbf7d0; }
  .msg.warn { background: rgba(250,178,25,.11); border: 1px solid rgba(250,178,25,.45); color: #ffe2a3; }
  table { width: 100%; border-collapse: collapse; }
  td { padding: 7px 0; border-bottom: 1px solid var(--line); vertical-align: top; font-size: 13px; }
  tr:last-child td { border-bottom: 0; }
  td.k { width: 170px; color: var(--mut); text-transform: uppercase; font-size: 12px; letter-spacing: .05em; padding-top: 8px; }
  td.v { overflow-wrap: anywhere; }
  .mono { font-family: Consolas, Menlo, monospace; font-size: 12.5px; }
  .badge { display: inline-block; padding: 2px 9px; border-radius: 999px; font-size: 12px; font-weight: 700; margin-right: 6px; }
  .badge.up { background: rgba(34,197,94,.16);  color: #86efac; }
  .badge.dn { background: rgba(239,68,68,.16);  color: #fca5a5; }
  .badge.wt { background: rgba(250,178,25,.16); color: #ffd77a; }
  .act { padding: 6px 10px; border-radius: 8px; background: rgba(255,255,255,.05); margin-bottom: 6px; }
  .act small { color: var(--mut); font-size: 12px; }
  .tiers { display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px; }
  .tier { background: rgba(255,255,255,.05); border: 1px solid transparent; border-radius: 10px; padding: 10px 12px; cursor: pointer; }
  .tier:hover { border-color: var(--accent); }
  .tier span { display: block; font-size: 12px; color: var(--mut); text-transform: uppercase; letter-spacing: .05em; }
  .tier b { display: block; font-size: 20px; margin: 2px 0; }
  .tier small { color: var(--mut); font-size: 12px; }
  label.confirm { display: flex; gap: 8px; align-items: center; font-size: 13px; color: var(--ink2); cursor: pointer; }
  #preview, #result { display: none; }
  @media (max-width: 640px) { .tiers { grid-template-columns: 1fr; } td.k { width: 110px; } .status { margin-left: 0; } }
</style>
</head>
<body>
<div class="wrap">

  <header>
    <h1>HACASH SEND TX</h1>
    <span class="note">broadcast a signed transaction through your own full node</span>
    <span class="status"><span class="dot" id="ndot"></span><span id="ntxt">connecting to node ...</span></span>
  </header>
  __REMOTE_NOTE__

  <div class="card">
    <h2>Fee to enter in the offline wallet &middot; standard HAC transfer</h2>
    <div class="tiers">
      <div class="tier" data-k="min"><span>Minimum</span><b id="fmin">...</b><small>lowest fee a default node accepts</small></div>
      <div class="tier" data-k="recommended"><span>Recommended</span><b id="frec">...</b><small>minimum + 25 % margin</small></div>
      <div class="tier" data-k="high"><span>High priority</span><b id="fhigh">...</b><small>2x, for times when blocks are full</small></div>
    </div>
    <div class="note" id="fnote" style="margin-top:8px"></div>
  </div>

  <div class="card">
    <h2>1 &middot; Signed transaction body (txbody)</h2>
    <textarea id="tx" spellcheck="false" autocomplete="off" placeholder="Paste the hex txbody from the offline wallet here ..."></textarea>
    <div class="row">
      <button id="bcheck">Check transaction</button>
      <button id="bclear" class="ghost">Clear</button>
      <span class="note">Only a signed transaction belongs here. Never paste a private key, password or mnemonic.</span>
    </div>
    <div class="msg" id="m1"></div>
  </div>

  <div class="card" id="preview">
    <h2>2 &middot; Preview &mdash; what this transaction does</h2>
    <table id="ptab"></table>
    <div class="msg" id="m2"></div>
    <div class="row">
      <label class="confirm"><input type="checkbox" id="agree"> I checked the recipient, the amount and the fee above.</label>
    </div>
    <div class="row">
      <button id="bsend" class="red" disabled>Broadcast to network</button>
      <span class="note">A broadcast transaction cannot be taken back.</span>
    </div>
  </div>

  <div class="card" id="result">
    <h2>3 &middot; Result</h2>
    <table id="rtab"></table>
    <div class="msg" id="m3"></div>
  </div>

  <div class="note">
    Hacash Send TX __VERSION__ &middot; node: <span class="mono">__NODE_URL__</span><br>
    Nothing is built or signed here and no keys are involved. The page talks only to the local helper,
    and the helper talks only to the node above: check &rarr; submit &rarr; status. The preview is that
    node's description of the transaction; a signed transaction cannot be changed by the node or by
    this page. All times are UTC.
  </div>

</div>
<script>
'use strict';

// ---------- small helpers ----------
const $ = id => document.getElementById(id);

function clean(text) {                       // strip whitespace, lower-case, drop a leading 0x
  const s = text.replace(/\s+/g, '').toLowerCase();
  return s.startsWith('0x') ? s.slice(2) : s;
}
function msg(id, kind, text) {               // show (or clear) a message box
  const e = $(id);
  e.className = 'msg' + (text ? ' on ' + kind : '');
  e.textContent = text || '';
}
function utc(ts) {                           // unix seconds -> DD.MM.YYYY HH:MM:SS UTC
  if (typeof ts !== 'number' || !isFinite(ts) || ts <= 0) return '-';
  const d = new Date(ts * 1000), p = n => String(n).padStart(2, '0');
  return p(d.getUTCDate()) + '.' + p(d.getUTCMonth() + 1) + '.' + d.getUTCFullYear() + ' ' +
         p(d.getUTCHours()) + ':' + p(d.getUTCMinutes()) + ':' + p(d.getUTCSeconds()) + ' UTC';
}
function row(table, key, value, mono) {      // add a "key | value" row; value is text or a DOM node
  const tr = document.createElement('tr'), k = document.createElement('td'), v = document.createElement('td');
  k.className = 'k'; k.textContent = key;
  v.className = 'v' + (mono ? ' mono' : '');
  if (value instanceof Node) v.appendChild(value); else v.textContent = value;
  tr.append(k, v); table.appendChild(tr);
  return v;
}
function badge(kind, text) {
  const s = document.createElement('span');
  s.className = 'badge ' + kind; s.textContent = text;
  return s;
}

// ---------- talking to the node (through the local helper, see ALLOWED in the .py file) ----------
async function node(method, path, params, body) {
  const query = params ? '?' + new URLSearchParams(params) : '';
  const options = { method: method, cache: 'no-store', headers: { 'X-Hacash-Send': '1' } };
  if (method === 'POST') {
    options.headers['Content-Type'] = 'text/plain';
    options.body = body;
  }
  const response = await fetch('/node' + path + query, options);
  let json = null;
  try { json = await response.json(); } catch (e) { /* handled below */ }
  if (json === null || typeof json !== 'object' || Array.isArray(json)) {
    throw new Error('HTTP ' + response.status + ' without a JSON object as answer');
  }
  json.http = response.status;               // 200 = the node's own answer; anything else comes from the helper
  return json;
}

// ---------- fees ----------
// The node prices a transaction by "fee purity" = fee per byte. All arithmetic here is in
// whole numbers of 10^-16 HAC (Hacash unit 232; 1 HAC = 1 "mei" = unit 248).
// FLOOR_PER_BYTE is the default node minimum, 0.0001 HAC per 166 bytes (fullnode v1.4.0,
// app/src/fullnode/config.rs: min_fee_purity = 6_024 * 1_000_000). A node operator can
// set a different minimum, so the levels are an estimate.
// The node's own number is "feasible" from GET /query/fee/average: its suggested fee for a
// transaction of the given size (API documentation, section 3.9).
const FLOOR_PER_BYTE = 6024000000n;
const UNITS_PER_HAC = 10n ** 16n;
const STANDARD_TRANSFER_BYTES = 166;

function ceil2(x) {                          // round UP to 2 significant digits
  const digits = x.toString().length;
  if (digits <= 2) return x;
  const step = 10n ** BigInt(digits - 2);
  return ((x + step - 1n) / step) * step;
}
function unitsToHac(x) {                     // BigInt units -> "0.00013"
  const s = x.toString().padStart(17, '0');
  const whole = s.slice(0, -16), frac = s.slice(-16).replace(/0+$/, '');
  return frac ? whole + '.' + frac : whole;
}
function hacToUnits(text) {                  // "0.0001" -> BigInt units (null if not a plain number)
  const m = /^(\d+)(?:\.(\d+))?$/.exec(String(text));
  if (!m) return null;
  return BigInt(m[1]) * UNITS_PER_HAC + BigInt((m[2] || '').padEnd(16, '0').slice(0, 16));
}
async function feeTiers(bytes) {
  const j = await node('GET', '/query/fee/average', { unit: 'mei', consumption: String(bytes) });
  if (j.ret !== 0) throw new Error(j.err || 'fee query failed');
  const suggested = hacToUnits(j.feasible);              // the node's suggested fee for this size
  if (suggested === null) throw new Error('unexpected fee answer from node');
  const floor = FLOOR_PER_BYTE * BigInt(bytes);
  const base = suggested > floor ? suggested : floor;
  const withMargin = floor * 125n / 100n;
  return {
    bytes: bytes,
    busy: suggested * 100n > floor * 102n,               // the node suggests more than the floor
    floor: floor,
    min: ceil2(floor),
    recommended: ceil2(withMargin > base ? withMargin : base),
    high: ceil2(base * 2n),
  };
}
async function loadStandardFees() {
  try {
    const t = await feeTiers(STANDARD_TRANSFER_BYTES);
    $('fmin').textContent = unitsToHac(t.min);
    $('frec').textContent = unitsToHac(t.recommended);
    $('fhigh').textContent = unitsToHac(t.high);
    $('fnote').textContent = 'Values in HAC for a ' + t.bytes + '-byte transfer; click one to copy it. ' + (t.busy
      ? 'Blocks are busy: the levels follow the fees recently paid on chain.'
      : 'Blocks are not full: the minimum is enough for the next block.') +
      ' Larger transactions need more - the preview below shows the levels for the exact size.';
  } catch (e) {
    $('fnote').textContent = 'Fee levels unavailable: ' + e.message;
  }
}
document.querySelectorAll('.tier').forEach(tier => {
  tier.onclick = async () => {
    const b = tier.querySelector('b');
    if (!/^[\d.]+$/.test(b.textContent)) return;
    try { await navigator.clipboard.writeText(b.textContent); } catch (e) { return; }
    const small = tier.querySelector('small'), old = small.textContent;
    small.textContent = 'copied'; setTimeout(() => { small.textContent = old; }, 1200);
  };
});

// ---------- node status (height + age of the last block) ----------
async function refreshNode() {
  try {
    const latest = await node('GET', '/query/latest');
    if (latest.ret !== 0 || !Number.isInteger(latest.height)) throw new Error(latest.err || 'unexpected answer');
    let text = 'node height ' + latest.height, kind = 'ok';
    const block = await node('GET', '/query/block/intro', { height: String(latest.height), unit: 'mei' });
    if (block.ret === 0 && typeof block.timestamp === 'number') {
      const minutes = Math.max(0, Math.round((Date.now() / 1000 - block.timestamp) / 60));
      text += ' · last block ' + minutes + ' min ago';
      if (minutes > 30) { kind = 'warn'; text += ' - node may be out of sync'; }
    }
    $('ndot').className = 'dot ' + kind; $('ntxt').textContent = text;
  } catch (e) {
    $('ndot').className = 'dot bad'; $('ntxt').textContent = 'node not reachable: ' + e.message;
  }
}

// ---------- status of one transaction ----------
async function txStatus(hash) {
  const j = await node('GET', '/query/transaction', { hash: hash, unit: 'mei' });
  if (j.ret === 0 && j.hash !== hash) return { state: 'unknown', err: 'the node answered for a different transaction' };
  if (j.ret === 0 && j.block !== undefined && j.block !== null) {
    if (typeof j.block !== 'object' || !Number.isInteger(j.block.height) || j.block.height < 1) {
      return { state: 'unknown', err: 'unreadable block information' };
    }
    return { state: 'confirmed', height: j.block.height, time: j.block.timestamp,
             confirm: Number.isInteger(j.confirm) ? j.confirm : null, hashWithFee: j.hash_with_fee };
  }
  if (j.ret === 0) return { state: 'pending', hashWithFee: j.hash_with_fee };
  if (typeof j.ret === 'number' && /not found/i.test(String(j.err || ''))) return { state: 'not_found' };
  return { state: 'unknown', err: j.err || 'unexpected answer' };
}

// ---------- what a usable /util/transaction/check answer must contain ----------
// Fields the node reports for the plain transfer actions (kinds and names as in fullnode v1.4.0,
// protocol/src/codec/action/transfer.rs). For these the preview must name every party and the amount.
const TRANSFER_FIELDS = {
  1: ['to', 'hacash'],      13: ['from', 'hacash'],    14: ['from', 'to', 'hacash'],
  10: ['to', 'satoshi'],    11: ['from', 'satoshi'],   12: ['from', 'to', 'satoshi'],
  17: ['to', 'asset'],      18: ['from', 'asset'],     19: ['from', 'to', 'asset'],
  5: ['to', 'diamond'],     6: ['from', 'to', 'diamonds'],
  7: ['to', 'diamonds'],    8: ['from', 'diamonds'],
};
function present(v) { return v !== undefined && v !== null && v !== ''; }

function incompleteAnswer(t) {               // returns '' when complete, else what is missing
  if (!/^[0-9a-f]{64}$/.test(String(t.hash))) return 'no transaction hash';
  if (typeof t.main_address !== 'string' || !t.main_address) return 'no paying address';
  if (typeof t.fee !== 'string' || !t.fee) return 'no fee';
  if (!Number.isInteger(t.type)) return 'no transaction type';
  if (typeof t.timestamp !== 'number') return 'no timestamp';
  if (!Array.isArray(t.signatures) || !t.signatures.length) return 'no signature list';
  for (const s of t.signatures) {
    if (!s || typeof s !== 'object' || typeof s.address !== 'string' || !s.address ||
        typeof s.complete !== 'boolean') return 'an unreadable signature entry';
  }
  if (!Array.isArray(t.actions) || !t.actions.length) return 'no actions';
  if (!Number.isInteger(t.action) || t.action !== t.actions.length) return 'action list does not match the action count';
  for (const a of t.actions) {
    if (!a || typeof a !== 'object') return 'an unreadable action';
    const detail = (a.action && typeof a.action === 'object') ? a.action : a;
    if (!Number.isInteger(detail.kind)) return 'an action without a kind';
    const fields = TRANSFER_FIELDS[detail.kind];
    if (fields) {
      for (const f of fields) if (!present(detail[f])) return 'a transfer without "' + f + '"';
    } else if (typeof a.description !== 'string' || !a.description) {
      return 'an action of kind ' + detail.kind + ' without a description';
    }
  }
  return '';
}

// ---------- step 1: check ----------
let checked = null;      // { hex, hash, signed, onChain, sent } of the last successfully checked txbody
let pollTimer = null;
let checkRun = 0;        // increases whenever the input changes; answers for an older run are dropped

function reset() {       // forget the checked transaction and hide its preview
  checkRun++;
  checked = null;
  $('preview').style.display = 'none';
  $('agree').checked = false; $('bsend').disabled = true;
  msg('m1'); msg('m2');
}
function updateSendButton() {
  $('bsend').disabled = !(checked && checked.signed && !checked.onChain && !checked.sent &&
                          !checked.sending && $('agree').checked);
}
function lock(on) {      // while a submit is waiting for its answer nothing else can be started
  $('tx').disabled = on; $('bcheck').disabled = on; $('bclear').disabled = on; $('agree').disabled = on;
}
$('agree').onchange = updateSendButton;
$('tx').addEventListener('input', () => { if (!checked || clean($('tx').value) !== checked.hex) reset(); });
$('bclear').onclick = () => { $('tx').value = ''; reset(); clearResult(); };

$('bcheck').onclick = async () => {
  reset();
  const hex = clean($('tx').value);
  if (!hex) return msg('m1', 'err', 'Paste the transaction body first.');
  if (hex.length % 2 || /[^0-9a-f]/.test(hex)) return msg('m1', 'err', 'This is not valid hex. Copy the whole txbody again.');
  if (hex.length < 200) return msg('m1', 'err', 'Too short to be a signed transaction (under 100 bytes). ' +
    'Nothing was sent to the node. If this was a private key, it does not belong here.');
  $('bcheck').disabled = true;
  const run = checkRun;                      // if the input changes meanwhile, this run is abandoned
  try {
    const t = await node('POST', '/util/transaction/check',
      { hexbody: 'true', unit: 'mei', description: 'true', signature: 'true' }, hex);
    if (run !== checkRun) return;
    if (t.ret !== 0) return msg('m1', 'err', 'Node rejected the transaction body: ' + (t.err || 'unknown error'));
    const missing = incompleteAnswer(t);
    if (missing) return msg('m1', 'err', "The node's answer is incomplete (" + missing + '). ' +
      'Without a full preview nothing can be sent from this page.');

    const table = document.createElement('table');   // built off-screen, shown only when complete
    const warnings = [];
    row(table, 'Tx hash', t.hash, true);
    row(table, 'From (pays fee)', t.main_address, true);

    // fee and how it compares to the levels for this exact size
    row(table, 'Fee', t.fee + ' HAC');
    if (t.type === 3) {
      row(table, 'Fee check', 'not estimated for type 3 transactions (priced by billing size); the node decides on submit');
    } else try {
      // "fee_got" is the part of the fee the node counts when it prices the transaction
      const tiers = await feeTiers(hex.length / 2), fee = hacToUnits(t.fee_got !== undefined ? t.fee_got : t.fee);
      if (fee === null) {
        row(table, 'Fee check', 'unavailable: unexpected fee format');
      } else {
        const level = fee < tiers.floor ? ['dn', 'below node minimum']
                    : fee < tiers.recommended ? ['wt', 'minimum']
                    : fee < tiers.high ? ['up', 'recommended'] : ['up', 'high priority'];
        const line = document.createElement('div');
        line.appendChild(badge(level[0], level[1]));
        line.appendChild(document.createTextNode('for this size (' + tiers.bytes + ' bytes): min ' + unitsToHac(tiers.min) +
          ' / recommended ' + unitsToHac(tiers.recommended) + ' / high ' + unitsToHac(tiers.high) + ' HAC'));
        row(table, 'Fee check', line);
        if (level[0] === 'dn') warnings.push('The fee is below the default node minimum for this size (' + unitsToHac(tiers.min) +
          ' HAC). The node will most likely refuse it. Sign the transaction again with a higher fee.');
      }
    } catch (e) { row(table, 'Fee check', 'unavailable: ' + e.message); }

    row(table, 'Created', utc(t.timestamp));
    row(table, 'Type', String(t.type));

    // what the transaction does, in the node's own words
    const actions = document.createElement('div');
    (t.actions || []).forEach((a, i) => {
      const box = document.createElement('div'); box.className = 'act';
      const detail = (a.action && typeof a.action === 'object') ? a.action : a;   // wrapped or flat
      box.appendChild(document.createTextNode((i + 1) + '. ' + (a.description || 'action kind ' + detail.kind)));
      const raw = document.createElement('small'); raw.className = 'mono';
      raw.textContent = JSON.stringify(detail);
      box.appendChild(document.createElement('br')); box.appendChild(raw);
      actions.appendChild(box);
    });
    row(table, 'Actions (' + (t.actions || []).length + ')', actions);

    // signatures
    const signatures = document.createElement('div');
    let signed = (t.signatures || []).length > 0;
    (t.signatures || []).forEach(s => {
      const line = document.createElement('div'); line.className = 'mono';
      const complete = s.complete === true;   // only a real boolean true counts as signed
      line.appendChild(badge(complete ? 'up' : 'dn', complete ? 'signed' : 'missing'));
      line.appendChild(document.createTextNode(s.address));
      signatures.appendChild(line);
      if (!complete) signed = false;
    });
    row(table, 'Signatures', signatures);
    if (!signed) warnings.push('Not every required signature is present. The node will refuse this transaction.');

    // balance of the paying address
    try {
      const b = await node('GET', '/query/balance', { address: t.main_address, unit: 'mei' });
      const x = (b.ret === 0 && Array.isArray(b.list)) ? b.list[0] : null;
      if (x && typeof x.hacash === 'string') {
        row(table, 'Sender balance', x.hacash + ' HAC · ' + (Number.isInteger(x.diamond) ? x.diamond : '?') +
          ' HACD · ' + (Number.isInteger(x.satoshi) ? x.satoshi : '?') + ' sat');
      } else {
        row(table, 'Sender balance', 'unavailable');
      }
    } catch (e) { row(table, 'Sender balance', 'unavailable'); }   // informational only

    // is it on chain or in the pool already?
    let onChain = false;
    const statusCell = row(table, 'Chain status', 'unknown');
    try {
      const s = await txStatus(t.hash);
      if (s.state === 'confirmed') {
        onChain = true;
        statusCell.textContent = 'already confirmed in block ' + s.height + ' (' + utc(s.time) + ')';
        warnings.push('This transaction is already on chain. There is nothing to send.');
      } else if (s.state === 'pending') {
        statusCell.textContent = "already in this node's pool, waiting for a block " +
          '(the same transaction signed again with a higher fee replaces it)';
      } else if (s.state === 'not_found') {
        statusCell.textContent = 'not sent yet';
      }
    } catch (e) { /* shown again after submit */ }

    if (run !== checkRun) return;
    $('ptab').replaceChildren(...Array.from(table.children));
    checked = { hex: hex, hash: t.hash, hashWithFee: t.hash_with_fee, signed: signed, onChain: onChain,
                sending: false, sent: false, statusCell: statusCell };
    $('preview').style.display = 'block';
    if (warnings.length) msg('m2', 'warn', warnings.join(' '));
    updateSendButton();
  } catch (e) {
    msg('m1', 'err', 'Could not check the transaction: ' + e.message);
  } finally {
    $('bcheck').disabled = false;
  }
};

// ---------- step 2: broadcast ----------
$('bsend').onclick = async () => {
  if (!checked || checked.sending || checked.sent) return;
  const tx = checked;
  tx.sending = true;
  updateSendButton();
  lock(true);
  clearResult();                             // a card from an earlier broadcast must not stay next to this one
  let j = null, problem = '';
  try { j = await node('POST', '/submit/transaction', { hexbody: 'true' }, tx.hex); } catch (e) { problem = e.message; }
  tx.sending = false;
  lock(false);

  const answered = j && j.http === 200;                // the node itself answered, not the helper
  if (answered && j.ret === 0 && j.hash === tx.hash) { // accepted, and it is the previewed transaction
    tx.sent = true;
    tx.statusCell.textContent = 'sent - see the result below';
    msg('m2', 'ok', 'Accepted by the node.');
    return showResult(tx);
  }
  if (answered && j.ret === 0 && typeof j.hash === 'string' && j.hash) {   // accepted under another hash: stop
    tx.sent = true;
    tx.statusCell.textContent = 'accepted by the node under a different hash';
    return msg('m2', 'err', 'The node accepted a transaction but reports hash ' + j.hash +
      ' instead of the previewed ' + tx.hash + '. Its status is not followed. Check both hashes on a node you trust.');
  }
  $('agree').checked = false;
  updateSendButton();
  if (answered && typeof j.ret === 'number' && j.ret !== 0) {              // a clear "no" from the node
    return msg('m2', 'err', 'Node refused the transaction: ' + (j.err || 'error code ' + j.ret));
  }
  if (j && j.http >= 400 && j.http < 500) {            // stopped by the local helper, never forwarded
    return msg('m2', 'err', 'Not sent: ' + (j.err || 'refused by the local helper'));
  }
  // Anything else (timeout, connection lost, incomplete answer): the node may or may not have taken it.
  const why = problem || (j && j.err) || 'the answer from the node was incomplete';
  msg('m2', 'warn', 'Outcome unknown: ' + why + '. The transaction may have been accepted. ' +
    'Its status is followed below. Do not sign a new transaction for this payment until it is clear.');
  showResult(tx);
};

// ---------- step 3: result, refreshed every 10 seconds until 6 blocks are on top ----------
let resultRun = 0;       // increases with every broadcast; an older result card stops updating

function clearResult() {
  resultRun++;
  if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
  $('result').style.display = 'none'; msg('m3');
}
function showResult(tx) {
  const hash = tx.hash;
  clearResult();
  const run = resultRun;
  let busy = false;        // never let two status queries overlap
  $('result').style.display = 'block';
  const render = async () => {
    if (busy) return;
    busy = true;
    let s;
    try { s = await txStatus(hash); } catch (e) { s = { state: 'unknown', err: e.message }; }
    busy = false;
    if (run !== resultRun) return;
    const table = $('rtab'); table.textContent = '';
    row(table, 'Tx hash', hash, true);
    const state = document.createElement('div');
    if (s.state === 'confirmed') {
      state.appendChild(badge('up', 'confirmed'));
      state.appendChild(document.createTextNode('block ' + s.height + ' · ' + utc(s.time) +
        (s.confirm === null ? '' : ' · ' + s.confirm + ' block(s) on top')));
      if (s.confirm !== null && s.confirm >= 6 && pollTimer) { clearInterval(pollTimer); pollTimer = null; }
      msg('m3', 'ok', 'The transaction is on chain.');
    } else if (s.state === 'pending') {
      state.appendChild(badge('wt', 'pending'));
      state.appendChild(document.createTextNode("in the node's pool, waiting for the next block (about 5 minutes on average)"));
    } else if (s.state === 'not_found') {
      state.appendChild(badge('dn', 'not found'));
      state.appendChild(document.createTextNode("not in this node's pool or chain"));
    } else {
      state.appendChild(badge('wt', 'unknown'));
      state.appendChild(document.createTextNode(s.err || 'no answer from node'));
    }
    row(table, 'Status', state);
    if (s.hashWithFee && tx.hashWithFee && s.hashWithFee !== tx.hashWithFee) {
      row(table, 'Note', 'The node holds this transaction with a different fee than the one previewed (hash_with_fee differs).');
    }
    row(table, 'Checked at', utc(Math.floor(Date.now() / 1000)));
  };
  render();
  pollTimer = setInterval(render, 10000);
}

// ---------- start ----------
refreshNode(); setInterval(refreshNode, 20000);
loadStandardFees();
</script>
</body>
</html>
"""


if __name__ == "__main__":
    main()
