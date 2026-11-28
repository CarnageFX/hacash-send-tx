# Hacash Send TX

Broadcast an **already signed** Hacash transaction (the `txbody` hex from an offline
wallet) through **your own full node**, with a preview of what it does before you send it.

One Python file, standard library only, MIT licensed. No private keys are involved.

## Why

The "send tx" tool on wallet.hacash.org is a proxy in front of a full node. When that
node or proxy is down, the page answers `Request failed with status code 500` and
nothing is broadcast. Any synced full node can do the same job, including yours.

It is a small local program and not a plain `.html` file for one reason: the full node
API sends no CORS headers, so a browser page is not allowed to read the node's answers.
`hacash_send.py` serves the page on `127.0.0.1` and forwards a short, fixed list of
calls to your node.

## Run

1. Your full node is running and synced. The official release package ships with the
   HTTP API already switched on in its `hacash.config.ini`, so normally there is
   nothing to change:

   ```ini
   [server]
   enable = true
   listen_port = 8082
   ```

   Only if that section is missing or says `enable = false` (the node's built-in
   default when the key is absent), add it and restart the node.

2. Python 3.8 or newer is installed (nothing else is needed).

3. Start the one file you downloaded, from the folder where you saved it:

   ```
   python3 hacash_send.py
   ```

   On Windows the command is usually `python` instead of `python3` (or `py`, if
   `python` is not found). The file is the same.
   The page opens at http://127.0.0.1:8765/ . Stop with Ctrl+C.

   Without options the node is looked for on `127.0.0.1:8082` (the default
   `listen_port`) and then on `:8081` (the port used in the API documentation).
   Options: `--node http://HOST:PORT` (any node API you trust), `--port 9000` (port of
   this page), `--no-browser`.

## Use

1. Create and sign the transaction in your offline wallet and copy the txbody.
   The panel at the top shows which fee to enter there (minimum / recommended / high).
2. Paste the txbody and press **Check transaction**. Read the preview: sender,
   recipient, amount, fee, signatures, sender balance.
3. Tick the confirmation box and press **Broadcast to network**. The result card shows
   the hash and follows the status until 6 blocks are on top of the transaction.

## What it talks to

The helper forwards only these calls to the node. Everything else is refused with
HTTP 403 (see `ALLOWED` in the source).

| Call | Purpose |
|---|---|
| `GET /query/latest` | node height |
| `GET /query/block/intro` | creation time of the last block (sync indicator) |
| `GET /query/fee/average` | the node's suggested fee for a given size |
| `GET /query/balance` | balance of the paying address |
| `GET /query/transaction` | pending / confirmed status |
| `POST /util/transaction/check` | decode the txbody for the preview |
| `POST /submit/transaction` | broadcast |

## What it never does

- It never asks for a private key, password or mnemonic. Input shorter than 100 bytes
  cannot be a signed transaction and is refused before anything is sent, so a 32-byte
  key pasted by mistake is not forwarded. `/util/transaction/sign` and
  `/operate/fee/raise` (both take a private key) are deliberately not forwarded.
- It does not build, change or sign transactions. The `set_fee` and `sign_address`
  parameters of `/util/transaction/check` are not forwarded either.
- It contacts no host other than your node. No CDN, fonts, analytics or update checks,
  and the page contains no links to other sites. The page's Content-Security-Policy
  forbids the browser to load anything from elsewhere.
- It listens on `127.0.0.1` only, checks the `Host` header (DNS rebinding) and requires
  a custom header, plus a matching `Origin` when the browser sends one, on every call
  it forwards (cross-site requests).
- It writes no files. The console log shows time, method, path and status only.

## Trust model

- **The node.** The preview is the node's own description of your transaction, so use
  a node you trust, ideally your own. A dishonest node could describe a transaction
  wrongly or not broadcast it, but neither the node nor this tool can change a signed
  transaction: only what you signed in the offline wallet can reach the chain.
- **A node that is not yours.** The node receives the whole signed transaction as
  soon as you press Check transaction and could broadcast it at that moment. Over
  plain `http://` to another machine the body also travels unencrypted. The page shows
  a warning whenever `--node` is not on this computer. Check recipient, amount and fee
  in the offline wallet before you paste anything.
- **Auto-detection.** Without `--node` the helper uses whatever answers like a node on
  `127.0.0.1:8082` or `:8081`. Pass `--node` if you want to be explicit; the address in
  use is printed at start and shown at the bottom of the page.
- **This computer.** Other programs on the same computer can already reach the node
  API directly. The helper exposes a strict subset of that API and adds no new power.
  It does not defend against malware running under your own account; nothing run on
  the same machine can.
- **Other web sites.** They cannot use the helper through your browser: requests with
  a foreign `Host` or `Origin` are refused and every forwarded call needs a header a
  foreign page cannot send.
- **Strict reading of the node.** Nothing can be sent without a complete preview:
  hash, paying address, fee, type, at least one action, every signature marked by a
  real boolean, and for the plain transfer kinds (HAC, SAT, asset, HACD) every sender
  or recipient and the amount. Other action kinds need the node's description. After a
  broadcast only `ret: 0` together with the previewed hash counts as accepted and only
  an explicit error code as refused. Anything else is reported as "Outcome unknown".

## Check it yourself

- Read `hacash_send.py`. It is one file: about 300 lines of Python and one HTML page.
- Compare the SHA-256 of your copy (`sha256sum hacash_send.py`, on Windows
  `certutil -hashfile hacash_send.py SHA256`) with a checksum you got through a
  separate channel from the publisher. The `SHA256SUMS` file shipped next to the script
  only shows that the files belong together, not where they came from.
- Open the browser developer tools (Network tab) while using it: every request goes
  to `127.0.0.1:8765`.

## Fees and limits

- The fee is fixed when you sign. If it is too low, sign again with a higher fee.
  Per the API documentation, a transaction signed again with **the same fields and
  timestamp** and only a higher fee is the same transaction (same hash): the network
  keeps the higher bid and it is paid once. A transaction with a new timestamp is a
  different transaction; if both get broadcast, both are paid.
- The fee levels are an estimate: the default node minimum (0.0001 HAC per 166 bytes)
  and the node's own suggestion from `/query/fee/average`. An operator can configure a
  different minimum; the node's answer on submit is what counts. Type 3 transactions
  are priced differently and are not estimated.
- A node that is not synced or has no peers can accept a transaction into its pool
  without getting it into a block. The header shows the age of the last block.
- If the answer to a broadcast is lost (timeout, connection dropped), the page says
  "Outcome unknown" and follows the status of that transaction. Wait for a clear
  status before signing anything new for the same payment.

## Documentation it follows

- API: https://github.com/hacash/doc/blob/main/server/fullnode_api_doc_v2.md
  (response format `ret` / `err`, `hexbody`, `unit=mei`, sections 2.1, 3.1, 3.3, 3.4,
  3.7, 3.9). `/util/transaction/check` is listed in the route map there; its
  parameters were taken from the node source.
- Config: https://github.com/hacash/fullnode/blob/main/config.md (`[server]`).

## Tested

- Hacash fullnode v1.4.0 on Ubuntu (Python 3.12, Chrome and Chromium): rejected
  inputs, malformed node answers, previews of real on-chain transactions (HAC,
  asset and HACD transfers and others), and real transfers followed to confirmation.
- An independent Windows PC running its own fullnode: the node was found
  automatically on port 8082, and a real transfer was checked and broadcast with
  version 1.3.0, received by a second, unrelated node and confirmed on chain.
- Not tested on macOS or against older node versions.

## Authors and audit

- Written by CarnageFX together with Claude Fable 5.2 (Anthropic). CarnageFX directed
  the work and tested it on his own nodes.
- Audited by GPT-6.2 Astra (OpenAI, used through ChatGPT) in five rounds of static
  source review, versions 1.0.0 to 1.3.0. Every finding was fixed or is described
  under Trust model; the last round raised no further objections.
- These are AI reviews of the source code, not a formal audit by a security firm.
  Read the code yourself before you rely on it.

## License

MIT License

Copyright (c) 2026

Permission is hereby granted, free of charge, to any person obtaining a copy of this
software and associated documentation files (the "Software"), to deal in the Software
without restriction, including without limitation the rights to use, copy, modify,
merge, publish, distribute, sublicense, and/or sell copies of the Software, and to
permit persons to whom the Software is furnished to do so, subject to the following
conditions:

The above copyright notice and this permission notice shall be included in all copies
or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED,
INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR
PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE
LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE
OR OTHER DEALINGS IN THE SOFTWARE.
