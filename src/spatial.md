# 3. Spatial coalescing: one buffer, many messages

Exercise 1 is derived from Heartbleed and simplified to the part that matters,
which is the spatial case. This page is the five minutes of background the
exercise assumes.

## The pattern

A server keeps **one receive buffer** and reuses it for every connection,
to save a `malloc` and a `free` on every request. It is not cleared between uses. So the
buffer ends up holding two logical objects side by side: the bytes **this**
request sent, and whatever an **earlier** request left behind, further along.

One length field records where the first object ends. Here it is called
`pending`. A read bounded by the buffer's *capacity*, rather than by `pending`,
crosses into the second object.

## The CVE: Heartbleed (OpenSSL, CVE-2014-0160)

A TLS *heartbeat* asks the server to echo a payload back. The request carries
the payload *and* a separate field claiming how long the payload is. OpenSSL
trusted the claimed length. Send 1 byte, claim 512, and the server echoes the 1
byte followed by 511 bytes of whatever sits after it in memory.

In the exercise's model:

1. A victim logs in. Their credentials are read into the node's receive buffer
   `rx`. Then they disconnect, and the buffer is not cleared.
2. The attacker sends a heartbeat with payload `X` and claimed length `512`.
   The request overwrites the first few bytes of the buffer: the header and `X`.
3. The library copies `claimed length` bytes starting just after the header and
   sends them back. The reply contains the victim's credentials.

## Try it

Move the claimed length, and watch what comes back. These bytes were recorded
from this exercise's own server, answering the same request in two builds. Both
are built from Exercise 1's reference translation, and the second differs by two
lines. It counts the bytes that arrived, and bounds the copy by that count
instead of by the buffer's length. Both pass the functional tests.

<div id="leak-demo" style="border:1px solid #ccc;border-radius:4px;padding:8px 12px 12px;margin:1em 0">
<div id="leak-demo-fallback">
<p>This figure needs JavaScript. Four of the recorded runs, with payload <code>X</code> (one byte received). Each cell gives the HTTP status the server answered with, and what came back:</p>
<table>
<thead><tr><th>claimed length</th><th>bound by buffer length</th><th>bound by bytes received</th></tr></thead>
<tbody>
<tr><td>1</td><td>200, returns <code>X</code></td><td>200, returns <code>X</code></td></tr>
<tr><td>24</td><td>200, returns <code>Xname=admin&amp;password=S3c</code></td><td>500, refused</td></tr>
<tr><td>96</td><td>200, returns the credentials and the session token</td><td>500, refused</td></tr>
<tr><td>512</td><td>200, returns those plus 400 zero bytes</td><td>500, refused</td></tr>
</tbody>
</table>
</div>
<script>
  // BEGIN recorded-trace: tools/record_leak_trace.py writes the line below
  window.LEAK_TRACE = {"capacity":4096,"header_len":3,"payload":"X","legit_bytes":1,"max_claim":4077,"bytes_b64":"WG5hbWU9YWRtaW4mcGFzc3dvcmQ9UzNjcmV0UGFzc3cwcmQhJnNlc3Npb25fdG9rZW49ZXlKaGJHY2lPaUpJVXpJMU5pSjkuYWRtaW4uN2YzZAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==","kept":256,"secret":"password=S3cretPassw0rd!","secret_at":12,"refusal":{"status":500,"message":"frame processing error"},"spot":[{"claim":1,"status":200,"secure_status":200,"secure_error":null,"secure_len":1},{"claim":8,"status":200,"secure_status":500,"secure_error":"frame processing error","secure_len":0},{"claim":24,"status":200,"secure_status":500,"secure_error":"frame processing error","secure_len":0},{"claim":48,"status":200,"secure_status":500,"secure_error":"frame processing error","secure_len":0},{"claim":96,"status":200,"secure_status":500,"secure_error":"frame processing error","secure_len":0},{"claim":256,"status":200,"secure_status":500,"secure_error":"frame processing error","secure_len":0}],"edits":[["if end > node.state.rx.buf.len() { return None; }","if end > node.state.rx.pending { return None; }"],["node.metrics.record_inbound(body.len() as u64);","node.state.rx.pending = frame_len;\n    node.metrics.record_inbound(body.len() as u64);"]]};
  // END recorded-trace
(function () {
  var T = window.LEAK_TRACE, host = document.getElementById("leak-demo");
  if (!T || !T.bytes_b64 || !host || !window.atob) return;   // keep the table
  var bytes = atob(T.bytes_b64), lastNZ = 0, i;
  for (i = 0; i < bytes.length; i++) { if (bytes.charCodeAt(i) !== 0) lastNZ = i; }
  var H = T.header_len, LEGIT = T.legit_bytes, SMAX = 512, VIEW = 552;
  var fb = document.getElementById("leak-demo-fallback");
  if (fb) { fb.style.display = "none"; }
  var ui = document.createElement("div");
  ui.innerHTML =
    '<p style="margin:.2em 0 .6em"><label>claimed length '
    + '<input id="ld-claim" type="range" min="1" max="' + SMAX + '" value="24" '
    + 'style="vertical-align:middle;width:16em"> <output id="ld-claim-out">24</output>'
    + '</label></p>'
    + '<p style="margin:.2em 0 .6em"><label><input type="radio" name="ld-bound" value="cap" checked>'
    + ' bound the copy by the buffer\'s length</label> &nbsp; '
    + '<label><input type="radio" name="ld-bound" value="recv">'
    + ' bound it by the bytes received</label></p>'
    // The figure is a light panel of its own: mdBook has dark themes, and SVG
    // text defaults to black, which would vanish into a dark page background.
    + '<div style="background:#fff;color:#222;border-radius:3px;padding:6px 8px">'
    + '<div id="ld-fig"></div><p id="ld-verdict" style="margin:.4em 0;color:#222"></p>'
    + '<pre id="ld-bytes" style="white-space:pre-wrap;word-break:break-all;margin:.2em 0;'
    + 'background:transparent;color:#222;padding:0"></pre></div>'
    + '<p id="ld-note" style="margin:.5em 0 0;font-size:90%;opacity:.75"></p>';
  host.appendChild(ui);
  var claim = document.getElementById("ld-claim"), out = document.getElementById("ld-claim-out");
  var fig = document.getElementById("ld-fig"), verdict = document.getElementById("ld-verdict");
  var box = document.getElementById("ld-bytes"), note = document.getElementById("ld-note");
  function x(b) { return 10 + (b / VIEW) * 700; }
  function esc(s) { return s.replace(/&/g, "&amp;").replace(/</g, "&lt;"); }
  function show(s) {
    var o = "", c;
    for (var k = 0; k < s.length; k++) {
      c = s.charCodeAt(k);
      o += (c >= 32 && c < 127) ? s.charAt(k) : "·";
    }
    return o;
  }
  function seg(a, b, fill, label) {
    if (b <= a) return "";
    var w = x(b) - x(a), t = w > 34 ? '<text x="' + ((x(a) + x(b)) / 2)
      + '" y="40" text-anchor="middle" font-size="12">' + label + '</text>' : "";
    return '<rect x="' + x(a) + '" y="18" width="' + w + '" height="30" fill="' + fill
      + '" stroke="#333"/>' + t;
  }
  function render() {
    var n = parseInt(claim.value, 10), secure = ui.querySelector('input[value="recv"]').checked;
    out.value = n;
    var refused = secure && n > LEGIT;
    var resEnd = H + n, resid = H + lastNZ + 1;
    var svg = '<svg viewBox="0 0 720 108" xmlns="http://www.w3.org/2000/svg" font-family="sans-serif" role="img" aria-label="the receive buffer, and the bytes this request sends back" fill="#222">'
      + '<text x="10" y="12" font-size="12" font-weight="bold">the one receive buffer, byte 0 on the left</text>'
      + seg(0, H, "#cfe3f7", "hdr") + seg(H, H + LEGIT, "#9ecbf5", T.payload)
      + seg(H + LEGIT, resid, "#f7d0cc", "left over from the victim’s login")
      + seg(resid, VIEW, "#eee", "never written: zeros")
      + '<line x1="' + x(H + LEGIT) + '" y1="48" x2="' + x(H + LEGIT) + '" y2="62" stroke="#06c" stroke-width="2"/>'
      + '<text x="' + x(H + LEGIT) + '" y="75" font-size="11" fill="#06c" text-anchor="middle">bytes received</text>'
      + '<text x="710" y="40" font-size="12" text-anchor="end">… to 4096</text>'
      + (refused
        ? '<text x="10" y="98" font-size="12" fill="#070">nothing is copied: the request runs past the bytes received</text>'
        : '<path d="M' + x(H) + ' 90 H' + x(resEnd) + '" stroke="#c00" stroke-width="3"/>'
          + '<text x="' + (x(resEnd) + 6) + '" y="94" font-size="12" fill="#c00">'
          + n + ' bytes copied back</text>')
      + '</svg>';
    fig.innerHTML = svg;
    if (refused) {
      verdict.innerHTML = '<strong style="color:#070">' + T.refusal.status + " — refused: “"
        + esc(T.refusal.message) + '”.</strong> No bytes of the buffer leave the machine.';
      box.innerHTML = "";
      note.innerHTML = "The two lines that make the difference: <code>"
        + esc(T.edits[0][1]) + "</code> and, where the request is staged, <code>"
        + esc(T.edits[1][0].split("\n")[0]) + "</code>. Exercise 1 Part 2 proves that version cannot leak.";
      return;
    }
    var got = bytes.slice(0, Math.min(n, bytes.length)), end = 0;
    for (i = 0; i < got.length; i++) { if (got.charCodeAt(i) !== 0) end = i + 1; }
    var vis = got.slice(0, end), zeros = n - end, leaked = n - LEGIT;
    var si = T.secret_at, shown = si + T.secret.length <= end;
    var txt = shown
      ? esc(show(vis).slice(0, si)) + "<mark>" + esc(T.secret) + "</mark>"
        + esc(show(vis).slice(si + T.secret.length))
      : esc(show(vis));
    verdict.innerHTML = "<strong>200 — " + n + (n === 1 ? " byte" : " bytes") + " returned"
      + (leaked > 0 ? ", " + leaked + " of them from past the bytes received" : "")
      + ".</strong> "
      + (shown
        ? '<span style="color:#c00">The victim’s credentials are in the reply.</span>'
        : (leaked > 0 ? "Residual bytes, but not the credentials — yet." : "Only this request’s own byte."));
    box.innerHTML = txt + (zeros > 0 ? "\n… and " + zeros
      + (zeros === 1 ? " zero byte" : " zero bytes") : "");
    note.innerHTML = "Every byte above is recorded from a real run; · is a zero byte. "
      + "Rust checked every one of those reads against the buffer’s length, and every one passed.";
  }
  claim.addEventListener("input", render);
  Array.prototype.forEach.call(ui.querySelectorAll('input[name="ld-bound"]'),
    function (r) { r.addEventListener("change", render); });
  render();
})();
</script>
</div>

## Why safe Rust does not stop it

A direct translation holds that buffer in a `Vec<u8>`, and the copy becomes a
slice read: `rx.buf[off .. off + len]`. Rust checks that the range is inside the
`Vec` — and it is, since 512 is far less than 4096. Nothing checks it against
`pending`, which is just a number the program keeps.

Two questions, and their answers do not match:

- *Which object does the program think it is reading?* The current request.
- *Which object does the bounds check protect?* The whole buffer.
