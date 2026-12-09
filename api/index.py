import sys
import os
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from flask import Flask, request, jsonify, Response

app = Flask(__name__)

MAX_SOURCE_CHARS = 20_000

HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>WraithByte</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
<style>
:root{--bg:#08080e;--surface:#0d0d1a;--surface2:#12122a;--border:#1e1e35;--accent:#a78bfa;--text:#e2e8f0;--muted:#64748b;--err:#ef4444;--ok:#22c55e}
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
body{background:var(--bg);color:var(--text);font-family:'Inter',sans-serif;height:100vh;display:flex;flex-direction:column;overflow:hidden}
header{display:flex;align-items:center;justify-content:space-between;padding:12px 24px;border-bottom:1px solid var(--border);background:var(--surface);flex-shrink:0}
.logo{display:flex;align-items:center;gap:10px;font-size:16px;font-weight:700;color:var(--accent);letter-spacing:-.02em}
.logo svg{width:22px;height:22px}
.hstatus{font-size:11px;color:var(--muted);font-family:'JetBrains Mono',monospace}
.controls{display:flex;align-items:center;gap:10px;padding:9px 24px;border-bottom:1px solid var(--border);background:var(--surface);flex-shrink:0}
.btn-p{display:flex;align-items:center;gap:7px;background:var(--accent);color:#fff;border:none;border-radius:6px;padding:8px 20px;font-family:'Inter',sans-serif;font-size:13px;font-weight:600;cursor:pointer;transition:opacity .15s,transform .1s;user-select:none}
.btn-p:hover{opacity:.9}.btn-p:active{transform:scale(.97)}.btn-p:disabled{opacity:.5;cursor:not-allowed;transform:none}
.btn-s{display:flex;align-items:center;gap:6px;background:transparent;color:var(--muted);border:1px solid var(--border);border-radius:6px;padding:7px 14px;font-family:'Inter',sans-serif;font-size:12px;font-weight:500;cursor:pointer;transition:color .15s,border-color .15s}
.btn-s:hover{color:var(--text);border-color:var(--muted)}.btn-s:disabled{opacity:.4;cursor:not-allowed}
.stats{margin-left:auto;display:flex;gap:16px}
.stat{font-size:11px;color:var(--muted);font-family:'JetBrains Mono',monospace}
.stat span{color:var(--accent);font-weight:600}
.editors{flex:1;display:grid;grid-template-columns:1fr 1fr;overflow:hidden}
.panel{display:flex;flex-direction:column;overflow:hidden}
.panel:first-child{border-right:1px solid var(--border)}
.plabel{padding:8px 16px;font-size:11px;font-weight:600;color:var(--muted);text-transform:uppercase;letter-spacing:.08em;background:var(--surface2);border-bottom:1px solid var(--border);display:flex;align-items:center;justify-content:space-between;flex-shrink:0}
.plabel .cc{font-weight:400;font-family:'JetBrains Mono',monospace;font-size:10px}
textarea{flex:1;background:var(--bg);color:var(--text);border:none;outline:none;resize:none;font-family:'JetBrains Mono',monospace;font-size:13px;line-height:1.65;padding:16px;caret-color:var(--accent);tab-size:4}
textarea::placeholder{color:var(--muted);opacity:.6}
#out{color:#94a3b8}
.sbar{display:flex;align-items:center;gap:10px;padding:6px 24px;font-size:11px;color:var(--muted);background:var(--surface);border-top:1px solid var(--border);flex-shrink:0;font-family:'JetBrains Mono',monospace}
.sdot{width:6px;height:6px;border-radius:50%;background:var(--muted);flex-shrink:0}
.sdot.ready{background:var(--ok)}.sdot.working{background:var(--accent);animation:pulse 1s ease infinite}.sdot.error{background:var(--err)}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:.3}}
@media(max-width:700px){.editors{grid-template-columns:1fr;grid-template-rows:1fr 1fr}body{overflow:auto;height:auto;min-height:100vh}.panel:first-child{border-right:none;border-bottom:1px solid var(--border)}}
</style>
</head>
<body>
<header>
  <div class="logo">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
      <path d="M12 2L2 7l10 5 10-5-10-5z"/><path d="M2 17l10 5 10-5"/><path d="M2 12l10 5 10-5"/>
    </svg>
    WraithByte
  </div>
  <div class="hstatus">v2 &middot; dual-vm &middot; polymorphic</div>
</header>

<div class="controls">
  <button class="btn-p" id="obf-btn" onclick="run()">
    <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><polygon points="5 3 19 12 5 21 5 3"/></svg>
    Obfuscate
  </button>
  <button class="btn-s" id="copy-btn" onclick="copyOut()" disabled>
    <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
    Copy
  </button>
  <button class="btn-s" id="dl-btn" onclick="dlOut()" disabled>
    <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>
    Download
  </button>
  <div class="stats">
    <div class="stat">size: <span id="s-size">&mdash;</span></div>
    <div class="stat">time: <span id="s-time">&mdash;</span></div>
  </div>
</div>

<div class="editors">
  <div class="panel">
    <div class="plabel"><span>Source</span><span class="cc" id="src-cc">0 chars</span></div>
    <textarea id="src" placeholder="-- Paste your Luau / Lua source here..." spellcheck="false" oninput="srcInput()"></textarea>
  </div>
  <div class="panel">
    <div class="plabel"><span>Output</span><span class="cc" id="out-cc">&mdash;</span></div>
    <textarea id="out" readonly placeholder="-- Obfuscated output will appear here..." spellcheck="false"></textarea>
  </div>
</div>

<div class="sbar">
  <div class="sdot ready" id="sdot"></div>
  <span id="stxt">Ready &mdash; Ctrl+Enter to obfuscate</span>
</div>

<script>
var output='';
function srcInput(){document.getElementById('src-cc').textContent=document.getElementById('src').value.length.toLocaleString()+' chars'}
function setStatus(s,t){document.getElementById('sdot').className='sdot '+s;document.getElementById('stxt').textContent=t}
async function run(){
  var src=document.getElementById('src').value.trim();
  if(!src){setStatus('error','No source code');return}
  var btn=document.getElementById('obf-btn');
  btn.disabled=true;
  setStatus('working','Compiling...');
  document.getElementById('out').value='';
  document.getElementById('copy-btn').disabled=true;
  document.getElementById('dl-btn').disabled=true;
  document.getElementById('s-size').textContent='—';
  document.getElementById('s-time').textContent='—';
  try{
    var r=await fetch('/api/obfuscate',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({source:src})});
    var d=await r.json();
    if(!r.ok||d.error){setStatus('error','Error: '+(d.error||'unknown'));return}
    output=d.output;
    document.getElementById('out').value=output;
    document.getElementById('copy-btn').disabled=false;
    document.getElementById('dl-btn').disabled=false;
    var kb=(d.output_bytes/1024).toFixed(1);
    document.getElementById('s-size').textContent=kb+' KB';
    document.getElementById('s-time').textContent=d.elapsed_ms+' ms';
    document.getElementById('out-cc').textContent=output.length.toLocaleString()+' chars';
    setStatus('ready','Done — '+kb+' KB in '+d.elapsed_ms+'ms');
  }catch(e){setStatus('error','Network error: '+e.message)}
  finally{btn.disabled=false}
}
function copyOut(){
  if(!output)return;
  navigator.clipboard.writeText(output).then(function(){
    var btn=document.getElementById('copy-btn');
    var orig=btn.innerHTML;
    btn.innerHTML='<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg> Copied';
    setTimeout(function(){btn.innerHTML=orig},1500);
  }).catch(function(){
    var t=document.getElementById('out');
    t.select();document.execCommand('copy');
  });
}
function dlOut(){
  if(!output)return;
  var b=new Blob([output],{type:'text/plain'});
  var u=URL.createObjectURL(b);
  var a=document.createElement('a');a.href=u;a.download='obfuscated.lua';a.click();URL.revokeObjectURL(u);
}
document.addEventListener('keydown',function(e){if((e.ctrlKey||e.metaKey)&&e.key==='Enter'){e.preventDefault();run()}});
</script>
</body>
</html>"""


@app.route("/", defaults={"path": ""})
@app.route("/<path:path>")
def catch_all(path=""):
    return Response(HTML, mimetype="text/html")


@app.route("/api/obfuscate", methods=["POST", "OPTIONS"])
def obfuscate():
    if request.method == "OPTIONS":
        resp = Response("", status=204)
        resp.headers["Access-Control-Allow-Origin"] = "*"
        resp.headers["Access-Control-Allow-Methods"] = "POST, OPTIONS"
        resp.headers["Access-Control-Allow-Headers"] = "Content-Type"
        return resp

    data = request.get_json(silent=True) or {}
    source = data.get("source") or data.get("code", "")

    if not source:
        return jsonify({"error": "missing source"}), 400
    if len(source) > MAX_SOURCE_CHARS:
        return jsonify({"error": "source too large"}), 400

    seed = data.get("seed")
    seed_int = seed if isinstance(seed, int) else None

    t0 = time.time()
    try:
        from wraithbyte.compiler.pipeline import WraithByteCompiler
        compiler = WraithByteCompiler(
            seed=seed_int,
            enable_ast_cff=True,
            enable_ast_predicates=True,
            enable_ast_mba=False,
            enable_ast_dead_code=False,
        )
        result = compiler.compile(source)
        elapsed_ms = int((time.time() - t0) * 1000)
        output = result.luau_code
        return jsonify({
            "output": output,
            "output_bytes": len(output.encode("utf-8")),
            "elapsed_ms": elapsed_ms,
        })
    except Exception as e:
        return jsonify({"error": "build failed", "detail": str(e)}), 500
