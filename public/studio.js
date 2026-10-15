/* Eternal Protection — Studio page */
(function () {
  "use strict";

  var y = document.getElementById("year");
  if (y) y.textContent = new Date().getFullYear();

  var modeHints = {
    lite: "Lite — fast, lightweight sealing for everyday releases.",
    standard: "Standard — deeper sealing for public-facing scripts."
  };
  var currentMode = "lite";
  var hintEl = document.getElementById("mode-hint");
  var srcMeta = document.getElementById("src-meta");

  document.querySelectorAll(".mode").forEach(function (b) {
    b.addEventListener("click", function () {
      document.querySelectorAll(".mode").forEach(function (x) { x.classList.remove("active"); });
      b.classList.add("active");
      currentMode = b.getAttribute("data-mode");
      if (hintEl) hintEl.textContent = modeHints[currentMode];
    });
  });

  var srcEl = document.getElementById("source");
  var outEl = document.getElementById("output");
  var sizeEl = document.getElementById("out-size");
  var statusEl = document.getElementById("status");
  var sealBtn = document.getElementById("seal");
  var copyBtn = document.getElementById("copy");
  var dlBtn = document.getElementById("download");
  var outPanel = outEl ? outEl.closest(".studio-panel") : null;
  var lastOutput = "";

  function updateSrcMeta() {
    if (!srcMeta || !srcEl) return;
    var n = (srcEl.value || "").length;
    srcMeta.textContent = n ? (n.toLocaleString() + " chars") : "";
  }
  if (srcEl) {
    srcEl.addEventListener("input", updateSrcMeta);
    updateSrcMeta();
  }

  function setOutput(text, isErr) {
    lastOutput = isErr ? "" : text;
    outEl.classList.toggle("err", !!isErr);
    outEl.textContent = text;
    var has = !isErr && text.length > 0;
    copyBtn.disabled = !has;
    dlBtn.disabled = !has;
    sizeEl.textContent = has ? formatBytes(new Blob([text]).size) : "";
  }

  function formatBytes(n) {
    if (n < 1024) return n + " B";
    if (n < 1048576) return (n / 1024).toFixed(1) + " KB";
    return (n / 1048576).toFixed(2) + " MB";
  }

  function localPreview(source, mode) {
    var header = "-- Eternal Protection · " + mode.toUpperCase() + " build\n" +
                 "-- self-contained · sealed output (local preview)\n";
    var seed = 0;
    for (var i = 0; i < source.length; i++) seed = (seed * 31 + source.charCodeAt(i)) >>> 0;
    var depth = mode === "standard" ? 4 : 2;
    var body = "local E={}\n";
    var rng = seed || 1;
    function next() { rng = (rng * 1103515245 + 12345) & 0x7fffffff; return rng; }
    for (var d = 0; d < depth; d++) {
      var chunk = "";
      for (var j = 0; j < 10; j++) {
        chunk += "\\x" + ("0" + (next() % 256).toString(16)).slice(-2);
      }
      body += "E[" + (d + 1) + "]=\"" + chunk + "\"\n";
    }
    body += "return (function(v) return v end)(E)\n";
    return header + body;
  }

  function seal() {
    var source = (srcEl.value || "").trim();
    if (!source) {
      setOutput("Paste some Luau above, then seal it.", true);
      statusEl.textContent = "";
      return;
    }
    sealBtn.disabled = true;
    if (outPanel) outPanel.classList.add("busy");
    statusEl.textContent = "Sealing (" + currentMode + ")…";
    setOutput("", false);

    var controller = new AbortController();
    var timer = setTimeout(function () { controller.abort(); }, 90000);

    fetch("/api/obfuscate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ source: source, mode: currentMode }),
      signal: controller.signal
    })
      .then(function (r) {
        clearTimeout(timer);
        return r.json().then(function (data) {
          return { ok: r.ok, status: r.status, data: data || {} };
        }).catch(function () {
          return { ok: false, status: r.status, data: {} };
        });
      })
      .then(function (res) {
        if (!res.ok) {
          var msg = res.data.error || ("status " + res.status);
          throw Object.assign(new Error(msg), { api: true, message: msg });
        }
        var out = res.data.output || "";
        if (!out) throw Object.assign(new Error("empty response"), { api: true });
        setOutput(out, false);
        var bytes = typeof res.data.output_bytes === "number"
          ? res.data.output_bytes
          : new Blob([out]).size;
        var elapsed = typeof res.data.elapsed_ms === "number"
          ? (" · " + res.data.elapsed_ms + " ms")
          : "";
        sizeEl.textContent = formatBytes(bytes);
        statusEl.textContent = "Sealed · " + currentMode + " tier" + elapsed;
      })
      .catch(function (err) {
        clearTimeout(timer);
        if (err && err.api) {
          setOutput(String(err.message || "build failed"), true);
          statusEl.textContent = "Build failed.";
          return;
        }
        var preview = localPreview(source, currentMode);
        setOutput(preview, false);
        statusEl.textContent = "Preview mode — live build service is offline.";
      })
      .finally(function () {
        sealBtn.disabled = false;
        if (outPanel) outPanel.classList.remove("busy");
      });
  }

  if (sealBtn) sealBtn.addEventListener("click", seal);

  if (copyBtn) copyBtn.addEventListener("click", function () {
    if (!lastOutput) return;
    navigator.clipboard.writeText(lastOutput).then(function () {
      var t = copyBtn.textContent;
      copyBtn.textContent = "Copied";
      setTimeout(function () { copyBtn.textContent = t; }, 1400);
    }).catch(function () {
      statusEl.textContent = "Copy failed — select and copy manually.";
    });
  });

  if (dlBtn) dlBtn.addEventListener("click", function () {
    if (!lastOutput) return;
    var blob = new Blob([lastOutput], { type: "text/plain" });
    var url = URL.createObjectURL(blob);
    var a = document.createElement("a");
    a.href = url;
    a.download = "eternal-" + currentMode + ".lua";
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  });
})();
