/* ═══════════════════════════════════════════════════════════
   CYBERSEC TOOLKIT · MAIN JS  (v2)
   ═══════════════════════════════════════════════════════════ */
"use strict";

/* ── Utilities ── */
function showToast(msg, dur = 2400) {
  const t = document.getElementById("toast");
  t.textContent = msg;
  t.classList.remove("hidden");
  clearTimeout(t._t);
  t._t = setTimeout(() => t.classList.add("hidden"), dur);
}
async function copyText(text) {
  try { await navigator.clipboard.writeText(text); showToast("✓ Copied to clipboard"); }
  catch { showToast("⚠ Copy failed"); }
}
async function apiPost(url, body) {
  const res = await fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  return res.json();
}
function showResult(el, html, cls) {
  el.className = `result-box ${cls}`;
  el.innerHTML = html;
  el.classList.remove("hidden");
}

/* ── Tab nav ── */
document.querySelectorAll(".tab-btn").forEach(btn => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab-btn").forEach(b => b.classList.remove("active"));
    document.querySelectorAll(".tab-panel").forEach(p => p.classList.add("hidden"));
    btn.classList.add("active");
    document.getElementById(`tab-${btn.dataset.tab}`).classList.remove("hidden");
  });
});


/* ═══════════════════════════════════════════
   1. ANTIVIRUS
═══════════════════════════════════════════ */
(function initAntivirus() {
  const zone     = document.getElementById("uploadZone");
  const fileIn   = document.getElementById("avFile");
  const scanBtn  = document.getElementById("avScanBtn");
  const progress = document.getElementById("avProgress");
  const progFill = document.getElementById("avProgressFill");
  const progLbl  = document.getElementById("avProgressLabel");
  const result   = document.getElementById("avResult");
  let selectedFile = null;

  const stages = [
    [10,  "Computing SHA-256 hash…"],
    [25,  "Checking malware hash database…"],
    [40,  "Detecting file type via magic bytes…"],
    [55,  "Scanning for malicious patterns…"],
    [70,  "Analysing entropy…"],
    [85,  "Checking extension risk…"],
    [100, "Finalising report…"],
  ];

  function setFile(file) {
    selectedFile = file;
    zone.querySelector(".upload-label").textContent = `📄 ${file.name}`;
    zone.querySelector(".upload-sub").textContent = `${(file.size/1024).toFixed(1)} KB · ${file.type||"unknown type"}`;
    scanBtn.disabled = false;
    result.className = "hidden";
    result.innerHTML = "";
  }

  zone.addEventListener("click", () => fileIn.click());
  fileIn.addEventListener("change", () => { if (fileIn.files[0]) setFile(fileIn.files[0]); });
  zone.addEventListener("dragover",  e => { e.preventDefault(); zone.classList.add("drag-over"); });
  zone.addEventListener("dragleave", () => zone.classList.remove("drag-over"));
  zone.addEventListener("drop", e => {
    e.preventDefault(); zone.classList.remove("drag-over");
    if (e.dataTransfer.files[0]) setFile(e.dataTransfer.files[0]);
  });

  scanBtn.addEventListener("click", async () => {
    if (!selectedFile) return;
    scanBtn.disabled = true;
    result.className = "hidden";
    result.innerHTML = "";
    progress.classList.remove("hidden");

    // Fake progressive stages while waiting
    let stageIdx = 0;
    const stageTimer = setInterval(() => {
      if (stageIdx < stages.length) {
        progFill.style.width = stages[stageIdx][0] + "%";
        progLbl.textContent  = stages[stageIdx][1];
        stageIdx++;
      }
    }, 280);

    try {
      const form = new FormData();
      form.append("file", selectedFile);
      const res  = await fetch("/api/scan", { method: "POST", body: form });
      const data = await res.json();

      clearInterval(stageTimer);
      progFill.style.width = "100%";
      progLbl.textContent  = "Scan complete.";
      setTimeout(() => progress.classList.add("hidden"), 600);

      if (data.error) {
        result.className = "result-box danger";
        result.innerHTML = `<strong>⚠ Error:</strong> ${data.error}`;
        result.classList.remove("hidden");
        return;
      }

      renderScanResult(result, data);
    } catch (e) {
      clearInterval(stageTimer);
      progress.classList.add("hidden");
      result.className = "result-box danger";
      result.innerHTML = `<strong>⚠ Scan error:</strong> ${e.message}`;
      result.classList.remove("hidden");
    }
    scanBtn.disabled = false;
    scanBtn.textContent = "▶ SCAN FILE";
  });

  function renderScanResult(el, d) {
    const icons = { CLEAN:"✅", LOW:"🔵", MEDIUM:"🟡", HIGH:"🔴", CRITICAL:"💀" };
    const labels = { CLEAN:"FILE IS CLEAN", LOW:"LOW RISK", MEDIUM:"MEDIUM RISK", HIGH:"HIGH RISK — THREAT DETECTED", CRITICAL:"CRITICAL — MALWARE DETECTED" };
    const icon  = icons[d.status]  || "⚠";
    const label = labels[d.status] || d.status;

    let findingsHTML = "";
    if (d.findings && d.findings.length) {
      const items = d.findings.map(f => `
        <div class="av-finding-item ${f.severity}">
          <span class="av-finding-badge ${f.severity}">${f.severity}</span>
          <span class="av-finding-cat">${f.category}</span>
          <span class="av-finding-name">${escHtml(f.rule)}</span>
          <span class="av-finding-desc">${escHtml(f.description)}</span>
          ${f.excerpt ? `<span class="av-finding-excerpt">Near match: ${escHtml(f.excerpt)}</span>` : ""}
        </div>`).join("");
      findingsHTML = `<div class="av-findings"><h4>FINDINGS (${d.findings.length})</h4>${items}</div>`;
    } else {
      findingsHTML = `<div class="av-findings"><div class="av-clean-msg"><span style="font-size:28px">✅</span> No threats found. File appears safe.</div></div>`;
    }

    el.innerHTML = `
      <div class="av-result-card">
        <div class="av-result-header ${d.status}">
          <span class="av-result-icon">${icon}</span>
          <span>${label}</span>
          <span style="margin-left:auto;font-size:13px;opacity:.6">${d.threat_count} finding${d.threat_count!==1?"s":""}</span>
        </div>
        <div class="av-result-meta">
          <div class="av-meta-item"><strong>FILENAME</strong>${escHtml(d.filename)}</div>
          <div class="av-meta-item"><strong>SIZE</strong>${d.size_kb} KB (${d.size} bytes)</div>
          <div class="av-meta-item"><strong>FILE TYPE</strong>${escHtml(d.file_type)}</div>
          <div class="av-meta-item"><strong>EXTENSION</strong>${escHtml(d.extension)}</div>
          <div class="av-meta-item"><strong>ENTROPY</strong>${d.entropy} / 8.0</div>
          <div class="av-meta-item"><strong>MD5</strong>${d.md5}</div>
          <div class="av-meta-item" style="grid-column:1/-1"><strong>SHA-256</strong><span style="word-break:break-all;font-size:11px">${d.sha256}</span></div>
        </div>
        ${findingsHTML}
      </div>`;
    el.className = "";
    el.classList.remove("hidden");
  }

  function escHtml(str) {
    return String(str).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;");
  }
})();


/* ═══════════════════════════════════════════
   2. ANTI-KEYLOGGER
═══════════════════════════════════════════ */
(function initOSK() {
  const output      = document.getElementById("oskOutput");
  const capsToggle  = document.getElementById("capsToggle");
  const shiftToggle = document.getElementById("shiftToggle");
  const oskWrap     = document.getElementById("osk");

  const rows = [
    [["`","~"],["1","!"],["2","@"],["3","#"],["4","$"],["5","%"],["6","^"],["7","&"],["8","*"],["9","("],["0",")"],["−","_"],["=","+"],["⌫","⌫"]],
    [["q","Q"],["w","W"],["e","E"],["r","R"],["t","T"],["y","Y"],["u","U"],["i","I"],["o","O"],["p","P"],["[","{"],["]","}"],["\\","|"]],
    [["a","A"],["s","S"],["d","D"],["f","F"],["g","G"],["h","H"],["j","J"],["k","K"],["l","L"],[";",":"],[`'`,`"`],["↵","↵"]],
    [["z","Z"],["x","X"],["c","C"],["v","V"],["b","B"],["n","N"],["m","M"],[",","<"],[".",">"],["?","/"]],
    [["SPACE","SPACE"]],
  ];

  const getShifted = () => capsToggle.checked !== shiftToggle.checked;

  function build() {
    oskWrap.innerHTML = "";
    rows.forEach(row => {
      const el = document.createElement("div"); el.className = "osk-row";
      row.forEach(([n, s]) => {
        const k = document.createElement("button"); k.className = "osk-key";
        const lbl = getShifted() ? s : n;
        k.textContent = lbl === "SPACE" ? "SPACE" : lbl;
        if (["⌫","↵","SPACE"].includes(n)) k.classList.add("wide");
        if (n === "SPACE") k.classList.add("space");
        k.addEventListener("click", () => {
          if (n === "⌫")     output.value = output.value.slice(0,-1);
          else if (n === "↵") output.value += "\n";
          else if (n === "SPACE") output.value += " ";
          else output.value += getShifted() ? s : n;
          if (shiftToggle.checked) { shiftToggle.checked = false; build(); }
        });
        el.appendChild(k);
      });
      oskWrap.appendChild(el);
    });
  }

  capsToggle.addEventListener("change", build);
  shiftToggle.addEventListener("change", build);
  document.getElementById("oskCopy").addEventListener("click", () => copyText(output.value));
  document.getElementById("oskClear").addEventListener("click", () => { output.value = ""; });
  build();
})();


/* ═══════════════════════════════════════════
   3. FIREWALL v2
═══════════════════════════════════════════ */
(function initFirewall() {
  let rules      = [];
  let logEntries = [];
  let stats      = { total: 0, allowed: 0, blocked: 0 };

  const rulesList  = document.getElementById("fwRulesList");
  const logEl      = document.getElementById("fwLog");

  // ── Render rule list ──────────────────────────────────────
  function renderRules() {
    document.getElementById("statRules").textContent = rules.filter(r => r.enabled !== false).length;

    if (!rules.length) {
      rulesList.innerHTML = `<p class="fw-empty-msg">No rules defined — default policy: <strong>ALLOW ALL</strong></p>`;
      return;
    }
    rulesList.innerHTML = rules.map((r, i) => `
      <div class="fw-rule-item ${r.action} ${r.enabled===false?"disabled":""}">
        <span class="fw-rule-num">#${i+1}</span>
        <span class="fw-rule-badge ${r.action}">${r.action.toUpperCase()}</span>
        <span class="fw-rule-proto">${r.protocol||"ANY"}</span>
        <span class="fw-rule-proto" style="background:rgba(255,214,0,.1);color:var(--warn)">${r.direction||"BOTH"}</span>
        <span class="fw-rule-body">
          <span class="fw-rule-name">${escHtml(r.name||"(unnamed)")}</span>
          &nbsp;·&nbsp;src <strong>${escHtml(r.src_ip||"*")}</strong>
          → dst <strong>${escHtml(r.dst_ip||"*")}</strong>:<strong>${escHtml(r.dst_port||"*")}</strong>
        </span>
        <div class="fw-rule-actions">
          <button class="fw-rule-btn" onclick="fwToggleRule(${i})" title="${r.enabled===false?"Enable":"Disable"}">${r.enabled===false?"▶":"⏸"}</button>
          <button class="fw-rule-btn del" onclick="fwDeleteRule(${i})" title="Delete">✕</button>
        </div>
      </div>`).join("");
  }

  window.fwToggleRule = (i) => { rules[i].enabled = rules[i].enabled === false ? true : false; renderRules(); };
  window.fwDeleteRule = (i) => { rules.splice(i,1); renderRules(); };
  window.setTestPort  = (p) => { document.getElementById("fwTestPort").value = p; };

  // ── Add rule ──────────────────────────────────────────────
  document.getElementById("fwAddBtn").addEventListener("click", () => {
    const name      = document.getElementById("fwName").value.trim() || `Rule #${rules.length+1}`;
    const src_ip    = document.getElementById("fwSrcIp").value.trim()  || "*";
    const dst_ip    = document.getElementById("fwDstIp").value.trim()  || "*";
    const dst_port  = document.getElementById("fwDstPort").value.trim()|| "*";
    const protocol  = document.getElementById("fwProtocol").value;
    const direction = document.getElementById("fwDirection").value;
    const action    = document.getElementById("fwAction").value;
    rules.push({ name, src_ip, dst_ip, dst_port, protocol, direction, action, enabled: true });
    renderRules();
    // Clear form
    ["fwName","fwSrcIp","fwDstIp","fwDstPort"].forEach(id => document.getElementById(id).value = "");
    showToast(`✓ Rule "${name}" added`);
  });

  // ── Presets ───────────────────────────────────────────────
  document.getElementById("fwPresetBtn").addEventListener("click", () => {
    rules = [
      { name:"Allow HTTP",        protocol:"TCP",  direction:"INBOUND",  src_ip:"*",            dst_ip:"*",         dst_port:"80",        action:"allow", enabled:true },
      { name:"Allow HTTPS",       protocol:"TCP",  direction:"INBOUND",  src_ip:"*",            dst_ip:"*",         dst_port:"443",       action:"allow", enabled:true },
      { name:"Allow DNS",         protocol:"UDP",  direction:"BOTH",     src_ip:"*",            dst_ip:"*",         dst_port:"53",        action:"allow", enabled:true },
      { name:"Block RDP",         protocol:"TCP",  direction:"INBOUND",  src_ip:"*",            dst_ip:"*",         dst_port:"3389",      action:"block", enabled:true },
      { name:"Block Telnet",      protocol:"TCP",  direction:"INBOUND",  src_ip:"*",            dst_ip:"*",         dst_port:"23",        action:"block", enabled:true },
      { name:"Block Suspicious IP",protocol:"ANY", direction:"BOTH",     src_ip:"10.10.10.10",  dst_ip:"*",         dst_port:"*",         action:"block", enabled:true },
      { name:"Allow LAN SSH",     protocol:"TCP",  direction:"INBOUND",  src_ip:"192.168.0.0/16",dst_ip:"*",        dst_port:"22",        action:"allow", enabled:true },
      { name:"Block Public SSH",  protocol:"TCP",  direction:"INBOUND",  src_ip:"*",            dst_ip:"*",         dst_port:"22",        action:"block", enabled:true },
      { name:"Block DB ports",    protocol:"TCP",  direction:"INBOUND",  src_ip:"*",            dst_ip:"*",         dst_port:"3306-5432", action:"block", enabled:true },
      { name:"Allow SMTP Out",    protocol:"TCP",  direction:"OUTBOUND", src_ip:"*",            dst_ip:"*",         dst_port:"25",        action:"allow", enabled:true },
    ];
    renderRules();
    showToast("✓ 10 preset rules loaded");
  });

  document.getElementById("fwClearBtn").addEventListener("click", () => {
    rules = []; renderRules(); showToast("✓ All rules cleared");
  });

  // ── Test packet ────────────────────────────────────────────
  document.getElementById("fwTestBtn").addEventListener("click", async () => {
    const src_ip   = document.getElementById("fwTestSrcIp").value.trim();
    const dst_ip   = document.getElementById("fwTestDstIp").value.trim();
    const dst_port = document.getElementById("fwTestPort").value.trim();
    const protocol = document.getElementById("fwTestProto").value;
    const direction= document.getElementById("fwTestDir").value;

    const data = await apiPost("/api/firewall", { rules, src_ip, dst_ip, dst_port, protocol, direction });
    const action = data.action;
    const log    = data.log;

    // Update stats
    stats.total++;
    if (action === "ALLOW") stats.allowed++; else stats.blocked++;
    document.getElementById("statTotal").textContent   = stats.total;
    document.getElementById("statAllowed").textContent = stats.allowed;
    document.getElementById("statBlocked").textContent = stats.blocked;

    // Animate packet flow
    animatePacketFlow(src_ip, dst_ip, dst_port, protocol, action, log);

    // Add to log
    addLogEntry(action, src_ip, dst_ip, dst_port, protocol, direction, log);
  });

  // ── Packet flow animation ─────────────────────────────────
  function animatePacketFlow(src, dst, port, proto, action, log) {
    const flow   = document.getElementById("fwPacketFlow");
    const pkt    = document.getElementById("fwFlowPacket");
    const pkt2   = document.getElementById("fwFlowPacket2");
    const verdict= document.getElementById("fwVerdict");
    const ruleLabel = document.getElementById("fwFlowRule");

    document.getElementById("fwFlowSrc").textContent = src;
    document.getElementById("fwFlowDst").textContent  = dst + ":" + port;
    document.getElementById("fwFlowDstIcon").textContent = action==="ALLOW" ? "🖥" : "🚫";
    ruleLabel.textContent = proto;
    verdict.textContent   = "";
    verdict.className     = "fw-verdict";

    flow.classList.remove("hidden");

    // Reset animations
    pkt.className  = "fw-flow-packet";
    pkt2.className = "fw-flow-packet right";

    requestAnimationFrame(() => {
      requestAnimationFrame(() => {
        pkt.classList.add("animate-right");
        if (action === "BLOCK") pkt.classList.add("blocked");

        setTimeout(() => {
          if (action === "ALLOW") pkt2.classList.add("animate-right");
          verdict.textContent = action === "ALLOW" ? "✅ PACKET ALLOWED" : "🚫 PACKET BLOCKED";
          verdict.className = `fw-verdict ${action}`;
          const ruleName = log.matched ? `by "${log.rule_name}"` : `(${log.rule_name})`;
          verdict.innerHTML += `<br/><span style="font-size:11px;font-weight:400;opacity:.6;font-family:var(--mono)">${ruleName}</span>`;
        }, 750);
      });
    });
  }

  // ── Traffic log ───────────────────────────────────────────
  function addLogEntry(action, src, dst, port, proto, dir, log) {
    const now  = new Date().toLocaleTimeString("en-GB", { hour12: false });
    const entry = { action, src, dst, port, proto, dir, rule: log.rule_name, time: now };
    logEntries.unshift(entry);
    if (logEntries.length > 50) logEntries.pop();
    renderLog();
  }

  function renderLog() {
    if (!logEntries.length) {
      logEl.innerHTML = `<p class="fw-empty-msg">No packets tested yet.</p>`;
      return;
    }
    logEl.innerHTML = logEntries.map(e => `
      <div class="fw-log-entry ${e.action}">
        <span class="fw-log-verdict">${e.action==="ALLOW"?"✅ ALLOW":"🚫 BLOCK"}</span>
        <span class="fw-log-time">${e.time}</span>
        <span class="fw-log-detail">${escHtml(e.proto)} ${escHtml(e.src)} → ${escHtml(e.dst)}:${escHtml(e.port)} (${e.dir})</span>
        <span class="fw-log-rule">${escHtml(e.rule)}</span>
      </div>`).join("");
  }

  document.getElementById("fwClearLogBtn").addEventListener("click", () => {
    logEntries = []; stats = { total: 0, allowed: 0, blocked: 0 };
    renderLog();
    document.getElementById("statTotal").textContent   = 0;
    document.getElementById("statAllowed").textContent = 0;
    document.getElementById("statBlocked").textContent = 0;
  });

  function escHtml(s) {
    return String(s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;");
  }

  renderRules();
})();


/* ═══════════════════════════════════════════
   4. PASSWORD
═══════════════════════════════════════════ */
(function initPassword() {
  const input     = document.getElementById("pwInput");
  const fill      = document.getElementById("strengthFill");
  const lbl       = document.getElementById("strengthLabel");
  const feedbackEl= document.getElementById("pwFeedback");
  const entropyEl = document.getElementById("pwEntropy");
  const colors    = ["#ff2d55","#ff6b35","#ffd600","#7bc67e","#00e5ff","#00ff88"];

  function calcEntropy(pw) {
    let p = 0;
    if (/[a-z]/.test(pw)) p+=26;
    if (/[A-Z]/.test(pw)) p+=26;
    if (/\d/.test(pw))    p+=10;
    if (/[^A-Za-z0-9]/.test(pw)) p+=32;
    return p>0 ? (pw.length*Math.log2(p)).toFixed(1) : 0;
  }

  let debT;
  input.addEventListener("input", () => {
    clearTimeout(debT);
    debT = setTimeout(async () => {
      const pw = input.value;
      if (!pw) { fill.style.width="0%"; lbl.textContent="—"; feedbackEl.innerHTML=""; entropyEl.textContent=""; return; }
      const d = await apiPost("/api/password/check", { password: pw });
      const pct = ((d.score/d.max)*100).toFixed(0);
      fill.style.width = pct+"%"; fill.style.background = colors[Math.min(d.score,5)];
      lbl.textContent = d.label; lbl.style.color = colors[Math.min(d.score,5)];
      feedbackEl.innerHTML = d.feedback.map(f=>`<li>${f}</li>`).join("");
      entropyEl.textContent = `Entropy: ~${calcEntropy(pw)} bits`;
    }, 200);
  });

  document.getElementById("pwToggleVis").addEventListener("click", function() {
    input.type = input.type==="password" ? "text" : "password";
    this.textContent = input.type==="password" ? "👁" : "🙈";
  });

  document.getElementById("genLen").addEventListener("input", function() {
    document.getElementById("genLenLabel").textContent = this.value;
  });

  document.getElementById("genBtn").addEventListener("click", async () => {
    const res  = await fetch(`/api/password/generate?length=${document.getElementById("genLen").value}`);
    const data = await res.json();
    document.getElementById("genOutput").value = data.password;
    const d = await apiPost("/api/password/check",{password:data.password});
    const gs = document.getElementById("genStrength");
    const colors2 = ["#ff2d55","#ff6b35","#ffd600","#7bc67e","#00e5ff","#00ff88"];
    gs.textContent = `Strength: ${d.label} · Entropy: ~${(function(pw){let p=0;if(/[a-z]/.test(pw))p+=26;if(/[A-Z]/.test(pw))p+=26;if(/\d/.test(pw))p+=10;if(/[^A-Za-z0-9]/.test(pw))p+=32;return p>0?(pw.length*Math.log2(p)).toFixed(1):0;})(data.password)} bits`;
    gs.style.color = colors2[Math.min(d.score,5)];
  });

  document.getElementById("genCopy").addEventListener("click", () => {
    const v = document.getElementById("genOutput").value;
    if (v) copyText(v);
  });
})();


/* ═══════════════════════════════════════════
   5. ENCRYPT / DECRYPT
═══════════════════════════════════════════ */
(function initEncrypt() {
  document.getElementById("encBtn").addEventListener("click", async () => {
    const text=document.getElementById("encPlain").value, pass=document.getElementById("encPassword").value;
    if (!text||!pass){showToast("⚠ Fill in both fields");return;}
    const d=await apiPost("/api/encrypt",{text,password:pass});
    if(d.error){showToast("⚠ "+d.error);return;}
    document.getElementById("encOutput").value=d.result;
  });
  document.getElementById("encCopy").addEventListener("click",()=>{
    const v=document.getElementById("encOutput").value; if(v)copyText(v);
  });
  document.getElementById("decBtn").addEventListener("click", async () => {
    const text=document.getElementById("decCipher").value, pass=document.getElementById("decPassword").value;
    if (!text||!pass){showToast("⚠ Fill in both fields");return;}
    const d=await apiPost("/api/decrypt",{text,password:pass});
    if(d.error){document.getElementById("decOutput").value="";showToast("🔴 "+d.error,3500);}
    else document.getElementById("decOutput").value=d.result;
  });
})();


/* ═══════════════════════════════════════════
   6. 2FA / TOTP
═══════════════════════════════════════════ */
(function initTOTP() {
  document.getElementById("totpGenBtn").addEventListener("click", async () => {
    const btn=document.getElementById("totpGenBtn");
    btn.textContent="⏳ GENERATING…"; btn.disabled=true;
    const d=await (await fetch("/api/2fa/generate")).json();
    document.getElementById("totpQr").src=`data:image/png;base64,${d.qr}`;
    document.getElementById("totpSecret").value=d.secret;
    document.getElementById("verifySecret").value=d.secret;
    document.getElementById("totpSetup").classList.remove("hidden");
    btn.textContent="⟳ GENERATE NEW SECRET"; btn.disabled=false;
  });
  document.getElementById("totpCopySecret").addEventListener("click",()=>copyText(document.getElementById("totpSecret").value));
  document.getElementById("verifyBtn").addEventListener("click", async () => {
    const secret=document.getElementById("verifySecret").value.trim();
    const token=document.getElementById("verifyToken").value.trim();
    if(!secret||!token){showToast("⚠ Enter both secret and token");return;}
    const d=await apiPost("/api/2fa/verify",{secret,token});
    showResult(document.getElementById("verifyResult"),
      d.valid?"✅ TOKEN VALID — Authentication successful!":"🔴 INVALID TOKEN — Wrong code or expired.",
      d.valid?"success":"danger");
  });
  document.getElementById("verifyToken").addEventListener("keydown",e=>{ if(e.key==="Enter")document.getElementById("verifyBtn").click(); });

  // TOTP countdown ring
  const PERIOD=30;
  const circle=document.getElementById("timerCircle"), secEl=document.getElementById("timerSeconds");
  function tick() {
    const now=Math.floor(Date.now()/1000);
    const rem=PERIOD-(now%PERIOD);
    circle.style.strokeDashoffset=(94.25*(1-rem/PERIOD)).toFixed(3);
    secEl.textContent=rem;
    const col=rem<=7?"var(--danger)":"var(--accent)";
    circle.style.stroke=col; secEl.style.color=col;
  }
  tick(); setInterval(tick,1000);
})();
