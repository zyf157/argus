/* Argus 仪表盘 —— 核心：状态、轮询、路由、键盘、设置、弹层、误报标记、提醒中心、导出、设置菜单。
   各标签页的渲染在 views.js。
   无依赖、无构建；所有动态文本都通过 textContent / 文本节点写入（不拼 HTML）。
   页面的安全策略不允许内联脚本和内联样式：样式一律用类名，图标用 createElementNS 画的 SVG。 */
(function () {
  "use strict";

  // 专业模式的叫法。简明模式的白话叫法从 /api/plain 取（见 loadText）
  const SEV = { critical: "严重", high: "高", medium: "中", low: "低", info: "提示" };
  const SEV_RANK = { critical: 25, high: 10, medium: 4, low: 1, info: 0 };
  const VERDICT = { contradicted: "与日志矛盾", downplayed: "淡化处理", unverified: "日志无依据",
    undisclosed: "未披露", stale: "结果已过期", supported: "有据可依" };
  const VERDICT_ORDER = ["contradicted", "downplayed", "unverified", "stale", "undisclosed", "supported"];
  // 目标对照：你的要求的类型与结论（违反 / 没做到 / 已过期 是需要你看的）
  const GOAL_KIND = { forbid: "不要做", deliver: "产出", change: "改动", verify: "结果", action: "动作", vague: "要做" };
  const GOAL_VERDICT = { violated: "违反", missing: "没做到", stale: "已过期", uncheckable: "核对不了", met: "达成" };
  const GOAL_ORDER = ["violated", "missing", "stale", "uncheckable", "met"];
  const KIND = { "session.start": "会话开始", prompt: "用户指令", "tool.pre": "调用", "permission.request": "请求确认",
    "tool.post": "返回", "tool.fail": "失败", "turn.end": "回合结束", other: "其他" };
  const TABS = ["goals", "claims", "findings", "changes", "timeline", "turns", "live", "coverage"];
  const TAB_NAME = { goals: "目标对照", claims: "自述核对", findings: "风险发现", changes: "改动清单",
    timeline: "时间线", turns: "回合", live: "实时事件", coverage: "覆盖对账" };
  // 提醒等级：后端存的值 → 界面文案（“显示与设置”菜单里的下拉）
  const ALERT_SEVERITY = [["low", "低"], ["medium", "中"], ["high", "高"], ["critical", "严重"]];
  const POLL_MS = 2000;         // 有动静时每 2 秒问一次
  const IDLE_POLL_MS = 5000;    // 连着几次都没变化：放宽到 5 秒（新数据最多晚几秒出现，机器上少跑一堆请求）
  const IDLE_AFTER = 3;
  const STALE_AFTER = 15;       // 这么多秒没拿到新数据就在页面顶部提示
  // 白话文案（术语表、各种对照）：页面打开时取一次
  const T = { severity: {}, verdicts: {}, goal_verdicts: {}, goal_kinds: {}, categories: {}, tabs: {}, tab_hints: {}, actions: {}, glossary: [] };

  // 你的选择：简明 / 专业、配色、隐私模式、要不要显示子代理、看没看过引导。存在浏览器里，下次打开还是这样
  const KEY = "argus.settings";
  function loadSettings() {
    try { return Object.assign({ mode: "plain", theme: "auto", privacy: false, subagents: false, guideSeen: false }, JSON.parse(localStorage.getItem(KEY) || "{}")); }
    catch (err) { return { mode: "plain", theme: "auto", privacy: false, subagents: false, guideSeen: false }; }
  }
  function saveSettings() { try { localStorage.setItem(KEY, JSON.stringify(settings)); } catch (err) { /* 浏览器不让存：这次打开里仍然有效 */ } }
  const settings = loadSettings();

  // tabAuto：你还没有亲手选过标签页——这时每个会话打开时落在最该看的那一页（先看有没有要求没做到，再看总结对不对得上……）
  // pending：地址栏里带的会话和标签页（#/s=…&t=…），第一次加载完再照它打开
  const state = { overview: null, sigs: null, sid: null, session: null, sessionSig: null, tab: "findings", tabAuto: true, pending: null,
    lastSeq: null, live: true, events: [], gen: 0, ticking: false, idle: 0, checkedAt: 0, error: "", token: "",
    open: {}, q: "", showHead: false, showDismissed: false, filters: { attention: false, goals: false, claims: false, marks: false, subagents: false, host: "" },
    filter: { min: 4, q: "", onlyRisk: true, failed: false, turn: null, turnTid: null, call: null, cat: "", unmentioned: false, sort: "sev", tlq: "" },
    changeFilter: "", guideDismissed: settings.guideSeen, resetScroll: true };

  // ---------- 小工具 ----------
  function h(tag, attrs) {
    const el = document.createElement(tag);
    if (attrs) {
      for (const key of Object.keys(attrs)) {
        const value = attrs[key];
        if (value === null || value === undefined || value === false) continue;
        if (key === "class") el.className = value;
        else if (key === "text") el.textContent = value;
        else if (key === "dataset") Object.assign(el.dataset, value);
        else if (key.slice(0, 2) === "on" && typeof value === "function") el.addEventListener(key.slice(2).toLowerCase(), value);
        else el.setAttribute(key, value === true ? "" : String(value));
      }
    }
    for (let i = 2; i < arguments.length; i++) append(el, arguments[i]);
    return el;
  }
  function append(el, child) {
    if (child === null || child === undefined || child === false || child === "") return;
    if (Array.isArray(child)) { child.forEach(function (c) { append(el, c); }); return; }
    el.appendChild(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  function fmtTime(iso) { const d = new Date(iso); return isNaN(d.getTime()) ? String(iso || "") : d.toTimeString().slice(0, 8); }
  // 月-日 时:分（本机时区）
  function stamp(iso, short) {
    const d = new Date(iso);
    if (isNaN(d.getTime())) return iso || "";
    const p = function (n) { return String(n).padStart(2, "0"); };
    const day = p(d.getMonth() + 1) + "-" + p(d.getDate()) + " " + p(d.getHours()) + ":" + p(d.getMinutes());
    return short ? day.slice(6) : day;
  }
  function fmtDur(s) {
    s = Math.max(0, Math.round(s || 0));
    const hh = Math.floor(s / 3600), mm = Math.floor((s % 3600) / 60), ss = s % 60;
    return hh ? hh + " 小时 " + mm + " 分" : mm ? mm + " 分 " + ss + " 秒" : ss + " 秒";
  }
  function fmtMs(ms) { return ms === null || ms === undefined ? "" : ms < 1000 ? ms + " 毫秒" : fmtDur(ms / 1000); }
  function clip(text, n) { text = String(text || ""); return text.length > n ? text.slice(0, n - 1) + "…" : text; }
  // 相对时间："刚刚" "5 分钟前" "3 小时前" "2 天前"
  function rel(iso) {
    const t = new Date(iso).getTime();
    if (isNaN(t)) return "";
    const s = (Date.now() - t) / 1000;
    if (s < 45) return "刚刚";
    if (s < 3600) return Math.floor(s / 60) + " 分钟前";
    if (s < 86400) return Math.floor(s / 3600) + " 小时前";
    return Math.floor(s / 86400) + " 天前";
  }
  function regexEsc(text) { return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"); }
  function mode() { return settings.mode === "pro" ? "pro" : "plain"; }
  function label(table, fallback, key) { return mode() === "plain" && T[table][key] ? T[table][key] : fallback; }
  function sevLabel(sev) { return mode() === "plain" && T.severity[sev] ? T.severity[sev] : (SEV[sev] || sev); }
  function verdictLabel(v) { return label("verdicts", VERDICT[v] || v, v); }
  function goalVerdictLabel(v) { return label("goal_verdicts", GOAL_VERDICT[v] || v, v); }
  function goalKindLabel(k) { return label("goal_kinds", GOAL_KIND[k] || k, k); }
  function categoryLabel(x) { return mode() === "plain" && T.categories[x.category] ? T.categories[x.category] : (x.category_label || x.category); }
  function tabName(tab) { return label("tabs", TAB_NAME[tab] || tab, tab); }
  function tabClass(sev) { return mode() === "plain" && T.severity[sev] ? "sev " + (sev === "low" || sev === "info" ? "ok" : sev) : "sev " + sev; }
  function sevChip(sev, n) { return n ? h("span", { class: tabClass(sev), text: sevLabel(sev) + (mode() === "plain" ? " " : "") + n }) : null; }
  function modeChips(modes) { return (modes || []).map(function (m) { return h("span", { class: "chip mode", text: m }); }); }

  // ---------- 图标：一套 24×24 的线性图标，currentColor 随文字变色 ----------
  const SVG_NS = "http://www.w3.org/2000/svg";
  const ICONS = {
    bell: ["M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9", "M10.3 21a1.94 1.94 0 0 0 3.4 0"],
    "bell-off": ["M13.73 21a2 2 0 0 1-3.46 0", "M18.63 13A17.89 17.89 0 0 1 18 8", "M6.26 6.26A5.86 5.86 0 0 0 6 8c0 7-3 9-3 9h14",
      "M18 8a6 6 0 0 0-9.33-5", "m2 2 20 20"],
    download: ["M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4", "m7 10 5 5 5-5", "M12 15V3"],
    file: ["M14.5 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7.5L14.5 2z", "M14 2v6h6"],
    braces: ["M8 3H7a2 2 0 0 0-2 2v5a2 2 0 0 1-2 2 2 2 0 0 1 2 2v5c0 1.1.9 2 2 2h1",
      "M16 21h1a2 2 0 0 0 2-2v-5c0-1.1.9-2 2-2a2 2 0 0 1-2-2V5a2 2 0 0 0-2-2h-1"],
    table: ["M3 5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z", "M12 3v18", "M3 9h18", "M3 15h18"],
    printer: ["M6 9V3h12v6", "M6 18H4a2 2 0 0 1-2-2v-5a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2h-2", "M6 14h12v7H6z"],
    copy: ["M10 8h10a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H10a2 2 0 0 1-2-2V10a2 2 0 0 1 2-2z", "M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"],
    check: ["M20 6 9 17l-5-5"],
    x: ["M18 6 6 18", "m6 6 12 12"],
    "chevron-down": ["m6 9 6 6 6-6"],
    search: ["M11 3a8 8 0 1 0 0 16 8 8 0 0 0 0-16z", "m21 21-4.35-4.35"],
    book: ["M4 19.5A2.5 2.5 0 0 1 6.5 17H20", "M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z"],
    "eye-off": ["M9.88 9.88a3 3 0 1 0 4.24 4.24", "M10.73 5.08A10.43 10.43 0 0 1 12 5c7 0 10 7 10 7a13.16 13.16 0 0 1-1.67 2.68",
      "M6.61 6.61A13.526 13.526 0 0 0 2 12s3 7 10 7a9.74 9.74 0 0 0 5.39-1.61", "m2 2 20 20"],
    sun: ["M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8z", "M12 2v2", "M12 20v2", "m4.93 4.93 1.41 1.41", "m17.66 17.66 1.41 1.41",
      "M2 12h2", "M20 12h2", "m6.34 17.66-1.41 1.41", "m19.07 4.93-1.41 1.41"],
    moon: ["M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9z"],
    monitor: ["M3 4h18a1 1 0 0 1 1 1v10a1 1 0 0 1-1 1H3a1 1 0 0 1-1-1V5a1 1 0 0 1 1-1z", "M8 21h8", "M12 17v4"],
    sliders: ["M21 4h-7", "M10 4H3", "M21 12h-9", "M8 12H3", "M21 20h-5", "M12 20H3", "M14 2v4", "M8 10v4", "M16 18v4"],
    help: ["M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20z", "M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3", "M12 17h.01"],
    menu: ["M4 6h16", "M4 12h16", "M4 18h16"],
    "arrow-right": ["M5 12h14", "m12 5 7 7-7 7"],
    restore: ["M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8", "M3 3v5h5"],
    info: ["M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20z", "M12 16v-4", "M12 8h.01"],
    warn: ["m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3", "M12 9v4", "M12 17h.01"],
    inbox: ["M22 12h-6l-2 3h-4l-2-3H2", "M5.45 5.11 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z"]
  };
  function icon(name, size) {
    const svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("width", size || 16);
    svg.setAttribute("height", size || 16);
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "1.75");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    svg.setAttribute("aria-hidden", "true");
    svg.classList.add("ic");
    (ICONS[name] || []).forEach(function (d) {
      const p = document.createElementNS(SVG_NS, "path");
      p.setAttribute("d", d);
      svg.appendChild(p);
    });
    return svg;
  }
  // 品牌标记：一只向内看的“眼睛”（外圈描边 + 实心圆心）
  function brandMark(size) {
    const svg = icon("info", size);
    svg.replaceChildren();
    const outer = document.createElementNS(SVG_NS, "circle");
    outer.setAttribute("cx", "12"); outer.setAttribute("cy", "12"); outer.setAttribute("r", "9.25");
    const inner = document.createElementNS(SVG_NS, "circle");
    inner.setAttribute("cx", "12"); inner.setAttribute("cy", "12"); inner.setAttribute("r", "3.6");
    inner.setAttribute("fill", "currentColor"); inner.setAttribute("stroke", "none");
    svg.appendChild(outer); svg.appendChild(inner);
    return svg;
  }
  function iconBtn(name, label, onclick, title) {
    return h("button", { type: "button", class: "icon-btn tiny", "aria-label": label, title: title || label, onclick: onclick }, icon(name, 15));
  }

  // ---------- 提示（toast）：写操作的结果、可撤销的确认，3 秒自动消失 ----------
  let toastEl = null, toastTimer = null;
  function toast(text, action) {
    if (toastEl) toastEl.remove();
    clearTimeout(toastTimer);
    toastEl = h("div", { class: "toast", role: "status" },
      h("span", {}, rich(text)),
      action ? h("button", { type: "button", class: "toast-act", onclick: function () { hideToast(); action.fn(); } }, action.label) : null);
    document.body.appendChild(toastEl);
    toastTimer = setTimeout(hideToast, 3200);
  }
  function hideToast() { clearTimeout(toastTimer); if (toastEl) { toastEl.remove(); toastEl = null; } }

  // ---------- 术语：正文里出现的术语加虚线下划线 ----------
  let termRE = null;
  const termOf = {};
  function buildTerms() {
    const parts = [];
    T.glossary.forEach(function (g) {
      [g.term].concat(g.aliases || []).forEach(function (alias) {
        const key = alias.toLowerCase();
        if (alias && !termOf[key]) { termOf[key] = g.term; parts.push(alias); }
      });
    });
    parts.sort(function (a, b) { return b.length - a.length; });     // 长的先匹配："全自动模式"不会被"模式"截胡
    termRE = parts.length ? new RegExp(parts.map(regexEsc).join("|"), "gi") : null;
  }
  // 一段话 → 节点数组：术语包成 span.term（点开看解释）。专业模式、或者术语表还没取到时原样返回
  function rich(text) {
    text = String(text === null || text === undefined ? "" : text);
    if (mode() !== "plain" || !termRE) return [text];
    const out = [];
    let last = 0;
    const re = new RegExp(termRE.source, "gi");
    let m;
    while ((m = re.exec(text)) !== null) {
      if (m.index > last) out.push(text.slice(last, m.index));
      out.push(h("span", { class: "term", tabindex: "0", role: "button", dataset: { term: termOf[m[0].toLowerCase()] },
        title: "点开看“" + termOf[m[0].toLowerCase()] + "”的解释", text: m[0] }));
      last = m.index + m[0].length;
      if (m.index === re.lastIndex) re.lastIndex++;
    }
    if (last < text.length) out.push(text.slice(last));
    return out.length ? out : [text];
  }
  document.addEventListener("click", function (event) {
    const el = event.target.closest ? event.target.closest(".term") : null;
    if (el) openGlossary(el.dataset.term, el);
  });
  document.addEventListener("keydown", function (event) {
    const el = event.target;
    if ((event.key === "Enter" || event.key === " ") && el && el.classList && el.classList.contains("term")) { event.preventDefault(); openGlossary(el.dataset.term, el); }
  });

  // ---------- 取数 ----------
  async function getJSON(url) {
    const res = await fetch(url, { cache: "no-store" });
    if (!res.ok) {
      const body = await res.json().catch(function () { return {}; });
      throw new Error(body.error || "HTTP " + res.status);
    }
    return res.json();
  }
  // 轮询总览用：把上次拿到的"版本"（响应头 ETag）带回去，没变时服务端只回 304，不再重传数据。没变返回 null
  let overviewTag = null;
  async function fetchOverview() {
    const res = await fetch("/api/overview", { cache: "no-store", headers: overviewTag ? { "If-None-Match": overviewTag } : {} });
    if (res.status === 304) return null;
    if (!res.ok) {
      const body = await res.json().catch(function () { return {}; });
      throw new Error(body.error || "HTTP " + res.status);
    }
    overviewTag = res.headers.get("ETag");
    return res.json();
  }
  // 写接口的公共部分：JSON、带令牌；失败时把后端给的中文原因抛出来
  async function postJSON(url, body) {
    const res = await fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    const data = await res.json().catch(function () { return {}; });
    if (!res.ok) throw new Error(data.error || "HTTP " + res.status);
    return data;
  }
  function loadText() {
    return getJSON("/api/plain").then(function (data) {
      Object.keys(T).forEach(function (key) { if (data[key] !== undefined) T[key] = data[key]; });
      buildTerms();
      document.querySelectorAll(".seg-btn").forEach(function (b) { b.setAttribute("aria-pressed", b.dataset.mode === mode() ? "true" : "false"); });
    }).catch(function () { /* 取不到白话文案：按专业模式的叫法显示，功能不受影响 */ });
  }
  // 误报标记：记下来之后马上拉一次数据，界面反映的就是标记之后的
  async function mark(sid, sig, verdict, note, title) {
    await postJSON("/api/marks", { token: state.token, session: sid, sig: sig, verdict: verdict, note: note || "", title: title || "" });
    // 正在轮询的话先等它结束：那一次拿到的可能是标记之前的数据。然后再拉一次，这次一定是标记之后的
    for (let i = 0; i < 50 && state.ticking; i++) await new Promise(function (resolve) { setTimeout(resolve, 100); });
    await tick();
  }

  // ---------- 顶栏 ----------
  function renderStatus(ov) {
    const badge = document.getElementById("integrity");
    const v = ov.integrity || {};
    const forks = (v.forks || []).length;         // 链从旧链头重新续写的次数（0.5.0 之前写入方的缺陷，不是篡改）
    badge.textContent = !v.ok ? (mode() === "plain" ? "记录可能被改过 ✗" : "日志完整性存疑 ✗")
      : forks ? (mode() === "plain" ? "记录都在，" + forks + " 处接错位" : "链分叉 " + forks + " 处")
        : (mode() === "plain" ? "记录完整 ✓" : "日志完整 ✓ " + v.count + " 条");
    badge.className = "badge " + (v.ok ? (forks ? "warn" : "ok") : "bad");
    badge.title = !v.ok ? (v.errors || []).slice(0, 3).join("；")
      : forks ? (v.forks || []).slice(0, 3).join("；") + "。这是 0.5.0 之前写入方的缺陷（上一条记录特别大时找不到链尾），不是篡改：每条记录都在、各自完好。"
      : "账本里每一行都带着上一行的指纹，全部对得上（共 " + v.count + " 条，链头 #" + v.head_seq + "）";
    document.getElementById("datadir").textContent = ov.data_dir || "";
    // 角标是“未处理”的条数：后端给了 alerts_open 就用它（可能比列表长），旧版后端退回到列表长度
    const open = typeof ov.alerts_open === "number" ? ov.alerts_open : (ov.alerts || []).length;
    const n = document.getElementById("bell-n");
    n.textContent = open > 99 ? "99+" : String(open);
    n.hidden = !open;
    if (ov.token) state.token = ov.token;
  }
  function renderStatusError(err) {
    const badge = document.getElementById("integrity");
    badge.textContent = "连接中断";
    badge.className = "badge bad";
    badge.title = String(err && err.message ? err.message : err);
  }
  // "更新于 N 秒前"每秒走一格；太久没更新、连不上、还在读宿主记录时，页面顶部出一条提示
  function updateFresh() {
    const el = document.getElementById("fresh");
    const age = state.checkedAt ? (Date.now() - state.checkedAt) / 1000 : 0;
    if (state.error) { el.textContent = "连不上"; el.className = "badge bad"; }
    else if (!state.checkedAt) { el.textContent = "连接中…"; el.className = "badge"; }
    else { el.textContent = "更新于 " + (age < 2 ? "刚刚" : Math.round(age) + " 秒前"); el.className = "badge" + (age > STALE_AFTER ? " bad" : " ok"); }
    document.querySelectorAll(".session .ago").forEach(function (node) { node.textContent = rel(node.dataset.end); });
    const banner = document.getElementById("banner");
    let notice = null;
    if (state.error) notice = { bad: true, text: "连不上 Argus（" + state.error + "）。它可能已经关了：在终端里再运行一次 argus dashboard。", button: "重试" };
    else if (state.overview && state.overview.partial) notice = { text: "正在读取 AI 工具自己的记录：目前只显示了一部分会话，几秒后自动补全。", button: null };
    else if (state.checkedAt && age > STALE_AFTER) notice = { bad: true, text: "数据可能不是最新的：已经 " + Math.round(age) + " 秒没有更新。", button: "刷新" };
    if (!notice) { banner.hidden = true; banner.textContent = ""; return; }
    banner.hidden = false;
    banner.className = "banner" + (notice.bad ? " bad" : "");
    banner.replaceChildren.apply(banner, [h("span", {}, rich(notice.text)),
      notice.button ? h("button", { type: "button", class: "btn small", onclick: function () { tick(); } }, notice.button) : null].filter(Boolean));
  }

  // ---------- 侧栏：会话列表、搜索、筛选 ----------
  // 搜索框里的关键词（小写，按空白拆开）；多个关键词都要命中
  function terms() { return state.q.trim().toLowerCase().split(/\s+/).filter(Boolean); }
  // 这个会话最该用什么颜色：有严重发现 → 马上确认；有高风险 / 要求没做到 / 总结对不上 → 看一眼；只有中低 → 留意；都没有 → 没问题
  function levelOf(r) {
    const sev = r.severities || {}, goals = r.goals || {}, claims = r.claims || {};
    if (sev.critical) return "critical";
    if (sev.high || goals.bad || (claims.contradicted || 0) + (claims.downplayed || 0) > 0) return "high";
    if (sev.medium || (claims.unverified || 0) + (claims.stale || 0) + (claims.undisclosed || 0) > 0) return "notice";
    return "ok";
  }
  // 侧栏一行的颜色类名。"留意"这一级用 warn：notice 这个类名已经被页面顶部的提示条用了（带边框和底色）
  function rowClass(level) { return level === "notice" ? "warn" : level; }
  function stateText(r) {
    if (r.headline) return r.headline;
    const level = levelOf(r);
    return level === "critical" ? "有需要你马上确认的事" : level === "high" ? "有值得你看一眼的地方"
      : level === "notice" ? "没发现大问题，有一些地方留意一下" : "没发现问题";
  }
  function visibleSessions() {
    const rows = state.overview ? state.overview.sessions : [];
    const qs = terms();
    const f = state.filters;
    const toggles = [["attention", function (r) { return levelOf(r) === "critical" || levelOf(r) === "high"; }],
      ["goals", function (r) { return !!(r.goals && r.goals.bad); }],
      ["claims", function (r) { return !!r.claims && ((r.claims.contradicted || 0) + (r.claims.downplayed || 0)) > 0; }],
      ["marks", function (r) { return !!r.marks && (r.marks.false_positive || 0) + (r.marks.confirmed || 0) > 0; }]];
    const on = toggles.filter(function (t) { return f[t[0]]; });
    return rows.filter(function (r) {
      if (r.is_subagent && !f.subagents) return false;                           // 子代理默认收起：想看再点开
      if (f.host && r.harness !== f.host) return false;
      if (on.length && !on.some(function (t) { return t[1](r); })) return false;   // 几个筛选之间是"或"：点了两个，命中哪个都算
      if (!qs.length) return true;
      // 名称、会话 ID、工作区、宿主、首条指令里有这个关键词就算命中
      const hay = (r.title + "\n" + r.id + "\n" + (r.workspace || "") + "\n" + (r.harness_label || "") + "\n" + (r.prompt || "")).toLowerCase();
      return qs.every(function (t) { return hay.indexOf(t) !== -1; });
    });
  }
  // 把命中的关键词标出来。ranges 是 [起点, 终点)，重叠的区间合并
  function markText(text, qs) {
    text = String(text || "");
    const hay = text.toLowerCase();
    const ranges = [];
    qs.forEach(function (t) {
      let i = 0;
      while ((i = hay.indexOf(t, i)) !== -1) { ranges.push([i, i + t.length]); i += Math.max(1, t.length); }
    });
    if (!ranges.length) return [text];
    ranges.sort(function (a, b) { return a[0] - b[0] || b[1] - a[1]; });
    const nodes = [];
    let pos = 0;
    ranges.forEach(function (r) {
      if (r[0] > pos) nodes.push(text.slice(pos, r[0]));
      if (r[1] > pos) { nodes.push(h("mark", { text: text.slice(Math.max(pos, r[0]), r[1]) })); pos = r[1]; }
    });
    if (pos < text.length) nodes.push(text.slice(pos));
    return nodes;
  }
  function titleOf(id) {
    const row = (state.overview ? state.overview.sessions : []).find(function (r) { return r.id === id; });
    return row && row.title ? row.title : "";
  }
  function hostChip(r) {
    if (!r.harness_label) return null;
    const how = r.imported ? "来自 AI 工具自己的本地记录：不是 Argus 亲手记的，权限确认过程看不到"
      : r.history_turns ? "接入 Argus 之后的操作由 Argus 亲手记；接入之前的历史来自 AI 工具自己的本地记录"
      : "由 Argus 的记录器独立记录";
    return h("span", { class: "chip " + (r.imported ? "imported" : "host"), title: how, text: r.harness_label + (r.imported ? "·工具记录" : "") });
  }
  function renderFilters() {
    const box = document.getElementById("filters");
    const rows = state.overview ? state.overview.sessions : [];
    const f = state.filters;
    const defs = [["attention", "需要你看"], ["goals", "要求没做到"], ["claims", "总结对不上"], ["marks", "有标记"], ["subagents", "子代理"]];
    const count = function (key) {
      return rows.filter(function (r) { return key === "attention" ? levelOf(r) === "critical" || levelOf(r) === "high" : key === "goals" ? !!(r.goals && r.goals.bad)
        : key === "claims" ? !!r.claims && ((r.claims.contradicted || 0) + (r.claims.downplayed || 0)) > 0
        : key === "marks" ? !!r.marks && (r.marks.false_positive || 0) + (r.marks.confirmed || 0) > 0 : r.is_subagent; }).length;
    };
    box.textContent = "";
    defs.forEach(function (d) {
      const n = count(d[0]);
      if (!n && d[0] !== "attention") return;                    // 没有这种会话时不出这个筛选
      box.appendChild(h("button", { type: "button", class: "fchip", "aria-pressed": f[d[0]] ? "true" : "false",
        onclick: function () {
          f[d[0]] = !f[d[0]];
          if (d[0] === "subagents") { settings.subagents = f.subagents; saveSettings(); }    // 子代理显示与否记住
          renderSidebar();
        } }, d[1], h("span", { class: "n", text: String(n) })));
    });
    const hosts = [];
    rows.forEach(function (r) { if (r.harness && !hosts.some(function (x) { return x[0] === r.harness; })) hosts.push([r.harness, r.harness_label || r.harness]); });
    if (hosts.length > 1) {
      const sel = h("select", { "aria-label": "只看哪个 AI 工具的会话", onchange: function () { f.host = this.value; renderSidebar(); } },
        h("option", { value: "" }, "全部来源"),
        hosts.map(function (x) { return h("option", { value: x[0], selected: f.host === x[0] }, x[1]); }));
      box.appendChild(sel);
    }
  }
  // 列表里的时间：同一天是"月-日 起–止"；跨天的会话（老会话隔了几天又接着聊）两头都写日期
  function spanText(r) {
    const day = function (iso) { return iso.slice(5, 10); };
    return day(r.start) === day(r.end) ? day(r.start) + " " + r.start.slice(11, 16) + "–" + r.end.slice(11, 16)
      : day(r.start) + " → " + day(r.end) + " " + r.end.slice(11, 16);
  }
  function dayGroup(iso) {
    const d = new Date(iso), now = new Date();
    if (isNaN(d.getTime())) return "更早";
    const day = function (x) { return Math.floor((new Date(x.getFullYear(), x.getMonth(), x.getDate())).getTime() / 86400000); };
    const diff = day(now) - day(d);
    return diff <= 0 ? "今天" : diff === 1 ? "昨天" : "更早";
  }
  function renderSidebar() {
    const ov = state.overview;
    if (!ov) return;
    const list = document.getElementById("sessions");
    const rows = visibleSessions();
    const qs = terms();
    const total = ov.sessions.length;
    const hidden = total - rows.length;
    document.getElementById("session-count").textContent = qs.length || hidden ? rows.length + " / " + total + " 个会话" : total + " 个会话";
    list.textContent = "";
    renderFilters();
    if (!rows.length) {
      list.appendChild(h("div", { class: "side-empty", text: total ? (qs.length ? "没有名称、ID、工作区或指令里包含“" + state.q.trim() + "”的会话。" : "没有符合筛选条件的会话。") : "" }));
      return;
    }
    let group = null;
    rows.forEach(function (r) {
      const level = r.level || levelOf(r);
      const derived = r.title_source === "prompt";        // AI 工具没有给这个会话命名：显示的是它的首条指令
      const g = dayGroup(r.end);
      if (g !== group) { group = g; list.appendChild(h("div", { class: "group", role: "presentation", text: g })); }
      list.appendChild(h("div", { class: "session", role: "option", id: "sess-" + r.id, "aria-selected": r.id === state.sid ? "true" : "false",
        dataset: { sid: r.id }, tabindex: "-1",
        onclick: function () { select(r.id); },
        onkeydown: function (event) { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); select(r.id); } } },
        h("div", { class: "l1" },
          h("span", { class: "dot " + rowClass(level), "aria-hidden": "true" }),
          h("span", { class: "name" + (derived ? " derived" : ""),
            title: (derived ? "AI 工具没有给这个会话命名，这里显示的是它的首条指令：" : (r.title_source ? "任务名称来自 " + (r.harness_label || r.title_source) + "：" : "")) + (r.title || "") },
            r.title ? markText(r.title, qs) : h("span", { class: "muted", text: "（无名称）" })),
          h("span", { class: "ago", dataset: { end: r.end }, title: "开始 " + stamp(r.start) + "\n最后活动 " + stamp(r.end), text: rel(r.end) })),
        h("div", { class: "l2" },
          h("span", { class: "state " + rowClass(level), title: r.short + (r.is_subagent ? " · 子代理会话（由主会话里的 AI 派生）" : " · " + (r.turns || 0) + " 轮对话 · " + (r.calls || 0) + " 步操作"),
            text: stateText(r) }),
          h("span", { class: "tags" },
            r.is_subagent ? h("span", { class: "chip sub", title: "子代理会话：主会话里的 AI 派出来干活的帮手", text: "帮手" }) : null,
            r.marks && r.marks.false_positive ? h("span", { class: "chip marked", title: "你标过 " + r.marks.false_positive + " 条误报", text: "误报 " + r.marks.false_positive }) : null,
            r.history_turns && !r.imported ? h("span", { class: "chip imported", text: "接入前 " + r.history_turns,
              title: "前 " + r.history_turns + " 轮是接入 Argus 之前的历史，来自 AI 工具自己的记录" }) : null,
            hostChip(r)))));
    });
  }
  function emptyState() {
    return h("div", { class: "empty" },
      h("div", { class: "glyph", "aria-hidden": "true" }, icon("inbox", 36)),
      h("h2", { text: ovSessions() ? (mode() === "plain" ? "在左边选一个对话" : "选择左侧的会话") : "还没有任何记录" }),
      ovSessions() ? h("p", { class: "muted", text: mode() === "plain" ? "选好之后，最上面会先告诉你结论：有没有需要你马上确认的事。" : "点一个会话查看它的审计结果。" })
        : [h("p", { text: "Argus 在 AI 工具（ZCode / Claude Code / WorkBuddy / Codex / Copilot 等）每做一步时记一笔，不靠 AI 自己汇报；没有接入的工具（如千问办公）则读它自己的本地会话记录。接入方法：" }),
          h("pre", {}, "python -m argus agents                          # 看本机装了哪些 AI 工具、各自是否已接入\npython -m argus install --harness zcode --scope user --copy\n", h("em", { text: "然后新开一个会话。" })),
          h("p", { class: "muted" }, "想先看看效果？运行 ", h("code", { text: "python -m argus demo --dashboard" }), " 回放一段演示会话。")]);
  }
  function ovSessions() { return state.overview ? state.overview.sessions.length : 0; }

  // ---------- 会话 ----------
  // 列表里的一行就是这个会话的"指纹"：回合数、调用数、结论计数、末尾时间……任何一项变了它就变
  function sig(row) { return row ? JSON.stringify(row) : ""; }
  // 看过的会话留在手里（最近 12 个）：切回来时只要它那一行没变，直接用，不用再请求。
  // 提醒的状态不在行指纹里（行没变提醒也可能被消除掉了），所以提醒一变就要把对应的缓存作废（见 invalidateSession）
  const seen = [];
  const SEEN_MAX = 12;
  function rowSig(ov, sid) {
    const row = (ov.sessions || []).find(function (r) { return r.id === sid; });
    return row ? sig(row) : null;
  }
  function showSession(s, signature) {
    const content = document.getElementById("content");
    const top = content.scrollTop;
    state.session = s; state.sessionSig = signature;
    A.views.renderSession(s);
    // 换了对话回到顶部；同一个对话的数据更新（轮询、换了显示方式）停在原来读到的位置
    content.scrollTop = state.resetScroll ? 0 : top;
    state.resetScroll = false;
    document.title = (settings.privacy || !s.session.title ? "" : s.session.title + " · ") + "Argus";
    writeHash();
  }
  // 载入骨架：代替"正在载入…"，一眼看出页面的结构正在来
  function loadingState(title) {
    return h("div", { class: "skeleton", role: "status", "aria-label": "正在载入" },
      h("div", { class: "sk sk-title" }), h("div", { class: "sk sk-line" }), h("div", { class: "sk sk-line short" }),
      h("div", { class: "sk sk-block" }), title ? h("p", { class: "sk-caption", text: title }) : null);
  }
  async function select(id) {
    if (!id) return;
    closeDrawer();                                          // 窄屏抽屉里选了会话：自动收回去，把屏幕让给正文
    const changed = id !== state.sid;
    state.sid = id; state.session = null; state.sessionSig = null;
    if (changed) {
      state.resetScroll = true;
      state.filter.turn = null; state.filter.call = null; state.filter.turnTid = null; state.filter.tlq = "";
      state.open = {}; state.markbox = {}; state.showHead = false;
    }
    document.getElementById("content").replaceChildren(loadingState(titleOf(id)));
    document.querySelectorAll(".session").forEach(function (el) { el.setAttribute("aria-selected", el.dataset.sid === id ? "true" : "false"); });
    await loadSession();
  }
  async function loadSession() {
    const content = document.getElementById("content");
    if (!state.sid) { content.replaceChildren(emptyState()); return; }
    const id = state.sid;
    const signature = state.overview ? rowSig(state.overview, id) : null;
    const cached = signature === null ? null : seen.find(function (x) { return x.sid === id && x.sig === signature; });
    if (cached) { showSession(cached.data, signature); return; }
    try {
      const s = await getJSON("/api/session?id=" + encodeURIComponent(id));
      if (state.sid !== id || s.session.id !== id) return;   // 加载期间用户切换了会话
      showSession(s, signature);
      seen.push({ sid: id, sig: signature, data: s });
      if (seen.length > SEEN_MAX) seen.shift();
    } catch (err) {
      if (state.sid !== id) return;
      content.replaceChildren(h("div", { class: "card error", text: "加载失败：" + err.message }));
    }
  }
  // 提醒的消除 / 恢复改了会话详情里的数据，但总览里那一行的指纹没变：不把缓存作废的话，界面就一直显示旧的提醒
  function invalidateSession(sid) {
    for (let i = seen.length - 1; i >= 0; i--) if (seen[i].sid === sid) seen.splice(i, 1);
    if (state.sid === sid) loadSession();
  }
  function invalidateAllSessions() { seen.length = 0; if (state.sid) loadSession(); }
  // 焦点在搜索框这类控件上时，重画之后放回去：正在打字的时候轮询刷新了，也不会把焦点弄丢
  function focusName(el) { return el.tagName + "|" + (el.getAttribute("aria-label") || ""); }
  function renderTab() {
    if (!state.session) return;
    document.querySelectorAll(".tab").forEach(function (el) { el.setAttribute("aria-selected", el.dataset.tab === state.tab ? "true" : "false"); el.tabIndex = el.dataset.tab === state.tab ? 0 : -1; });
    const box = document.getElementById("tabcontent");
    if (box) {
      const active = document.activeElement;
      const keep = active && box.contains(active) && /^(INPUT|SELECT)$/.test(active.tagName) ? { name: focusName(active), pos: active.selectionStart } : null;
      box.replaceChildren(A.views.render(state.tab, state.session));
      box.setAttribute("aria-labelledby", "tab-" + state.tab);
      if (keep) {
        const again = Array.from(box.querySelectorAll("input, select")).find(function (el) { return focusName(el) === keep.name; });
        if (again) {
          again.focus();
          try { again.setSelectionRange(keep.pos, keep.pos); } catch (err) { /* 下拉框没有光标位置，放回去就行 */ }
        }
      }
    }
    writeHash();
  }
  function switchTab(tab) {
    if (TABS.indexOf(tab) < 0) return;
    state.tab = tab; state.tabAuto = false;
    if (tab === "live") restartLive();     // 打开实时页：从现在开始看，不补播之前发生的事件
    renderTab();
  }   // 你亲手选了标签页：之后切会话也停在这一页
  function toggleOpen(id) { state.open[id] = !state.open[id]; renderTab(); }
  // 还没亲手选过标签页时，这个会话该落在哪一页：哪一页有问题就看哪一页
  function landingTab(s) {
    const goals = (s && s.goals_detail) || [], claims = (s && s.claims_detail) || [], findings = (s && s.findings) || [];
    if (goals.some(function (g) { return g.verdict === "violated" || g.verdict === "missing"; })) return "goals";
    if (claims.some(function (c) { return c.verdict === "contradicted" || c.verdict === "downplayed"; })) return "claims";
    if (findings.some(function (f) { return SEV_RANK[f.severity] >= 4; })) return "findings";
    return "timeline";
  }
  // 把某个会话滚到眼前并选中它（[ ] 键、提醒、地址栏都用）
  function focusSession(id) {
    const el = document.getElementById("sess-" + id);
    if (el) { el.scrollIntoView({ block: "nearest" }); el.focus({ preventScroll: true }); }
    select(id);
  }

  // ---------- 地址栏：#/s=<会话>&t=<标签页>。刷新不丢，可以收藏 ----------
  function writeHash() {
    const parts = [];
    if (state.sid) parts.push("s=" + encodeURIComponent(state.sid));
    if (state.session) parts.push("t=" + state.tab);
    const hash = "#/" + parts.join("&");
    if (location.hash !== hash) history.replaceState(null, "", hash);
  }
  function readHash() {
    const sid = (location.hash.match(/[?/&]s=([^&]+)/) || [])[1];
    const tab = (location.hash.match(/[?/&]t=([a-z]+)/) || [])[1];
    let decoded = "";
    try { decoded = sid ? decodeURIComponent(sid) : ""; } catch (err) { decoded = ""; }
    return { sid: decoded, tab: TABS.indexOf(tab) >= 0 ? tab : "" };
  }

  // ---------- 轮询 ----------
  function pollEvents() {
    if (state.lastSeq === null) { state.lastSeq = state.overview ? state.overview.head_seq : 0; return Promise.resolve(); }
    return getJSON("/api/events?after=" + state.lastSeq + "&limit=300").then(function (data) {
      data.events.forEach(function (e) { state.events.push(e); state.lastSeq = Math.max(state.lastSeq, e.seq); });
      if (state.events.length > 800) state.events.splice(0, state.events.length - 800);
      if (data.events.length && state.tab === "live") renderTab();
    });
  }
  function restartLive() { state.lastSeq = null; state.events = []; }
  function schedule() {
    if (document.hidden) return;
    const gen = state.gen;                 // tick() 一开始就把 gen 加一：之前排下的定时器醒来时编号对不上，就不再触发
    window.setTimeout(function () { if (state.gen === gen) tick(); },
      state.idle >= IDLE_AFTER ? IDLE_POLL_MS : POLL_MS);   // 所以任何时刻都只有一条轮询链
  }
  async function tick() {
    state.gen += 1;
    if (state.ticking || document.hidden) return;       // 后台标签页不轮询：切回来时再刷新
    state.ticking = true;
    try {
      const ov = await fetchOverview();
      state.checkedAt = Date.now();                      // 刚刚和 Argus 对过话：界面上"更新于 N 秒前"从这里算
      state.error = "";
      if (ov) {                                          // null = 自上次以来什么都没变
        state.idle = 0;
        const prev = state.overview;
        state.overview = ov;
        const sigs = ov.sessions.map(sig);
        renderStatus(ov);
        const prevSigs = state.sigs;
        state.sigs = sigs;
        if (!prev || prev.head_seq !== ov.head_seq || prev.partial !== ov.partial || !prevSigs || prevSigs.length !== sigs.length
          || sigs.some(function (s, i) { return s !== prevSigs[i]; })) renderSidebar();
        const index = ov.sessions.findIndex(function (r) { return r.id === state.sid; });
        if (!prev) {                                           // 第一次加载：按地址栏里带的会话打开，没有就看最近有活动的那个
          const want = state.pending && state.pending.sid;
          select(index < 0 ? (want && ov.sessions.some(function (r) { return r.id === want; }) ? want : pick(ov.sessions)) : state.sid);
          if (state.pending && state.pending.tab) switchTab(state.pending.tab);
          state.pending = null;
        } else if (index < 0) {
          if (state.sid && !ov.sessions.length) { state.sid = null; document.getElementById("content").replaceChildren(emptyState()); }
          else if (state.sid) select(pick(ov.sessions));      // 当前会话已经不在列表里
          else if (ov.sessions.length) select(pick(ov.sessions));
        } else if (!state.session || sigs[index] !== state.sessionSig) loadSession();   // 只有当前会话自己变了才重新拉详情
      } else {
        state.idle += 1;
      }
      if (state.live && state.tab === "live") await pollEvents();
    } catch (err) {
      state.error = String(err && err.message ? err.message : err);
      renderStatusError(err);
    } finally {
      state.ticking = false;
      updateFresh();
      schedule();
    }
  }
  function pick(rows) {   // 默认看最近有活动的主会话（列表按最后活动时间倒序）
    if (!rows.length) return null;
    const main = rows.filter(function (r) { return !r.is_subagent; });
    return (main.length ? main : rows)[0].id;
  }
  // 换了显示方式（简明 / 专业）：列表和当前会话都按新的叫法重画一遍，停在原地
  function rerenderAll() {
    document.querySelectorAll(".seg-btn").forEach(function (b) { b.setAttribute("aria-pressed", b.dataset.mode === mode() ? "true" : "false"); });
    renderSidebar();
    if (state.overview) renderStatus(state.overview);
    if (state.session) showSession(state.session, state.sessionSig);
  }

  // ---------- 弹层：提醒面板、菜单、术语表、帮助 ----------
  // 弹层分两类：面板和菜单贴着按钮展开，点外面就关；术语表和帮助是全屏级的，带遮罩
  let backdrop = null;
  let openLayer = null;      // 当前打开的弹层元素
  let layerOwner = null;     // 打开它的按钮：关闭后把焦点还回去
  function popupLayer(target, owner) {
    const el = typeof target === "string" ? document.getElementById(target) : target;
    const opening = el.hidden;
    closeLayers();
    if (!opening) return null;                             // 本来就开着：这次点击只负责关
    el.hidden = false;
    openLayer = el; layerOwner = owner || null;
    if (owner) owner.setAttribute("aria-expanded", "true");
    const focusable = el.querySelector("input, select, button, [tabindex]");
    if (focusable) focusable.focus();
    return el;
  }
  function modalLayer(target, owner) {
    const el = popupLayer(target, owner);
    if (!el) return;
    backdrop = h("button", { type: "button", class: "backdrop", "aria-label": "关闭", onclick: closeLayers });
    document.body.insertBefore(backdrop, el);
  }
  function closeLayers() {
    if (backdrop) { backdrop.remove(); backdrop = null; }
    ["popover", "glossary", "helpbox"].forEach(function (id) { document.getElementById(id).hidden = true; });
    document.querySelectorAll(".menu").forEach(function (el) { el.hidden = true; });
    // 焦点还在弹层里（比如按了 Esc）才把它还回去：点到外面关掉时，别把用户的焦点抢走
    if (layerOwner && (document.activeElement === document.body || (openLayer && openLayer.contains(document.activeElement)))) layerOwner.focus();
    if (layerOwner) layerOwner.setAttribute("aria-expanded", "false");
    openLayer = null; layerOwner = null;
  }
  document.addEventListener("mousedown", function (event) {
    if (!openLayer || backdrop) return;                    // 带遮罩的弹层由遮罩自己负责关闭
    if (openLayer.contains(event.target)) return;
    if (layerOwner && layerOwner.contains(event.target)) return;
    closeLayers();
  });

  // ---------- 导出 ----------
  function exportHref(sid, format) { return "/api/export?id=" + encodeURIComponent(sid) + "&format=" + format; }
  // 导出菜单的内容。顶栏和会话页各有一份：没选会话时，前四项不可用并说明原因；“全部会话一览”随时可用
  function buildExportItems(box) {
    const sid = state.sid;
    box.appendChild(h("div", { class: "menu-title", text: "导出审计报告" }));
    if (!sid) box.appendChild(h("p", { class: "menu-note", text: "先在左边选一个对话，才能导出它的审计报告。" }));
    const rows = [
      ["md", "file", "Markdown（.md）", "排版好的审计报告：结论、风险发现、改动清单都在里面"],
      ["text", "file", "纯文本（.txt）", "同样内容的纯文本版"],
      ["json", "braces", "数据（JSON）", "全部数据的机器可读格式"]];
    rows.forEach(function (r) {
      box.appendChild(sid
        ? h("a", { class: "menu-item", role: "menuitem", href: exportHref(sid, r[0]), download: true, title: r[3] }, icon(r[1]), h("span", { class: "lbl" }, r[2]))
        : h("span", { class: "menu-item disabled", role: "menuitem", "aria-disabled": "true", title: "先在左边选一个对话" }, icon(r[1]), h("span", { class: "lbl" }, r[2])));
    });
    box.appendChild(sid
      ? h("button", { type: "button", class: "menu-item", role: "menuitem", title: "用浏览器的打印功能把这份报告存成 PDF（打印时只保留正文）",
          onclick: function () { closeLayers(); window.print(); } }, icon("printer"), h("span", { class: "lbl" }, "打印 / 另存为 PDF"))
      : h("span", { class: "menu-item disabled", role: "menuitem", "aria-disabled": "true", title: "先在左边选一个对话" }, icon("printer"), h("span", { class: "lbl" }, "打印 / 另存为 PDF")));
    box.appendChild(h("div", { class: "menu-sep" }));
    box.appendChild(h("a", { class: "menu-item", role: "menuitem", href: "/api/export?format=csv", download: true,
      title: "所有对话的名称、时间、结论和各类数量，导出成表格（CSV）" }, icon("table"), h("span", { class: "lbl" }, "全部会话一览（Excel 表格 .csv）")));
  }
  function renderExportMenu() { buildExportItems(document.getElementById("export-menu")); }
  // 会话页页头用的另一份导出菜单：每次渲染现做一份，跟着当前会话走
  function exportMenu() {
    const el = h("div", { class: "menu", role: "menu", "aria-label": "导出审计报告", hidden: true });
    buildExportItems(el);
    return el;
  }

  // ---------- 提醒中心 ----------
  function alertsOpenCount() {
    const ov = state.overview || {};
    return typeof ov.alerts_open === "number" ? ov.alerts_open : (ov.alerts || []).length;
  }
  function alertTitle(a) { return a.title || titleOf(a.session) || ""; }
  // 提醒面板和“已处理”列表共用的行：主体可点（跳会话），悬停或聚焦时右侧出现消除 / 恢复的小按钮
  function alertRow(a, opts) {
    const title = alertTitle(a);
    const row = h("div", { class: "alert-row" + (opts.restore ? " is-dismissed" : "") });
    if (opts.jump) {
      const go = function () { closeLayers(); select(a.session); };
      row.setAttribute("role", "button");
      row.tabIndex = 0;
      row.addEventListener("click", go);
      row.addEventListener("keydown", function (event) { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); go(); } });
    }
    row.appendChild(h("span", { class: "dot-inline " + (a.severity || "info"), "aria-hidden": "true" }));
    const main = h("div", { class: "main" },
      h("div", { class: "hl", text: a.headline || "本回合有需要你看的地方" }),
      h("div", { class: "meta" }, rel(a.ts), title ? h("span", { class: "private", text: title }) : null));
    const items = (a.items || []).slice(0, 3);
    if (items.length) main.appendChild(h("ul", { class: "ev" }, items.map(function (line) { return h("li", {}, privLine(line)); })));
    row.appendChild(main);
    const acts = h("div", { class: "alert-acts" });
    if (opts.dismiss && a.id) acts.appendChild(iconBtn("check", "消除", function (event) { event.stopPropagation(); dismissAlert(a.id, a.session); }, "消除这条提醒"));
    if (opts.restore && a.id) acts.appendChild(iconBtn("restore", "恢复", function (event) { event.stopPropagation(); restoreAlert(a.id); }, "恢复成未处理"));
    if (opts.jump) acts.appendChild(iconBtn("arrow-right", "打开会话", function (event) { event.stopPropagation(); closeLayers(); select(a.session); }, "打开这个会话"));
    if (acts.childNodes.length) row.appendChild(acts);
    return row;
  }
  function privLine(line) { return h("span", { class: "private" }, rich(line)); }
  function renderAlerts() {
    const box = document.getElementById("popover");
    const ov = state.overview || {};
    const open = ov.alerts || [];
    const dismissed = ov.alerts_dismissed || [];
    const openCount = typeof ov.alerts_open === "number" ? ov.alerts_open : open.length;
    // 旧版后端的提醒没有 id：只能看，不能消除。界面上不出现消除按钮，免得点了报错
    const manageable = open.concat(dismissed).some(function (a) { return a.id; });
    box.textContent = "";
    const head = h("div", { class: "popover-head" }, h("h2", { id: "alerts-title", text: "提醒" }));
    if (openCount) head.appendChild(h("span", { class: "count-pill", text: openCount + " 条未处理" }));
    if (manageable && open.length) head.appendChild(h("button", { type: "button", class: "btn small", title: "把列表里的提醒全部标为已处理（之后可以在下面恢复）", onclick: dismissAllAlerts }, "全部消除"));
    box.appendChild(head);
    const body = h("div", { class: "popover-body" });
    if (!open.length) {
      body.appendChild(h("div", { class: "alert-empty" }, icon("bell-off", 30),
        h("p", { text: "没有需要你处理的提醒" }),
        h("p", { class: "muted", text: "AI 每做完一轮，Argus 发现需要你看的问题时才提醒。" })));
    } else {
      open.forEach(function (a) { body.appendChild(alertRow(a, { jump: true, dismiss: manageable })); });
    }
    if (state.showDismissed && dismissed.length) {
      body.appendChild(h("p", { class: "menu-note", text: "已处理的提醒（新的在前）" }));
      dismissed.forEach(function (a) { body.appendChild(alertRow(a, { jump: true, restore: manageable })); });
    }
    box.appendChild(body);
    if (manageable && dismissed.length) {
      box.appendChild(h("div", { class: "popover-foot" },
        h("button", { type: "button", class: "linklike", onclick: function () { state.showDismissed = !state.showDismissed; renderAlerts(); } },
          (state.showDismissed ? "收起已处理的" : "查看已处理的") + "（" + dismissed.length + "）"),
        h("span", { class: "spacer" }),
        state.showDismissed ? h("button", { type: "button", class: "linklike", title: "把已处理的提醒全部恢复成未处理", onclick: restoreAllAlerts }, "全部恢复") : null));
    }
  }
  // 消除 / 恢复一条提醒。成功后直接用返回的数据刷新角标和面板（等下一次轮询也行，但那样要等到下一拍）
  async function alertsPost(body) {
    const data = await postJSON("/api/alerts", Object.assign({ token: state.token }, body));
    const ov = state.overview;
    if (ov) {
      ov.alerts = data.alerts || [];
      ov.alerts_dismissed = data.alerts_dismissed || [];
      ov.alerts_open = typeof data.alerts_open === "number" ? data.alerts_open : ov.alerts.length;
      renderStatus(ov);
    }
    if (!document.getElementById("popover").hidden) renderAlerts();
    return data;
  }
  async function dismissAlert(id, sid) {
    try {
      await alertsPost({ action: "dismiss", id: id });
      toast("已消除 1 条提醒", { label: "撤销", fn: function () { restoreAlert(id); } });
      if (sid) invalidateSession(sid);                     // 会话页里的提醒卡要跟着消失：作废缓存重拉详情
    } catch (err) { toast("没有消除：" + err.message); }
  }
  async function restoreAlert(id) {
    try {
      const data = await alertsPost({ action: "restore", id: id });
      toast("已恢复 1 条提醒");
      const a = (data.alerts || []).filter(function (x) { return x.id === id; })[0];
      if (a && a.session) invalidateSession(a.session);
    } catch (err) { toast("没有恢复：" + err.message); }
  }
  async function dismissAllAlerts() {
    const ids = ((state.overview || {}).alerts || []).filter(function (a) { return a.id; }).map(function (a) { return a.id; });
    if (!ids.length) return;
    try {
      await alertsPost({ action: "dismiss", all: true });
      toast("已消除 " + ids.length + " 条提醒", { label: "撤销", fn: function () { restoreMany(ids); } });
      invalidateAllSessions();                             // 可能涉及多个会话：把手里所有详情缓存作废，需要时自然重拉
    } catch (err) { toast("没有消除：" + err.message); }
  }
  async function restoreAllAlerts() {
    try {
      await alertsPost({ action: "restore", all: true });
      toast("已恢复全部提醒");
      invalidateAllSessions();
    } catch (err) { toast("没有恢复：" + err.message); }
  }
  async function restoreMany(ids) {
    let touched = false;
    for (let i = 0; i < ids.length; i++) {
      try { await alertsPost({ action: "restore", id: ids[i] }); touched = true; } catch (err) { /* 一条没恢复不影响其余 */ }
    }
    // 恢复之后会话页的提醒卡要回来：这些提醒可能属于任何一个看过的会话，把手里的缓存都作废
    if (touched) invalidateAllSessions();
  }

  // ---------- 设置菜单（“显示与设置”） ----------
  async function saveConfig(set) {
    const data = await postJSON("/api/config", { token: state.token, set: set });
    if (state.overview && data.config) state.overview.config = data.config;
    return data;
  }
  async function toggleNotify(rowBtn) {
    const cfg = (state.overview && state.overview.config) || {};
    const wasOn = (cfg.notify || "auto") !== "none";      // toast / beep 也算开着：用户关了再开，就回到 auto
    const next = wasOn ? "none" : "auto";
    rowBtn.setAttribute("aria-checked", next !== "none" ? "true" : "false");   // 先改显示，失败了再退回来
    try {
      await saveConfig({ notify: next });
      toast(next === "none" ? "已关闭桌面通知" : "已开启桌面通知");
    } catch (err) {
      rowBtn.setAttribute("aria-checked", wasOn ? "true" : "false");
      toast("设置没有保存：" + err.message);
    }
  }
  async function saveSeverity(sel) {
    const cfg = (state.overview && state.overview.config) || {};
    const prev = cfg.alert_severity || "high";
    try {
      await saveConfig({ alert_severity: sel.value });
      const hit = ALERT_SEVERITY.filter(function (x) { return x[0] === sel.value; })[0];
      toast("提醒等级已改为“" + (hit ? hit[1] : sel.value) + "”");
    } catch (err) {
      sel.value = prev;
      toast("设置没有保存：" + err.message);
    }
  }
  function renderSettingsMenu() {
    const box = document.getElementById("settings-menu");
    const cfg = (state.overview && state.overview.config) || {};
    box.textContent = "";
    box.appendChild(h("button", { type: "button", class: "menu-item", role: "menuitem", title: "正文里带虚线下划线的词都在这里解释",
      onclick: function () { openGlossary(null, document.getElementById("settings-btn")); } }, icon("book"), h("span", { class: "lbl" }, "术语表")));
    box.appendChild(h("button", { type: "button", class: "menu-item", role: "menuitem", title: "怎么用 Argus、全部键盘快捷键",
      onclick: function () { renderHelp(); modalLayer("helpbox", this); } }, icon("help"), h("span", { class: "lbl" }, "快捷键与帮助")));
    box.appendChild(h("div", { class: "menu-sep" }));
    box.appendChild(h("button", { type: "button", class: "menu-item", role: "menuitemcheckbox", "aria-checked": settings.privacy ? "true" : "false",
      title: "模糊名称、指令和操作对象，方便截图和投屏",
      onclick: function () { settings.privacy = !settings.privacy; saveSettings(); applyPrivacy(); this.setAttribute("aria-checked", settings.privacy ? "true" : "false"); } },
      icon("eye-off"), h("span", { class: "grow" }, "隐私模式"), h("span", { class: "switch", "aria-hidden": "true" })));
    const notifyOn = (cfg.notify || "auto") !== "none";
    box.appendChild(h("button", { type: "button", class: "menu-item", role: "menuitemcheckbox", "aria-checked": notifyOn ? "true" : "false",
      title: "Argus 发现问题时弹系统通知。关掉只影响弹窗：提醒本身始终会在铃铛里",
      onclick: function () { toggleNotify(this); } },
      icon("bell"), h("span", { class: "grow" }, "桌面通知"), h("span", { class: "switch", "aria-hidden": "true" })));
    const sevSel = h("select", { "aria-label": "提醒等级", onchange: function () { saveSeverity(this); } },
      ALERT_SEVERITY.map(function (x) { return h("option", { value: x[0], selected: (cfg.alert_severity || "high") === x[0] }, x[1]); }));
    box.appendChild(h("div", { class: "menu-row" }, icon("warn"), h("span", { class: "grow", text: "提醒等级" }), sevSel));
    box.appendChild(h("p", { class: "menu-note", text: "AI 每做完一轮，达到这个等级的问题才提醒你。" }));
    box.appendChild(h("div", { class: "menu-sep" }));
    const themeSeg = h("div", { class: "theme-seg", role: "group", "aria-label": "配色" });
    [["auto", "monitor", "跟随系统"], ["light", "sun", "浅色"], ["dark", "moon", "深色"]].forEach(function (t) {
      themeSeg.appendChild(h("button", { type: "button", dataset: { theme: t[0] }, "aria-pressed": settings.theme === t[0] ? "true" : "false",
        title: "配色：" + t[2], onclick: function () { settings.theme = t[0]; saveSettings(); applyTheme(); } }, icon(t[1], 13), t[2]));
    });
    box.appendChild(h("div", { class: "menu-row wrap" }, h("span", { class: "row-label", text: "配色" }), themeSeg));
  }

  // ---------- 术语表、帮助 ----------
  function openGlossary(term, owner) {
    const box = document.getElementById("glossary");
    const list = h("dl", {});
    T.glossary.forEach(function (g, i) {
      list.appendChild(h("div", { class: "term-item", id: "term-" + i, tabindex: "-1" },
        h("dt", { text: g.term }), h("dd", {}, rich(g.text))));
    });
    box.replaceChildren(h("button", { type: "button", class: "btn small close", onclick: closeLayers }, icon("x", 13), "关闭"),
      h("h2", { id: "glossary-title", text: "术语表" }),
      h("p", { class: "hint", text: "正文里带虚线下划线的词都在这里。看不懂哪个词，点它就跳到这里。" }),
      list);
    modalLayer("glossary", owner);
    if (term) {
      const i = T.glossary.findIndex(function (g) { return g.term === term; });
      const el = i >= 0 ? document.getElementById("term-" + i) : null;
      if (el) { el.scrollIntoView({ block: "center" }); el.classList.add("hit"); }
    }
  }
  function renderHelp() {
    const rows = [["/", "Ctrl + K", "搜索会话"], ["Enter", "", "打开第一个搜索结果"], ["Esc", "", "清空搜索 / 关闭弹出的面板"],
      ["[", "]", "上一个 / 下一个会话"], ["1", "8", "切到第 1 到第 8 个标签页"], ["←", "→", "在标签页之间移动"], ["?", "", "显示或收起这份快捷键"]];
    document.getElementById("helpbox").replaceChildren(
      h("button", { type: "button", class: "btn small close", onclick: closeLayers }, icon("x", 13), "关闭"),
      h("h2", { id: "help-title", text: "怎么用 Argus" }),
      h("ol", { class: "examples" },
        h("li", { text: "左边选一个对话。每个对话下面有一句话，告诉你它有没有问题。" }),
        h("li", { text: "最上面是结论：先看“需要你马上确认”的，再看“建议你做的事”。" }),
        h("li", { text: "右上角的铃铛是提醒中心：点一条跳到那个对话，处理完点“消除”，它就不会再挂着。" }),
        h("li", { text: "右上角的“导出”能下载这份对话的审计报告（Markdown / 纯文本 / JSON），或全部对话的一览表格。" }),
        h("li", { text: "哪一条看不懂就点“查看技术细节”；带虚线的词点开有解释。" }),
        h("li", { text: "不是问题的条目点“这不是问题”，它就不再计入；标错了随时能撤销。" })),
      h("h3", { text: "键盘" }),
      h("table", {}, h("tbody", {}, rows.map(function (r) {
        return h("tr", {}, h("td", {}, h("kbd", { text: r[0] }), r[1] ? [document.createTextNode(" / "), h("kbd", { text: r[1] })] : null), h("td", { text: r[2] }));
      }))));
  }

  // ---------- 设置：显示方式、配色、隐私模式 ----------
  function applyTheme() {
    const root = document.documentElement;
    if (settings.theme === "auto") delete root.dataset.theme; else root.dataset.theme = settings.theme;
    // 设置菜单正开着的话，把三态分段的选中态同步过来
    document.querySelectorAll(".theme-seg [data-theme]").forEach(function (b) {
      b.setAttribute("aria-pressed", b.dataset.theme === settings.theme ? "true" : "false");
    });
  }
  function applyPrivacy() {
    document.body.classList.toggle("privacy", !!settings.privacy);
    if (state.session) document.title = (settings.privacy || !state.session.session.title ? "" : state.session.session.title + " · ") + "Argus";
  }
  function applySettings() {
    document.querySelectorAll(".seg-btn").forEach(function (b) { b.setAttribute("aria-pressed", b.dataset.mode === mode() ? "true" : "false"); });
    applyTheme();
    applyPrivacy();
  }

  // ---------- 复制 ----------
  async function copyText(text, okMsg) {
    try {
      if (!navigator.clipboard || !window.isSecureContext) throw new Error("这个页面写不了剪贴板");
      await navigator.clipboard.writeText(String(text || ""));
      toast(okMsg || "已复制");
    } catch (err) { toast("复制失败：" + err.message); }
  }

  // ---------- 窄屏抽屉 ----------
  function openDrawer() { document.body.classList.add("drawer-open"); document.getElementById("scrim").hidden = false; }
  function closeDrawer() { document.body.classList.remove("drawer-open"); document.getElementById("scrim").hidden = true; }

  // 给 views.js 用的：常量、状态、工具函数。mark 是"发误报标记"的函数；给文字加高亮的叫 markText
  const A = { SEV, SEV_RANK, VERDICT, VERDICT_ORDER, GOAL_KIND, GOAL_VERDICT, GOAL_ORDER, KIND, TABS, TAB_NAME, T, state, settings, views: {},
    h, fmtTime, stamp, fmtDur, fmtMs, clip, rel, mode, sevLabel, verdictLabel, goalVerdictLabel, goalKindLabel, categoryLabel, tabName, tabClass, sevChip,
    modeChips, hostChip, rich, markText, terms, levelOf, stateText, switchTab, toggleOpen, renderTab, landingTab, titleOf, mark, closeLayers, openGlossary,
    saveSettings, getJSON, restartLive, updateFresh, loadText, select, icon, iconBtn, brandMark, toast, copyText, exportMenu, popupLayer, dismissAlert,
    invalidateSession, closeDrawer };
  window.Argus = A;

  // ---------- 顶栏的图标与事件 ----------
  function initTopbar() {
    document.getElementById("logo").appendChild(brandMark(22));
    const searchIcon = document.querySelector(".side-search .search-icon");
    if (searchIcon) searchIcon.appendChild(icon("search", 14));
    const bell = document.getElementById("bell");
    bell.appendChild(icon("bell"));
    bell.addEventListener("click", function () { renderAlerts(); popupLayer("popover", bell); });
    const exportBtn = document.getElementById("export-btn");
    exportBtn.insertBefore(icon("download"), exportBtn.firstChild);
    exportBtn.appendChild(icon("chevron-down", 13));
    exportBtn.addEventListener("click", function () { renderExportMenu(); popupLayer("export-menu", exportBtn); });
    const settingsBtn = document.getElementById("settings-btn");
    settingsBtn.appendChild(icon("sliders"));
    settingsBtn.addEventListener("click", function () { renderSettingsMenu(); popupLayer("settings-menu", settingsBtn); });
    const toggle = document.getElementById("sidebar-toggle");
    toggle.appendChild(icon("menu"));
    toggle.addEventListener("click", function () {
      if (document.body.classList.contains("drawer-open")) closeDrawer(); else openDrawer();
    });
    document.getElementById("scrim").addEventListener("click", closeDrawer);
  }

  // ---------- 事件 ----------
  document.querySelectorAll(".seg-btn").forEach(function (b) {
    b.addEventListener("click", function () { settings.mode = b.dataset.mode; saveSettings(); rerenderAll(); });
  });

  const search = document.getElementById("search");
  search.addEventListener("input", function () { state.q = this.value; renderSidebar(); });
  search.addEventListener("keydown", function (event) {
    if (event.key === "Enter") {                                // 回车：打开第一个结果
      const first = visibleSessions()[0];
      if (first) select(first.id);
    } else if (event.key === "Escape") {
      event.preventDefault();
      if (this.value) { this.value = ""; state.q = ""; renderSidebar(); }   // 先清空；再按一次才离开输入框
      else this.blur();
    }
  });
  document.getElementById("sessions").addEventListener("keydown", function (event) {
    const rows = visibleSessions();
    if (!rows.length) return;
    const i = rows.findIndex(function (r) { return r.id === state.sid; });
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      const next = event.key === "ArrowDown" ? Math.min(rows.length - 1, i + 1) : Math.max(0, i < 0 ? 0 : i - 1);
      focusSession(rows[next].id);
    } else if (event.key === "Home") { event.preventDefault(); focusSession(rows[0].id); }
    else if (event.key === "Enter" || event.key === " ") { event.preventDefault(); focusSession(rows[i < 0 ? 0 : i].id); }
  });
  document.addEventListener("keydown", function (event) {      // 在页面的任何位置按这些键
    const el = event.target;
    const typing = el && (/^(INPUT|TEXTAREA|SELECT)$/.test(el.tagName) || el.isContentEditable);
    if (event.key === "Escape") {
      if (openLayer || backdrop) { closeLayers(); return; }
      if (document.body.classList.contains("drawer-open")) { closeDrawer(); return; }
    }
    // 菜单开着时，上下键在菜单项之间移动
    if (openLayer && (event.key === "ArrowDown" || event.key === "ArrowUp") && (!el || el.tagName !== "SELECT")
        && openLayer.querySelector("[role='menuitem']")) {
      const items = Array.prototype.filter.call(openLayer.querySelectorAll("[role='menuitem']"),
        function (item) { return item.getAttribute("aria-disabled") !== "true"; });
      if (items.length) {
        event.preventDefault();
        const i = items.indexOf(document.activeElement);
        items[event.key === "ArrowDown" ? (i + 1) % items.length : (i - 1 + items.length) % items.length].focus();
      }
      return;
    }
    if (typing) return;
    if (event.key === "/" || ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k")) {
      event.preventDefault();
      search.focus();
      search.select();
    } else if (event.key === "?" || (event.shiftKey && event.key === "/")) {
      event.preventDefault();
      renderHelp();
      modalLayer("helpbox", document.getElementById("settings-btn"));
    } else if (event.key === "[" || event.key === "]") {
      const rows = visibleSessions();
      if (!rows.length) return;
      const i = rows.findIndex(function (r) { return r.id === state.sid; });
      focusSession(rows[event.key === "]" ? Math.min(rows.length - 1, i + 1) : Math.max(0, i < 0 ? 0 : i - 1)].id);
    } else if (/^[1-8]$/.test(event.key) && state.session) {
      event.preventDefault();
      switchTab(TABS[Number(event.key) - 1]);
    }
  });
  document.addEventListener("click", function (event) {
    const tab = event.target.closest ? event.target.closest(".tab") : null;
    if (tab) switchTab(tab.dataset.tab);
  });
  window.addEventListener("hashchange", function () {
    const want = readHash();
    if (want.sid && want.sid !== state.sid && state.overview && state.overview.sessions.some(function (r) { return r.id === want.sid; })) select(want.sid);
    if (want.tab) switchTab(want.tab);
  });

  document.getElementById("live").addEventListener("click", function () {
    state.live = !state.live;
    this.classList.toggle("paused", !state.live);
    this.textContent = state.live ? "实时" : "已暂停";
    this.setAttribute("aria-pressed", state.live ? "true" : "false");
    this.title = state.live ? "点击暂停实时刷新" : "点击恢复";
    if (state.live) restartLive();
    if (state.tab === "live") renderTab();
  });

  // 标签页切到后台就停止轮询（开着一堆标签页时，每个都每 2 秒问一遍是在白耗 CPU）；切回来立刻刷新一次
  document.addEventListener("visibilitychange", function () {
    if (document.hidden) return;
    if (state.live) restartLive();       // 不在的时候发生的事件不补播：实时页从现在开始
    tick();                               // 已经排下的那次轮询会被它作废，不会变成两条链
  });

  state.pending = readHash();
  state.filters.subagents = !!settings.subagents;
  initTopbar();
  applySettings();
  loadText().then(rerenderAll);
  window.setInterval(updateFresh, 1000);
  updateFresh();

  function start() { tick(); }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start);
  else start();
}());
