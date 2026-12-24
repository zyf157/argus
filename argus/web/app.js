/* Argus 仪表盘 —— 核心：状态、轮询、布局。各标签页的渲染在 views.js。
   无依赖、无构建；所有动态文本都通过 textContent / 文本节点写入（不拼 HTML）。 */
(function () {
  "use strict";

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
  const TABS = [["goals", "目标对照"], ["claims", "自述核对"], ["findings", "风险发现"], ["changes", "改动清单"],
    ["timeline", "时间线"], ["turns", "回合"], ["live", "实时事件"], ["coverage", "覆盖对账"]];
  const POLL_MS = 2000;         // 有动静时每 2 秒问一次
  const IDLE_POLL_MS = 5000;    // 连着几次都没变化：放宽到 5 秒（新数据最多晚几秒出现，机器上少跑一堆请求）
  const IDLE_AFTER = 3;

  // tabAuto：你还没有亲手选过标签页——这时每个会话打开时落在最该看的一页（有能核对的要求就看目标对照，否则看自述核对）
  const state = { overview: null, sigs: null, sid: null, session: null, sessionSig: null, tab: "goals", tabAuto: true,
    lastSeq: null, live: true, events: [], gen: 0, ticking: false, idle: 0, checkedAt: 0,
    open: {}, q: "", filter: { min: 4, q: "", onlyRisk: true, turn: null, call: null } };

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
        else if (value === true) el.setAttribute(key, "");
        else el.setAttribute(key, String(value));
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
  function fmtDur(s) {
    s = Math.max(0, Math.round(s || 0));
    const hh = Math.floor(s / 3600), mm = Math.floor((s % 3600) / 60), ss = s % 60;
    return hh ? hh + " 小时 " + mm + " 分" : mm ? mm + " 分 " + ss + " 秒" : ss + " 秒";
  }
  function clip(text, n) { text = String(text || ""); return text.length > n ? text.slice(0, n - 1) + "…" : text; }
  function sevChip(sev, n) { return n ? h("span", { class: "chip " + sev, text: SEV[sev] + n }) : null; }
  function modeChips(modes) { return (modes || []).map(function (m) { return h("span", { class: "chip mode", text: m }); }); }
  // 会话来自哪个宿主；"宿主记录"表示它是从宿主自己的本地会话记录导入的，不是 hook 独立采集的
  function hostChip(r) {
    if (!r.harness_label) return null;
    const how = r.imported ? "来自宿主自己的本地会话记录：非独立采集，权限确认过程不可见"
      : r.history_turns ? "接入 Argus 之后的操作由 hook 独立采集；接入之前的历史来自宿主自己的本地会话记录"
      : "由 Argus 的 hook 独立采集";
    return h("span", { class: "chip " + (r.imported ? "imported" : "host"), title: how,
      text: r.harness_label + (r.imported ? "·宿主记录" : "") });
  }
  // 老会话续聊：前几个回合是接入 Argus 之前的历史（宿主记录）
  function historyChip(r) {
    if (r.imported || !r.history_turns) return null;
    return h("span", { class: "chip imported",
      title: "前 " + r.history_turns + " 个回合是接入 Argus 之前的历史，来自宿主自己的本地会话记录：非独立采集，权限确认过程不可见",
      text: "接入前历史 " + r.history_turns });
  }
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

  // ---------- 顶栏 / 侧栏 ----------
  function renderStatus(ov) {
    const badge = document.getElementById("integrity");
    const v = ov.integrity || {};
    badge.textContent = v.ok ? "日志完整 ✓ " + v.count + " 条" : "日志完整性存疑 ✗";
    badge.className = "badge " + (v.ok ? "ok" : "bad");
    badge.title = v.ok ? "哈希链校验通过（链头 #" + v.head_seq + "）" : (v.errors || []).slice(0, 3).join("；");
    document.getElementById("datadir").textContent = ov.data_dir || "";
  }
  function renderStatusError(err) {
    const badge = document.getElementById("integrity");
    badge.textContent = "连接中断";
    badge.className = "badge bad";
    badge.title = String(err && err.message ? err.message : err);
  }
  // ---------- 会话列表与搜索 ----------
  // 搜索框里的关键词（小写，按空白拆开）；多个关键词都要命中
  function terms() { return state.q.trim().toLowerCase().split(/\s+/).filter(Boolean); }
  function visibleSessions() {
    const rows = state.overview ? state.overview.sessions : [];
    const qs = terms();
    if (!qs.length) return rows;
    return rows.filter(function (r) {
      // 名称、会话 ID、工作区、宿主、首条指令里有这个关键词就算命中
      const hay = (r.title + "\n" + r.id + "\n" + (r.workspace || "") + "\n" + (r.harness_label || "") + "\n" + (r.prompt || "")).toLowerCase();
      return qs.every(function (t) { return hay.indexOf(t) !== -1; });
    });
  }
  // 把命中的关键词标出来。ranges 是 [起点, 终点)，重叠的区间合并
  function mark(text, qs) {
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
  // 列表里的时间：同一天是"月-日 起–止"；跨天的会话（老会话隔了几天又接着聊）两头都写日期
  function spanText(r) {
    const day = function (iso) { return iso.slice(5, 10); };
    return day(r.start) === day(r.end) ? day(r.start) + " " + r.start.slice(11, 16) + "–" + r.end.slice(11, 16)
      : day(r.start) + " → " + day(r.end) + " " + r.end.slice(11, 16);
  }
  function renderSidebar() {
    const ov = state.overview;
    if (!ov) return;
    const list = document.getElementById("sessions");
    const rows = visibleSessions();
    const qs = terms();
    const total = ov.sessions.length;
    document.getElementById("session-count").textContent = qs.length ? rows.length + " / " + total + " 个" : total + " 个";
    list.textContent = "";
    if (!rows.length) {
      list.appendChild(h("div", { class: "side-empty", text: total ? "没有名称、ID、工作区或指令里包含“" + state.q.trim() + "”的会话。" : "" }));
      return;
    }
    rows.forEach(function (r) {
      const sev = r.severities || {};
      const derived = r.title_source === "prompt";        // 宿主没有给这个会话命名：显示的是它的首条指令
      list.appendChild(h("div", { class: "session" + (r.id === state.sid ? " active" : ""), dataset: { sid: r.id },
        onclick: function () { select(r.id); } },
        h("div", { class: "name" + (derived ? " derived" : ""),
          title: (derived ? "宿主没有给这个会话命名，这里显示的是它的首条指令：" : (r.title_source ? "任务名称来自 " + (r.harness_label || r.title_source) + "：" : "")) + (r.title || "") },
          r.title ? mark(r.title, qs) : h("span", { class: "muted", text: "（无名称）" })),
        h("div", { class: "row1" },
          h("span", { class: "id", title: r.id + (r.is_subagent ? "\n子代理会话（由主会话里的 AI 派生）" : "主会话") }, mark(r.short, qs)),
          h("span", { class: "time", title: "开始 " + r.start.slice(0, 16).replace("T", " ") + "\n最后活动 " + r.end.slice(0, 16).replace("T", " "), text: spanText(r) })),
        h("div", { class: "chips" }, hostChip(r), historyChip(r), sevChip("critical", sev.critical), sevChip("high", sev.high), sevChip("medium", sev.medium),
          sevChip("low", sev.low), r.goals && r.goals.bad ? h("span", { class: "chip critical", title: "你明确提了、AI 却违反或没做到的要求（见“目标对照”）", text: "要求未达成 " + r.goals.bad }) : null,
          modeChips(r.modes)),
        h("div", { class: "meta", text: (r.turns || 0) + " 回合 · " + (r.calls || 0) + " 次调用 · 评分 " + (r.score || 0) }),
        r.top && r.top.length ? h("div", { class: "top", text: r.top[0] }) : null));
    });
  }
  function emptyState() {
    return h("div", { class: "empty" },
      h("h2", { text: ovSessions() ? "选择左侧的会话" : "还没有任何记录" }),
      h("p", { text: "Argus 通过宿主（ZCode / Claude Code / WorkBuddy / Codex / Copilot 等）的 hook 独立记录 AI 的每一次操作；没有 hook 的宿主（如千问办公）则读取它的本地会话记录。hook 在会话启动时加载：" }),
      h("pre", {}, "python -m argus agents                          # 看本机装了哪些 Agent、各自是否已接入\npython -m argus install --harness zcode --scope user --copy\n", h("em", { text: "然后新开一个会话。" })),
      h("p", { class: "muted" }, "想先看看效果？运行 ", h("code", { text: "python -m argus demo --dashboard" }), " 回放一段演示会话。"));
  }
  function ovSessions() { return state.overview ? state.overview.sessions.length : 0; }
  function setExport(sid) {
    for (const id of ["export-md", "export-json"]) {
      const el = document.getElementById(id);
      el.setAttribute("aria-disabled", sid ? "false" : "true");
      if (sid) el.setAttribute("href", "/api/export?id=" + encodeURIComponent(sid) + "&format=" + (id === "export-md" ? "md" : "json"));
    }
  }

  // ---------- 会话 ----------
  // 列表里的一行就是这个会话的"指纹"：回合数、调用数、评分、结论计数、末尾时间……任何一项变了它就变
  function sig(row) { return row ? JSON.stringify(row) : ""; }
  // 看过的会话留在手里（最近 12 个）：切回来时只要它那一行没变，直接用，不用再请求
  const seen = [];
  const SEEN_MAX = 12;
  function rowSig(ov, sid) {
    const row = (ov.sessions || []).find(function (r) { return r.id === sid; });
    return row ? sig(row) : null;
  }
  function showSession(s, signature) {
    state.session = s; state.sessionSig = signature;
    A.views.renderSession(s);
    document.title = (s.session.title ? s.session.title + " · " : "") + "Argus";
    setExport(s.session.id);
  }
  function loadingState(title) {
    return h("div", { class: "empty loading" }, h("h2", { text: "正在载入…" }), title ? h("p", { class: "muted", text: title }) : null);
  }
  async function select(id) {
    state.sid = id; state.session = null; state.sessionSig = null;
    state.filter.turn = null; state.filter.call = null; state.open = {};
    document.querySelectorAll(".session").forEach(function (el) { el.classList.toggle("active", el.dataset.sid === id); });
    await loadSession();
  }
  async function loadSession() {
    const content = document.getElementById("content");
    if (!state.sid) { content.replaceChildren(emptyState()); setExport(null); return; }
    const id = state.sid;
    const signature = state.overview ? rowSig(state.overview, id) : null;
    const cached = signature === null ? null : seen.find(function (x) { return x.sid === id && x.sig === signature; });
    if (cached) { showSession(cached.data, signature); return; }
    // 请求超过 150 毫秒还没回来才显示"正在载入"：正常几十毫秒就到了，不用闪一下
    const slow = window.setTimeout(function () {
      if (state.sid === id && !state.session) content.replaceChildren(loadingState(titleOf(id)));
    }, 150);
    try {
      const s = await getJSON("/api/session?id=" + encodeURIComponent(id));
      window.clearTimeout(slow);
      if (state.sid !== id || s.session.id !== id) return;   // 加载期间用户切换了会话
      showSession(s, signature);
      seen.push({ sid: id, sig: signature, data: s });
      if (seen.length > SEEN_MAX) seen.shift();
    } catch (err) {
      window.clearTimeout(slow);
      if (state.sid !== id) return;
      content.replaceChildren(h("div", { class: "card error", text: "加载失败：" + err.message }));
    }
  }
  function renderTab() {
    if (!state.session) return;
    document.querySelectorAll(".tab").forEach(function (el) { el.classList.toggle("active", el.dataset.tab === state.tab); });
    const box = document.getElementById("tabcontent");
    if (box) box.replaceChildren(A.views.render(state.tab, state.session));
  }
  function switchTab(tab) {
    state.tab = tab; state.tabAuto = false;
    if (tab === "live") restartLive();     // 打开实时页：从现在开始看，不补播之前发生的事件
    renderTab();
  }   // 你亲手选了标签页：之后切会话也停在这一页
  function toggleOpen(id) { state.open[id] = !state.open[id]; renderTab(); }
  // 还没亲手选过标签页时，这个会话该落在哪一页：有能核对的要求就看目标对照，否则看自述核对
  function landingTab(s) {
    const goals = (s && s.goals_detail) || [];
    return goals.some(function (g) { return g.verdict !== "uncheckable"; }) ? "goals" : "claims";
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
      if (ov) {                                          // null = 自上次以来什么都没变
        state.idle = 0;
        const prev = state.overview;
        state.overview = ov;
        const sigs = ov.sessions.map(sig);
        renderStatus(ov);
        const prevSigs = state.sigs;
        state.sigs = sigs;
        if (!prev || prev.head_seq !== ov.head_seq || !prevSigs || prevSigs.length !== sigs.length
          || sigs.some(function (s, i) { return s !== prevSigs[i]; })) renderSidebar();
        const index = ov.sessions.findIndex(function (r) { return r.id === state.sid; });
        if (index < 0) select(pick(ov.sessions));               // 第一次加载，或者当前会话已经不在列表里
        else if (!state.session || sigs[index] !== state.sessionSig) loadSession();   // 只有当前会话自己变了才重新拉详情
      } else {
        state.idle += 1;
      }
      if (state.live && state.tab === "live") await pollEvents();
    } catch (err) {
      renderStatusError(err);
    } finally {
      state.ticking = false;
      schedule();
    }
  }
  function pick(rows) {   // 默认看最近有活动的主会话（列表按最后活动时间倒序）
    if (!rows.length) return null;
    const main = rows.filter(function (r) { return !r.is_subagent; });
    return (main.length ? main : rows)[0].id;
  }

  const A = { SEV, SEV_RANK, VERDICT, VERDICT_ORDER, GOAL_KIND, GOAL_VERDICT, GOAL_ORDER, KIND, TABS, state, views: {},
    h, fmtTime, fmtDur, clip, sevChip, modeChips, switchTab, toggleOpen, getJSON, renderTab, landingTab, titleOf, mark, terms };
  window.Argus = A;

  // ---------- 搜索框 ----------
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
  document.addEventListener("keydown", function (event) {      // 在页面的任何位置按 / 或 Ctrl+K 都能开始搜索
    const el = event.target;
    if (el && (/^(INPUT|TEXTAREA|SELECT)$/.test(el.tagName) || el.isContentEditable)) return;
    if (event.key === "/" || ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k")) {
      event.preventDefault();
      search.focus();
      search.select();
    }
  });

  document.getElementById("live").addEventListener("click", function () {
    state.live = !state.live;
    this.classList.toggle("paused", !state.live);
    this.textContent = state.live ? "实时" : "已暂停";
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

  function start() { tick(); }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start);
  else start();
}());
