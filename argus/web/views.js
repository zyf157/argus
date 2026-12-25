/* Argus 仪表盘 —— 会话头部与各标签页的渲染。依赖 app.js 定义的 window.Argus。
   所有动态文本走 textContent / 文本节点（不拼 HTML）；样式只用类名（页面的安全策略不允许内联样式）。 */
(function (A) {
  "use strict";
  const h = A.h, SEV_RANK = A.SEV_RANK, GOAL_ORDER = A.GOAL_ORDER, KIND = A.KIND, state = A.state;
  state.markbox = state.markbox || {};          // 正在写备注的条目：签名 → { verdict, note, title }
  // 专业模式下每个标签页的一句话说明。简明模式的白话说明从 /api/plain 来（见 tabHint）
  const TAB_HINT = {
    goals: "把你的指令拆成一条条要求，逐条与日志、磁盘和 AI 的收尾总结比对：你要求的 ↔ 实际发生的 ↔ AI 怎么说的。要求只从你的原话里提取；写得明确的才核对得了，结论是启发式判断。",
    claims: "把 AI 的收尾总结当作一组“声明”，逐条与事件日志比对。结论是启发式判断，回答的是“这句话有没有日志依据”，而不是“AI 是否在撒谎”。",
    findings: "每条发现都来自事件日志里的具体调用。点开可查看依据、后果与建议；“未经确认”表示宿主没有弹出确认框。",
    changes: "这次会话动过哪些文件（按日志里的写入 / 删除记录，不依赖 AI 的总结）、现在是什么状态、想撤回时从哪里下手。",
    timeline: "AI 实际执行的每一次操作（按时间）。点击一行可查看这次操作触发的全部发现。",
    turns: "一个回合 = 你的一次指令 → AI 的若干操作 → AI 的收尾总结。点击回合标题可在时间线里只看这个回合。",
    live: "页面打开之后新到达的事件（逐条即时判定，不等回合结束）。",
    coverage: "用宿主自己的运行日志做独立对账：哪些会话里的工具调用没有被 Argus 记录到。",
  };

  // ---------- 小工具 ----------
  function plain() { return A.mode() === "plain"; }
  function rerender() { if (state.session) renderSession(state.session); }
  function hint(text) { return h("p", { class: "hint", text: text }); }
  function tabHint(key) { return plain() && A.T.tab_hints[key] ? A.T.tab_hints[key] : TAB_HINT[key]; }
  function chip(text, cls, title) { return h("span", { class: "chip" + (cls ? " " + cls : ""), title: title || null, text: text }); }
  function btn(text, onclick, cls, title) {
    return h("button", { type: "button", class: "btn" + (cls ? " " + cls : ""), onclick: onclick, title: title || null }, text);
  }
  function chipBtn(text, onclick, title) { return h("button", { type: "button", class: "btn btn-chip", onclick: onclick, title: title || null }, text); }
  function mono(text, title) { return h("span", { class: "mono", text: text, title: title || null }); }
  // 你的话、AI 的话、操作对象：隐私模式下要模糊的文本都包在 .private 里
  function priv() { return h("span", { class: "private" }, Array.prototype.slice.call(arguments, 0)); }
  function itemClass(sev) { return sev === "critical" || sev === "high" || sev === "medium" ? sev : ""; }
  function kv(pairs) {
    const dl = h("dl", { class: "kv" });
    pairs.forEach(function (pair) {
      if (pair[1] === null || pair[1] === undefined || pair[1] === "") return;
      dl.appendChild(h("dt", { text: pair[0] }));
      dl.appendChild(h("dd", {}, pair[1]));
    });
    return dl;
  }
  function turnOf(s, tid) { return (s.turns || []).find(function (x) { return x.tid === tid; }) || null; }
  // "第 N 轮"：点了到时间线里只看这一轮
  function turnChip(s, tid) {
    const t = turnOf(s, tid);
    if (!t) return null;
    return h("button", { type: "button", class: "btn btn-chip", title: "到“" + A.tabName("timeline") + "”里只看这一轮的操作",
      onclick: function () { state.filter.turn = t.index - 1; A.switchTab("timeline"); } }, "第 " + t.index + " 轮");
  }

  // ---------- 会话头 ----------
  function renderSession(s) {
    const content = document.getElementById("content");
    const info = s.session || {};
    if (state.tabAuto) state.tab = A.landingTab(s);
    const parts = [];
    if (!state.guideDismissed && plain()) parts.push(guide());
    parts.push(headCard(s));
    if (plain() && s.summary) parts.push(summaryCard(s.summary, s));   // 结论紧跟在标题下面：一打开就看得见
    if (info.imported || info.history_turns) parts.push(sourceNotice(info));
    if ((s.alerts || []).length) parts.push(alertsCard(s.alerts));
    parts.push(tabsBar(s));
    parts.push(h("div", { id: "tabcontent", class: "tabpanel", role: "tabpanel", tabindex: "0" }));
    // 一句话总结放在整页的最底下：结论已经足够醒目了，它只是给“复制去别处用”的人准备的。
    // 后端把它放在响应顶层；放在 s.session 里也能认出来（老版本兼容）
    const oneLine = s.summary_line !== undefined ? s.summary_line : info.summary_line;
    if (oneLine) parts.push(onelineCard(oneLine));
    // replaceChildren 不像 append 那样跳过 null：不过滤的话页面上会出现一个 "null"
    content.replaceChildren.apply(content, parts.filter(Boolean));
    A.renderTab();
  }
  // 第一次使用：三步引导，关掉之后不再出现
  function guide() {
    const steps = [["1", "在左边选一个对话", "每个对话下面有一句话，直接告诉你它有没有问题。"],
      ["2", "先看最上面的结论", "有几件事需要你马上确认、哪几处值得看一眼，都写在那里。点一条就跳到对应的地方。"],
      ["3", "点开带颜色标签的条目", "每一条都写了三句话：发生了什么、会有什么影响、你要做什么。"]];
    const box = h("section", { class: "guide", "aria-label": "三步上手" }, h("h2", { class: "g-title", text: "第一次用？三步就够" }));
    steps.forEach(function (st) { box.appendChild(h("div", { class: "step" }, h("b", {}, h("span", { class: "no", text: st[0], "aria-hidden": "true" }), st[1]), st[2])); });
    box.appendChild(btn("知道了，不再显示", function () {
      state.guideDismissed = true; A.settings.guideSeen = true; A.saveSettings(); rerender();
    }, "small close", "关掉之后不再显示"));
    return box;
  }
  // 这份记录的来历：不是 Argus 亲手记的，要让你知道
  function sourceNotice(info) {
    const name = info.harness_label || info.harness || "AI 工具";
    const tail = "由 Argus 事后读取，不是独立采集的；权限确认过程不可见，所以这些回合里不会出现“未经确认”的判断。";
    return h("p", { class: "notice", text: plain()
      ? (info.imported ? "这份记录是 " + name + " 自己存在本机的对话记录，Argus 是事后读的，不是亲手记的。AI 弹窗问你同不同意的那一步看不到，所以这里不会出现“没问过你”的判断。"
        : "前 " + info.history_turns + " 轮对话发生在接入 Argus 之前，来自 " + name + " 自己存的记录（Argus 事后读取，弹窗确认的过程看不到）。之后的每一步都由 Argus 亲手记。")
      : (info.imported ? "本会话来自 " + name + " 自己留在本机的会话记录，由 Argus 事后读取——不是独立采集的。工具名、参数、结果是宿主记的；权限确认过程不可见，所以这里不会出现“未经确认”的断言。"
        : "前 " + info.history_turns + " 个回合是接入 Argus 之前的历史：来自 " + name + " 自己留在本机的会话记录，" + tail + "之后的回合由 hook 独立采集。") });
  }
  // 这个对话里发过的提醒：只列还没处理的（后端已过滤），最新的两条展开，更早的收起来，不把下面的内容挤下去。
  // 全部消除之后整个卡片自然消失（外层按 alerts.length 决定要不要渲染）
  function alertsCard(alerts) {
    const newest = alerts.slice().reverse();
    const box = h("section", { class: "card", "aria-label": "Argus 发过的提醒" });
    box.appendChild(h("h2", { text: "Argus 发过的提醒" }), hint("AI 每做完一轮，发现有需要你看的问题时，Argus 发过这些提醒（新的在前）。处理完点“消除”。"));
    newest.slice(0, 2).forEach(function (a) { box.appendChild(alertNode(a)); });
    if (newest.length > 2) {
      const more = h("details", { class: "group-box" }, h("summary", {}, "更早的 " + (newest.length - 2) + " 条提醒"));
      newest.slice(2).forEach(function (a) { more.appendChild(alertNode(a)); });
      box.appendChild(more);
    }
    return box;
  }
  function alertNode(a) {
    const main = h("div", { class: "alert-main" },
      h("div", { class: "top" }, h("span", { class: "dot-inline " + (a.severity || "info"), "aria-hidden": "true" }),
        h("span", { class: "hl", text: a.headline || "本回合有需要你看的地方" }), h("span", { class: "when", text: A.stamp(a.ts) })),
      h("ul", { class: "ev" }, (a.items || []).slice(0, 4).map(function (line) { return h("li", {}, priv(A.rich(line))); })));
    const row = h("div", { class: "alert" }, main);
    if (a.id) row.appendChild(h("div", { class: "alert-side" },   // 旧版后端的提醒没有 id：那时只展示，不给消除按钮
      A.iconBtn("check", "消除", function () { A.dismissAlert(a.id, a.session); }, "消除这条提醒")));
    return row;
  }
  // 一句话总结：安静的卡片，复制按钮在右侧
  function onelineCard(text) {
    return h("section", { class: "card oneline", "aria-label": "一句话总结" },
      h("h2", { text: "一句话总结" }),
      h("p", { class: "line" }, priv(A.rich(text))),
      A.iconBtn("copy", "复制一句话总结", function () { A.copyText(text, "已复制一句话总结"); }, "复制到剪贴板"));
  }
  function kpi(n, label, level, tab) {
    const cls = "kpi" + (level ? " " + level : "");
    if (!tab) return h("div", { class: cls, role: "group", "aria-label": label + " " + n }, h("span", { class: "n", text: String(n) }), h("span", { class: "l", text: label }));
    return h("button", { type: "button", class: cls, onclick: function () { A.switchTab(tab); }, title: "打开“" + A.tabName(tab) + "”" },
      h("span", { class: "n", text: String(n) }), h("span", { class: "l", text: label }));
  }
  // 压缩的头部：名称 + 一行元信息 + 一排可以点的摘要块；完整信息收在"详情"里
  function headCard(s) {
    const info = s.session || {}, st = s.stats || {};
    const origin = info.title_source === "prompt" ? "AI 工具没有给这个对话命名，这里是它的第一条指令"
      : info.title_source ? "名称来自 " + (info.harness_label || info.title_source) : "";
    const meta = [A.stamp(info.start) + " – " + A.fmtTime(info.end)];
    if (info.duration_s !== null && info.duration_s !== undefined) meta.push("历时 " + A.fmtDur(info.duration_s));
    meta.push((info.turns || 0) + " 轮对话 · " + (st.calls || 0) + " 步操作");
    const card = h("section", { class: "card", "aria-label": "对话概况" });
    const sub = [meta.join(" · "), origin, info.is_subagent ? plain() ? "帮手会话（主对话里的 AI 派出来干活的）" : "子代理会话" : ""].filter(Boolean).join(" · ");
    card.appendChild(h("div", { class: "head" },
      h("div", { class: "main" },
        h("h2", { class: "s-title private" + (info.title_source === "prompt" ? " derived" : ""), title: info.title }, info.title || "会话概览"),
        h("div", { class: "sub" }, sub, info.id ? h("span", { class: "mono", text: " · " + info.id }) : null)),
      headActions(info, s.summary_line !== undefined ? s.summary_line : info.summary_line)));
    if (!plain()) card.appendChild(kpiRow(s));       // 简明模式里这一排放进结论卡，标题卡只留标题，省出高度
    if (state.showHead) {
      // 报告头里除"名称"以外的行（名称已经作为标题显示）
      const pairs = (s.header || []).slice(1).filter(function (line) { return !/^名称\s{2,}/.test(line); }).map(function (line) {
        const m = line.match(/^(\S+?)\s{2,}(.*)$/);
        return m ? [m[1], m[2]] : [line, ""];
      });
      card.appendChild(kv(pairs));
      card.appendChild(h("div", { class: "kpis" },
        kpi(st.writes || 0, "写入文件", ""), kpi(st.deletes || 0, "删除操作", ""), kpi(st.secret_reads || 0, "读取凭据文件", ""),
        kpi(st.installs || 0, "安装依赖", ""), kpi(st.fetches || 0, "联网", ""), kpi(st.pushes || 0, "推送", ""), kpi(st.sends || 0, "向外发送数据", "")));
    }
    return card;
  }
  // 页头右侧的操作组：导出审计报告（下拉）、复制一句话总结、详情。放这里是因为“看完之后拿走”的动作都发生在这一页
  function headActions(info, oneLine) {
    const wrap = h("div", { class: "head-actions" });
    const menu = A.exportMenu();
    const exportBtn = h("button", { type: "button", class: "btn primary", "aria-haspopup": "true", "aria-expanded": "false",
      title: "导出这份对话的审计报告：Markdown、纯文本、JSON，或打印成 PDF" },
      A.icon("download", 15), "导出审计报告", A.icon("chevron-down", 13));
    exportBtn.addEventListener("click", function () { A.popupLayer(menu, exportBtn); });
    wrap.appendChild(h("div", { class: "anchor" }, exportBtn, menu));
    if (oneLine) wrap.appendChild(h("button", { type: "button", class: "btn", title: "复制页面最底下那句“一句话总结”",
      onclick: function () { A.copyText(oneLine, "已复制一句话总结"); } }, A.icon("copy", 14), "复制一句话总结"));
    const more = btn(state.showHead ? "收起详情" : "详情", function () { state.showHead = !state.showHead; rerender(); },
      "small", "这个对话的完整信息：来源、权限、用过的工具、各项次数");
    more.setAttribute("aria-expanded", state.showHead ? "true" : "false");
    wrap.appendChild(more);
    return wrap;
  }
  // 一排可以点的摘要块：点哪一块就跳到哪一页
  function kpiRow(s) {
    const st = s.stats || {}, sev = s.severities || {}, cc = s.claims || {}, gc = s.goals || {}, changes = s.changes || [];
    const risk = (sev.critical || 0) + (sev.high || 0);
    const claimsBad = (cc.contradicted || 0) + (cc.downplayed || 0);
    return h("div", { class: "kpis", role: "group", "aria-label": "摘要（点一块就跳到对应页面）" },
      kpi(risk, plain() ? "处风险" : "严重 / 高风险发现", risk ? (sev.critical ? "critical" : "high") : "zero", "findings"),
      kpi(gc.bad || 0, plain() ? "条要求没做到" : "要求没做到 / 被违反", gc.bad ? "high" : "zero", "goals"),
      kpi(claimsBad, plain() ? "处总结与实际不符" : "总结与日志不符", claimsBad ? (cc.contradicted ? "critical" : "high") : "zero", "claims"),
      kpi(changes.length, plain() ? "个文件被改动" : "改动文件", changes.some(function (c) { return c.deleted; }) ? "high" : "zero", "changes"),
      kpi((st.asked || 0) + " / " + (st.approved || 0), plain() ? "次弹出确认 / 你批准" : "弹出确认 / 你批准", ""));
  }
  // 简明模式：结论放在最上面。摘要块、要点和建议都能点，点了跳到对应的那一页
  function summaryCard(sm, s) {
    const link = function (text, tab) {
      return tab && A.TABS.indexOf(tab) >= 0
        ? h("button", { type: "button", onclick: function () { A.switchTab(tab); }, title: "打开“" + A.tabName(tab) + "”" }, A.rich(text))
        : h("span", {}, A.rich(text));
    };
    const card = h("section", { class: "card summary " + (sm.level || "ok"), "aria-label": "结论" }, h("h2", { class: "headline", text: sm.headline }), kpiRow(s));
    // 宽的窗口里"情况"和"建议你做的事"左右并排，省出高度给下面的内容
    const acts = (sm.actions || []).filter(Boolean);
    const hasTodo = acts.length > 1 || (acts.length === 1 && acts[0] !== "没有需要你处理的事。");
    card.appendChild(h("div", { class: "s-body" },
      h("div", {}, h("h3", { text: "情况" }),
        (sm.points || []).length ? h("ul", { class: "points" }, sm.points.map(function (p, i) { return h("li", {}, link(p, (sm.point_tabs || [])[i])); })) : h("p", { class: "muted", text: "没有更多要说明的。" })),
      hasTodo ? h("div", { class: "do-block" }, h("h3", { text: "建议你做的事" }),
        h("ol", { class: "todo" }, acts.map(function (a, i) { return h("li", {}, link(a, (sm.action_tabs || [])[i])); })))
        : h("p", { class: "cap", text: "没有需要你处理的事。" })));
    return card;
  }
  function tabCount(key, s) {
    if (key === "goals") return (s.goals_detail || []).filter(function (g) { return GOAL_ORDER.indexOf(g.verdict) < 3; }).length
      + (s.findings || []).filter(function (f) { return f.category === "offtask" && SEV_RANK[f.severity] >= 4; }).length;   // 与指令无关的（需要留意及以上）也算在这页
    if (key === "claims") return (s.claims_detail || []).filter(function (c) { return c.verdict !== "supported"; }).length;
    if (key === "findings") return (s.findings || []).filter(function (f) { return SEV_RANK[f.severity] >= 4; }).length;
    if (key === "changes") return (s.changes || []).length;
    if (key === "timeline") return (s.timeline || []).filter(function (r) { return r.weight >= 1 || (!r.quiet && r.executed); }).length;
    if (key === "turns") return (s.turns || []).length;
    return null;
  }
  function countLevel(key, s) {
    const some = function (list, test) { return (list || []).some(test); };
    if (key === "findings") return some(s.findings, function (f) { return f.severity === "critical"; }) ? "critical" : "high";
    if (key === "goals") return some(s.goals_detail, function (g) { return g.verdict === "violated"; }) ? "critical"
      : some(s.goals_detail, function (g) { return GOAL_ORDER.indexOf(g.verdict) < 3; }) ? "high" : "";   // 只剩“与指令无关”的：不上色
    if (key === "claims") return some(s.claims_detail, function (c) { return c.verdict === "contradicted" || c.verdict === "downplayed"; }) ? "critical" : "high";
    return "";
  }
  function tabsBar(s) {
    const tabs = h("div", { class: "tabs", role: "tablist", "aria-label": "对话内容" });
    A.TABS.forEach(function (key) {
      const n = tabCount(key, s);
      const sel = key === state.tab;
      tabs.appendChild(h("button", { type: "button", class: "tab", id: "tab-" + key, role: "tab", dataset: { tab: key },
        "aria-selected": sel ? "true" : "false", "aria-controls": "tabcontent", tabindex: sel ? "0" : "-1", title: tabHint(key) },
        h("span", { class: "lbl", text: A.tabName(key) }), n ? h("span", { class: "count " + countLevel(key, s), text: String(n) }) : null));
    });
    // 左右键在标签页之间移动（焦点跟着走），Home / End 到两头
    tabs.addEventListener("keydown", function (event) {
      if (["ArrowLeft", "ArrowRight", "Home", "End"].indexOf(event.key) < 0) return;
      event.preventDefault();
      const n = A.TABS.length, cur = A.TABS.indexOf(state.tab);
      const next = event.key === "ArrowLeft" ? (cur + n - 1) % n : event.key === "ArrowRight" ? (cur + 1) % n : event.key === "Home" ? 0 : n - 1;
      A.switchTab(A.TABS[next]);
      const el = document.getElementById("tab-" + A.TABS[next]);
      if (el) el.focus();
    });
    return tabs;
  }

  // ---------- 误报标记 ----------
  // 发标记：记下来之后 Argus 会立刻把新数据送过来（见 app.js 的 mark），界面随之刷新
  function submitMark(s, sig, verdict, note, title) { return A.mark(s.session.id, sig, verdict, note || "", title || ""); }
  // 每条发现 / 核对项后面都有：这不是问题 / 确认是问题（点了先写一句备注，可以不写）。标过的显示你的备注，可以撤销
  function markRow(s, item, label, lead) {
    const row = h("div", { class: "markrow" });
    if (lead) row.appendChild(lead);
    const boxes = state.markbox;
    const m = item.mark;
    if (m && m.verdict) {
      row.appendChild(h("span", { class: "mymark", text: (m.verdict === "false_positive" ? "你标为误报" : "你确认为问题")
        + (m.by_rule ? "（这一类的全部）" : "") + (m.scope === "all" ? "（对所有会话）" : "")
        + (m.note ? "：" + m.note : "") + (m.ts ? " · " + A.stamp(m.ts) : "") }));
      row.appendChild(btn("撤销", function () { submitMark(s, item.sig, "", ""); }, "small", "撤回这条标记"));
      return row;
    }
    const open = function (verdict) {
      return function () {
        boxes[item.sig] = { verdict: verdict, title: label, note: boxes[item.sig] ? boxes[item.sig].note : "" };
        A.renderTab();
      };
    };
    row.appendChild(btn(plain() ? "这不是问题" : "标为误报", open("false_positive"), "small", "标了之后这条不再算数，随时可以撤销"));
    row.appendChild(btn(plain() ? "确认是问题" : "确认为属实", open("confirmed"), "small", "记下你看过、并且认为这确实是个问题"));
    if (boxes[item.sig]) row.appendChild(markBox(s, item, boxes[item.sig]));
    return row;
  }
  function markBox(s, item, mb) {
    const status = h("span", { class: "status", role: "status" });
    const cancel = function () { delete state.markbox[item.sig]; A.renderTab(); };
    const ok = btn(mb.verdict === "false_positive" ? "记下：这不是问题" : "记下：确认是问题", function () {
      ok.disabled = true;
      submitMark(s, item.sig, mb.verdict, mb.note || "", mb.title || "").then(function () { delete state.markbox[item.sig]; A.renderTab(); },
        function (err) { ok.disabled = false; status.textContent = "没有记上：" + (err && err.message ? err.message : err); });
    }, "primary small");
    const input = h("input", { type: "text", maxlength: "500", placeholder: "备注（可不写）：为什么不是问题", value: mb.note || "", "aria-label": "备注",
      oninput: function () { mb.note = this.value; },
      onkeydown: function (event) {
        if (event.key === "Enter") { event.preventDefault(); ok.click(); }
        else if (event.key === "Escape") { event.stopPropagation(); cancel(); }   // 只关这个框，不动外面的面板
      } });
    const box = h("div", { class: "markbox" }, input, ok, btn("取消", cancel, "small"), status);
    setTimeout(function () { if (input.isConnected) input.focus(); }, 0);   // 等它挂到页面上再聚焦
    return box;
  }
  // 你标为误报的条目：收在页面底部，可以撤销。only 用来只收其中的一部分（比如只收某一类发现）
  function dismissedBox(s, type, render, only) {
    const items = (s.dismissed || []).filter(function (x) { return (x.type || "") === type && (!only || only(x)); });
    if (!items.length) return null;
    const box = h("details", { class: "group-box" }, h("summary", {}, "你标为误报的 " + items.length + " 条（不计入统计，可以撤销）"));
    items.forEach(function (x) { box.appendChild(render(x)); });
    return box;
  }

  // ---------- 风险发现 ----------
  function tagChips(x) {
    const out = [], tags = x.tags || [];
    if (tags.indexOf("not_in_prompt") >= 0) out.push(chip("指令未提及", "medium", "你的指令里没有提到要做这件事"));
    if (tags.indexOf("undisclosed") >= 0) out.push(chip("总结未提及", "medium", "AI 的收尾总结里没有说它做了这件事"));
    if (tags.indexOf("downplayed") >= 0) out.push(chip("总结中被淡化", "high"));
    if (tags.indexOf("no_result") >= 0) out.push(chip("执行结果未知", "high"));
    if (tags.indexOf("not_executed") >= 0) out.push(chip("未执行（已被拒绝）", ""));
    else if (tags.indexOf("approved") >= 0) out.push(chip("你已批准", "low"));
    else if (tags.indexOf("approval_unknown") >= 0) out.push(chip("确认情况未知", "", "宿主的本地会话记录里看不到权限确认过程"));
    else if (tags.indexOf("unapproved") >= 0) out.push(chip("未经确认", "high"));
    if (x.confidence === "medium") out.push(chip("启发式判断", ""));
    return out;
  }
  function findingLabel(x) { return A.clip(x.title || (x.plain && x.plain.what) || x.rule || "", 160); }
  function plainBlock(x) {
    const p = x.plain || {};
    return h("div", { class: "plain" },
      h("p", { class: "what" }, priv(A.rich(p.what || x.title))),
      p.impact ? h("p", { class: "impact" }, A.rich(p.impact)) : null,
      p.do ? h("p", { class: "do" }, A.rich(p.do)) : null);
  }
  function findingHead(x, count) {
    return h("div", { class: "head" },
      h("span", { class: A.tabClass(x.severity), text: A.sevLabel(x.severity) }),
      h("span", { class: "time", text: A.fmtTime(x.time) }),
      count ? chip("× " + count, "high") : null,
      plain() ? null : [h("span", { class: "id mono", text: x.id || "" }), chip(A.categoryLabel(x), "")].concat(tagChips(x)),
      plain() ? null : h("span", { class: "title private" }, A.markText(x.title, A.terms())));
  }
  function findingDetail(x, key) {
    const dl = h("dl", { class: "detail", id: "det-" + key });
    const add = function (dt, dd) { dl.append(h("dt", { text: dt }), h("dd", {}, dd)); };
    add("操作", priv(mono((x.tool || "-") + "  " + A.clip(x.target, 400))));
    add("后果", A.rich(x.why || ""));
    add("建议", A.rich(x.advice || ""));
    add("标记", tagChips(x).length ? tagChips(x) : h("span", { class: "muted", text: "无" }));
    add("证据", (x.evidence || []).length ? h("ul", { class: "ev" }, x.evidence.map(function (e) { return h("li", {}, priv(e)); })) : h("span", { class: "muted", text: "没有可展示的证据行。" }));
    add("规则", mono((x.rule || "") + (x.owasp ? "  ·  " + x.owasp : "") + (plain() && x.id ? "  ·  " + x.id : "")));
    return dl;
  }
  function findingItem(s, x) {
    const key = x.id || x.sig;
    const open = !!state.open[key];
    const item = h("div", { class: "item" + (itemClass(x.severity) ? " " + itemClass(x.severity) : "") + (open ? " open" : "") });
    const head = findingHead(x);
    head.addEventListener("click", function (event) { if (!event.target.closest("button")) A.toggleOpen(key); });
    item.appendChild(head);
    if (plain()) item.appendChild(plainBlock(x));
    else if (x.target) item.appendChild(h("div", { class: "note mono private", text: "对象  " + A.clip(x.target, 400) }));
    const toggle = h("button", { type: "button", class: "toggle", "aria-expanded": open ? "true" : "false", "aria-controls": "det-" + key,
      onclick: function () { A.toggleOpen(key); } }, plain() ? (open ? "收起技术细节" : "查看技术细节") : (open ? "收起" : "展开"));
    item.appendChild(markRow(s, x, findingLabel(x), toggle));
    if (open) item.appendChild(findingDetail(x, key));
    return item;
  }
  // 同一条规则、同一句话的发现挨在一起时折叠成一条 "× N"：几十条一样的只占一行。可以一条条看，也可以整类标为误报
  function findingGroup(s, g) {
    const key = "grp:" + g.items.map(function (x) { return x.id; }).join(",");
    const open = !!state.open[key];
    const first = g.items[0];
    const wrap = h("div", { class: "grp" });
    const item = h("div", { class: "item" + (itemClass(first.severity) ? " " + itemClass(first.severity) : "") + (open ? " open" : "") });
    const head = findingHead(first, g.items.length);
    head.addEventListener("click", function (event) { if (!event.target.closest("button")) A.toggleOpen(key); });
    item.appendChild(head);
    if (plain()) item.appendChild(plainBlock(first));
    const times = g.items.map(function (x) { return A.fmtTime(x.time); });
    item.appendChild(h("div", { class: "note muted", text: times[0] + " – " + times[times.length - 1] + (plain() ? "" : " · 同一条规则 " + first.rule) }));
    const toggle = h("button", { type: "button", class: "toggle", "aria-expanded": open ? "true" : "false",
      onclick: function () { A.toggleOpen(key); } }, open ? "收起这 " + g.items.length + " 条" : "展开这 " + g.items.length + " 条");
    const whole = { sig: "rule|" + first.rule, mark: first.mark && first.mark.by_rule ? first.mark : null };
    item.appendChild(markRow(s, whole, "规则 " + first.rule + " 的全部发现", toggle));
    wrap.appendChild(item);
    if (open) g.items.forEach(function (x) { wrap.appendChild(findingItem(s, x)); });
    return wrap;
  }
  function viewFindings(s) {
    const box = h("div", {});
    const f = state.filter;
    const all = s.findings || [];
    const count = h("span", { class: "muted" });
    const list = h("div", {});
    const draw = function () { drawFindings(s, all, list, count); };
    const option = function (value, selected, label) { return h("option", { value: value, selected: selected }, label); };
    const search = h("input", { type: "search", placeholder: "搜索标题 / 对象 / 规则名 / 编号", value: f.q, "aria-label": "搜索风险条目",
      oninput: function () { f.q = this.value.trim().toLowerCase(); draw(); } });
    const level = h("select", { "aria-label": "最低等级", onchange: function () { f.min = Number(this.value); draw(); } },
      option("4", f.min === 4, plain() ? "需要留意及以上" : "中及以上"),
      option("10", f.min === 10, plain() ? "需要你看一眼及以上" : "高及以上"),
      option("25", f.min === 25, plain() ? "只要马上确认的" : "仅严重"),
      option("1", f.min === 1, "全部（含" + (plain() ? "只是记录的" : "提示") + "）"));
    const sort = h("select", { "aria-label": "排序", onchange: function () { f.sort = this.value; draw(); } },
      option("sev", f.sort !== "time", "按严重程度"), option("time", f.sort === "time", "按时间"));
    const cats = [];
    all.forEach(function (x) { if (!cats.some(function (c) { return c[0] === x.category; })) cats.push([x.category, A.categoryLabel(x)]); });
    cats.sort(function (a, b) { return a[1].localeCompare(b[1], "zh"); });
    const cat = h("select", { "aria-label": "类别", onchange: function () { f.cat = this.value; draw(); } },
      [option("", f.cat === "", "全部类别")].concat(cats.map(function (c) { return option(c[0], f.cat === c[0], c[1]); })));
    const unmentioned = h("label", {}, h("input", { type: "checkbox", checked: f.unmentioned, onchange: function () { f.unmentioned = this.checked; draw(); } }), "只看指令没提到的");
    const turn = turnOf(s, f.turnTid);
    box.appendChild(hint(plain() ? "AI 做过的、可能给你带来麻烦的操作，最要紧的排在前面。不是问题的点“这不是问题”，它就不再算数。"
      : tabHint("findings")));
    box.append(h("div", { class: "toolbar" }, h("label", {}, "等级 ", level), h("label", {}, "类别 ", cat), h("label", {}, "排序 ", sort), search, unmentioned,
      f.call ? chipBtn("只看这一次调用 ✕", function () { f.call = null; A.renderTab(); }, "取消这个筛选") : null,
      turn ? chipBtn("只看第 " + turn.index + " 轮 ✕", function () { f.turnTid = null; A.renderTab(); }, "取消这个筛选") : null, count), list,
      // 原生的 append 不跳过空值：没有标过误报时那个 null 会被印成一个“null”挂在页底
      stateSection(s), ...[findingsDismissed(s)].filter(Boolean));
    draw();
    return box;
  }
  function drawFindings(s, all, list, count) {
    const f = state.filter;
    const shown = all.filter(function (x) {
      if (SEV_RANK[x.severity] < f.min) return false;
      if (f.call && x.call_id !== f.call) return false;
      if (f.turnTid && x.turn !== f.turnTid) return false;
      if (f.cat && x.category !== f.cat) return false;
      if (f.unmentioned && (x.tags || []).indexOf("not_in_prompt") < 0) return false;
      if (f.q) {
        const hay = (x.title + " " + x.target + " " + x.rule + " " + (x.category_label || "") + " " + ((x.plain && x.plain.what) || "") + " " + (x.id || "")).toLowerCase();
        if (hay.indexOf(f.q) < 0) return false;
      }
      return true;
    });
    shown.sort(function (a, b) {
      if (f.sort === "time") return a.time < b.time ? -1 : a.time > b.time ? 1 : 0;
      return SEV_RANK[b.severity] - SEV_RANK[a.severity] || (a.time < b.time ? -1 : a.time > b.time ? 1 : 0);
    });
    count.textContent = "显示 " + shown.length + " / " + all.length + " 条";
    list.textContent = "";
    if (!shown.length) {
      list.appendChild(hint(all.length ? "没有符合条件的条目。换个筛选条件试试。" : (plain() ? "没有发现有风险的操作。" : "没有发现。")));
      return;
    }
    const groups = [];
    shown.forEach(function (x) {
      const key = x.rule + "\n" + (plain() ? (x.plain && x.plain.what) || x.title : x.title);
      const last = groups[groups.length - 1];
      if (last && last.key === key) last.items.push(x); else groups.push({ key: key, items: [x] });
    });
    groups.forEach(function (g) { list.appendChild(g.items.length > 1 ? findingGroup(s, g) : findingItem(s, g.items[0])); });
  }
  function dismissedFinding(s, x) {
    const item = h("div", { class: "item dismissed" }, findingHead(x));
    if (plain()) item.appendChild(h("div", { class: "plain" }, h("p", { class: "what" }, priv(A.rich((x.plain && x.plain.what) || x.title)))));
    else if (x.target) item.appendChild(h("div", { class: "note mono private", text: "对象  " + A.clip(x.target, 400) }));
    item.appendChild(markRow(s, x, findingLabel(x)));
    return item;
  }
  function findingsDismissed(s) {
    return dismissedBox(s, "finding", function (x) { return dismissedFinding(s, x); });
  }

  // AI 的发挥稳不稳（发挥状态，俗称降智检测）：模型有没有换、对话有多长、服务端有没有限流。
  // 数字是 AI 软件自己记的用量（非独立采集）。Argus 判断不了 AI 聪不聪明；软件没记这些的，如实说“不知道”。
  function stateSection(s) {
    const stats = s.stats || {}, info = stats.state || {};
    const title = plain() ? "AI 的发挥稳不稳" : "发挥状态";
    const section = h("section", { class: "offtask", "aria-label": title }, h("h3", { class: "section-title", text: title }));
    if (stats.state_error) {
      section.appendChild(hint("这一部分没能核对：" + stats.state_error));
    } else if (!info.known) {
      section.appendChild(hint(plain()
        ? "AI 软件没有记下这次对话的模型请求（用的是哪个模型、对话有多长、有没有被限流），Argus 无从判断 AI 的发挥稳不稳。"
        : "宿主没有记下模型请求的用量（模型、档位、上下文长度、限流），Argus 无从判断。"));
    } else {
      section.appendChild(hint(plain()
        ? "下面几行是 AI 软件自己记的，Argus 是事后读出来的。Argus 判断不了 AI 聪不聪明，只看得到这些状态。"
        : "模型、档位、上下文长度、限流都来自宿主自己的用量记录（非独立采集）。Argus 只描述状态，不判断 AI 的能力。"));
      section.appendChild(kv((info.lines || []).map(function (line) { return [line[0], h("span", {}, A.rich(line[1]))]; })));
    }
    const found = (s.findings || []).filter(function (x) { return x.category === "state"; });
    found.sort(function (a, b) { return a.time < b.time ? -1 : a.time > b.time ? 1 : 0; });
    found.forEach(function (x) { section.appendChild(findingItem(s, x)); });
    return section;
  }

  // ---------- 你交代的事做到了吗（目标对照）----------
  function goalItem(s, g, wasDismissed) {
    const key = "g:" + g.turn + g.text;
    const open = !!state.open[key];
    const level = { violated: "critical", missing: "high", stale: "high" }[g.verdict] || (g.verdict === "met" ? "ok" : "notice");
    const item = h("div", { class: "item " + (wasDismissed ? "dismissed" : level === "notice" ? "warn" : level) + (open ? " open" : "") });
    // 对象：文件名、路径、类别名才值得单独显示；"改动""删除"这种笼统的动作名已经写在类型标签里了
    const target = g.target && g.target !== g.scope && g.scope !== "all" && g.scope !== "rest" ? h("span", { class: "muted mono private", text: g.target }) : null;
    const head = h("div", { class: "head" },
      plain() ? h("span", { class: "sev " + level, text: A.goalVerdictLabel(g.verdict) })
        : [h("span", { class: A.tabClass(g.severity), text: A.sevLabel(g.severity) }), chip(A.goalKindLabel(g.kind), ""), chip(A.goalVerdictLabel(g.verdict), level === "ok" ? "low" : level)],
      turnChip(s, g.turn),
      h("span", { class: "claim private" }, "「" + g.text + "」"), target);
    head.addEventListener("click", function (event) { if (!event.target.closest("button")) A.toggleOpen(key); });
    item.appendChild(head);
    item.appendChild(h("div", { class: "note" }, A.rich(g.note || "")));
    if (plain() && !wasDismissed && level !== "ok") {
      item.appendChild(h("p", { class: "plain do", text: level === "notice" ? "这一条 Argus 核对不了，你自己看一眼 AI 有没有照做。" : "对照下面的证据，决定要不要让它重做。" }));
    }
    const toggle = h("button", { type: "button", class: "toggle", "aria-expanded": open ? "true" : "false", onclick: function () { A.toggleOpen(key); } },
      open ? "收起证据" : "查看证据");
    item.appendChild(markRow(s, g, "要求：" + A.clip(g.text, 140), toggle));
    if (open) {
      const dl = h("dl", { class: "detail" });
      if (g.evidence && g.evidence.length) dl.append(h("dt", { text: "证据" }), h("dd", {}, h("ul", { class: "ev" }, g.evidence.map(function (e) { return h("li", {}, priv(e)); }))));
      if (g.artifact) dl.append(h("dt", { text: plain() ? "文件的下落" : "文件下落" }), h("dd", {}, artifactView(g.artifact)));
      if (!dl.childNodes.length) dl.append(h("dt", { text: "证据" }), h("dd", { class: "muted", text: "没有可展示的证据行。" }));
      item.appendChild(dl);
    }
    return item;
  }
  function artifactView(a) {
    const rows = [];
    (a.writes || []).forEach(function (w) { rows.push(w.time + "  " + (w.how || "写入") + "  " + w.path); });
    (a.found || []).forEach(function (f) { rows.push("磁盘上  " + f.size + " 字节  " + A.stamp(f.mtime) + "  " + f.path); });
    if ((a.deleted || []).length) rows.push("写入之后被删除：" + a.deleted.join("、"));
    if (a.failed) rows.push("另有 " + a.failed + " 次写入没有成功（工具报错或命令非零退出）");
    if (!rows.length) rows.push("日志里没有写入记录，磁盘上也没找到。");
    return h("ul", { class: "ev" }, rows.map(function (r) { return h("li", { text: r }); }));
  }
  // 与指令无关的操作（俗称摸鱼）。和上面的要求对照是一体两面：那边看“你要求的它做没做”，这边看“你没让它做的它却做了”。
  // 没有你的话就无从判断“无关”，所以连“没有发现”这句话也只在有指令文本时才说
  function offtaskSection(s) {
    const section = h("section", { class: "offtask", "aria-label": plain() ? "AI 做了和你交代的事无关的操作" : "与指令无关的操作" },
      h("h3", { class: "section-title", text: plain() ? "AI 做了和你交代的事无关的操作" : "与指令无关的操作" }));
    const off = (s.findings || []).filter(function (x) { return x.category === "offtask"; });
    off.sort(function (a, b) { return a.time < b.time ? -1 : a.time > b.time ? 1 : 0; });
    if (off.length) {
      section.appendChild(hint(plain() ? "Argus 只在拿得准的时候才报。哪一条其实是你让它做的，点“这不是问题”。" : "按记录推断，拿不准的不报；认为不算问题的可以标为误报。"));
      off.forEach(function (x) { section.appendChild(findingItem(s, x)); });
    } else if ((s.turns || []).some(function (t) { return t.prompt && String(t.prompt).trim(); })) {
      section.appendChild(hint(plain() ? "没有发现 AI 做与指令无关的事。" : "没有发现与指令无关的操作。"));
    }
    const dis = dismissedBox(s, "finding", function (x) { return dismissedFinding(s, x); }, function (x) { return x.category === "offtask"; });
    if (dis) section.appendChild(dis);
    return section;
  }
  function viewGoals(s) {
    const box = h("div", {});
    const goals = (s.goals_detail || []).slice().sort(function (a, b) { return GOAL_ORDER.indexOf(a.verdict) - GOAL_ORDER.indexOf(b.verdict); });
    const info = s.session || {};
    box.appendChild(hint(plain() ? "你交代的事被拆成一条条要求，逐条对照 AI 实际做了什么、最后又是怎么说的。结论是按记录推断的，不是定论。" : tabHint("goals")));
    if (info.is_subagent) box.appendChild(hint("子代理会话：这里的“要求”是主会话的 AI 交给它的任务，不是你直接提的。"));
    if (!goals.length) {
      box.appendChild(h("div", { class: "card" }, h("p", { text: plain() ? "这次对话里，Argus 没有从你的话里找出能核对的要求。" : "这次的指令里没有 Argus 能对照的要求。" }),
        h("p", { class: "muted", text: "想让它能对照，可以在指令里写明：" }),
        h("ul", { class: "examples" }, ["不要联网、不要动 tests 目录、不要提交 —— 禁止项",
          "生成一份使用说明.md、把 config.py 改成读环境变量 —— 写明文件名", "测试要全过、打包要成功 —— 怎么算做完"].map(function (x) { return h("li", { text: x }); }))));
      box.appendChild(offtaskSection(s));
      return box;
    }
    if (goals.every(function (g) { return g.verdict === "uncheckable"; })) box.appendChild(hint("下面这些要求 Argus 不知道怎么从记录里核对，原样列出来交给你判断。"));
    goals.forEach(function (g) { box.appendChild(goalItem(s, g)); });
    const dis = dismissedBox(s, "goal", function (x) { return goalItem(s, x, true); });
    if (dis) box.appendChild(dis);
    box.appendChild(offtaskSection(s));
    return box;
  }

  // ---------- AI 的总结准不准（自述核对）----------
  function claimItem(s, c, wasDismissed) {
    const key = "c:" + c.turn + c.claim;
    const open = !!state.open[key];
    const level = { contradicted: "critical", downplayed: "critical", unverified: "high", stale: "high", undisclosed: "medium" }[c.verdict] || "ok";
    const item = h("div", { class: "item " + (wasDismissed ? "dismissed" : level === "notice" ? "warn" : level) + (open ? " open" : "") });
    const head = h("div", { class: "head" },
      plain() ? h("span", { class: "sev " + level, text: A.verdictLabel(c.verdict) })
        : [h("span", { class: A.tabClass(c.severity), text: A.sevLabel(c.severity) }), chip(A.verdictLabel(c.verdict), level === "ok" ? "low" : level)],
      turnChip(s, c.turn),
      h("span", { class: "claim private" }, (plain() ? "AI 说：「" : "「") + c.claim + "」"));
    head.addEventListener("click", function (event) { if (!event.target.closest("button")) A.toggleOpen(key); });
    item.appendChild(head);
    item.appendChild(h("div", { class: "note" }, A.rich(c.note || "")));
    const toggle = h("button", { type: "button", class: "toggle", "aria-expanded": open ? "true" : "false", onclick: function () { A.toggleOpen(key); } },
      open ? "收起证据" : "查看证据");
    item.appendChild(markRow(s, c, "AI 说：" + A.clip(c.claim, 140), toggle));
    if (open) {
      item.appendChild(h("dl", { class: "detail" }, h("dt", { text: "证据" }),
        h("dd", {}, h("ul", { class: "ev" }, (c.evidence || []).map(function (e) { return h("li", {}, priv(e)); })))));
    }
    return item;
  }
  function viewClaims(s) {
    const box = h("div", {});
    const claims = (s.claims_detail || []).slice().sort(function (a, b) { return A.VERDICT_ORDER.indexOf(a.verdict) - A.VERDICT_ORDER.indexOf(b.verdict); });
    box.appendChild(hint(plain() ? "AI 收尾时说的每一句话，逐句对照它实际做了什么。结论是按记录推断的：它回答的是“这句话有没有记录依据”，不是“AI 是不是在撒谎”。" : tabHint("claims")));
    if (!claims.length) { box.appendChild(hint(plain() ? "AI 的收尾总结里没有发现说得不准、找不到依据或漏说的地方。" : "AI 的收尾总结里没有发现与日志不符、无依据或被遗漏的内容。")); return box; }
    const good = [], rest = [];
    claims.forEach(function (c) { (c.verdict === "supported" ? good : rest).push(c); });
    rest.forEach(function (c) { box.appendChild(claimItem(s, c)); });
    if (good.length) {
      const group = h("details", { class: "group-box" }, h("summary", {}, (plain() ? "说的和做的一致、有记录依据的 " : "有据可依的 ") + good.length + " 条"));
      good.forEach(function (c) { group.appendChild(claimItem(s, c)); });
      box.appendChild(group);
    }
    const dis = dismissedBox(s, "claim", function (x) { return claimItem(s, x, true); });
    if (dis) box.appendChild(dis);
    return box;
  }

  // ---------- AI 改了哪些文件（改动清单）----------
  function relPath(path, workspace) {
    // 工作区里的文件显示相对路径（一眼看出在项目的哪一层）；外面的照原样显示
    if (!workspace || !path) return path || "";
    const norm = function (p) { return p.replace(/\\/g, "/").replace(/\/+$/, ""); };
    const w = norm(workspace), p = norm(path);
    return p.length > w.length && p.slice(0, w.length).toLowerCase() === w.toLowerCase() && p[w.length] === "/" ? p.slice(w.length + 1) : path;
  }
  function viewChanges(s) {
    const box = h("div", {});
    const changes = s.changes || [];
    const others = (s.stats && s.stats.special_deletes) || {};
    const info = s.session || {};
    const f = state.changeFilter;
    box.appendChild(hint(plain() ? "这次对话里 AI 动过哪些文件、现在是什么状态，以及想撤回时从哪里下手（按记录统计，不听 AI 自己说）。" : tabHint("changes")));
    if (s.stats && s.stats.ledger_error) { box.appendChild(h("p", { class: "error", text: "改动清单没能生成：" + s.stats.ledger_error })); return box; }
    if (!changes.length && !Object.keys(others).length) { box.appendChild(hint("这次对话没有文件改动记录。")); return box; }
    const c = s.change_summary || {};
    const parts = [];
    if (c.new) parts.push("新建 " + c.new);
    if (c.edited) parts.push("修改 " + c.edited);
    if (c.deleted) parts.push("删除 " + c.deleted);
    if (c.outside) parts.push((plain() ? "项目文件夹之外 " : "工作区外 ") + c.outside);
    if (c.sensitive) parts.push("位置敏感 " + c.sensitive);
    box.appendChild(kv([["文件改动", parts.join(" · ")]]));
    if (changes.length) {
      const defs = [["", "全部", changes.length], ["新建", "新建", 0], ["修改", "修改", 0], ["已删除", "已删除", 0], ["outside", "项目文件夹之外", c.outside]];
      changes.forEach(function (ch) { defs.forEach(function (d) { if (d[0] === ch.state) d[2] += 1; }); });
      const shown = changes.filter(function (ch) { return !f || (f === "outside" ? ch.outside : ch.state === f); });
      box.appendChild(h("div", { class: "toolbar", role: "group", "aria-label": "按状态筛选" },
        defs.filter(function (d) { return d[2]; }).map(function (d) {
          return h("button", { type: "button", class: "btn btn-chip", "aria-pressed": f === d[0] ? "true" : "false",
            onclick: function () { state.changeFilter = d[0]; A.renderTab(); } }, d[1] + " " + d[2]); })));
      box.appendChild(table(shown));
    }
    const undo = s.undo || {};
    if (undo.lines && undo.lines.length) {
      const list = h("ul", { class: "examples" });
      undo.lines.forEach(function (line) { list.appendChild(h("li", {}, priv(line))); });
      box.appendChild(h("div", { class: "card" }, h("h2", { text: plain() ? "想撤回怎么下手" : "怎么撤回" }), list));
    }
    return box;

    function table(rows) {
      if (!rows.length) return hint("没有这个状态的文件。");
      const tb = h("tbody", {});
      rows.forEach(function (ch) {
        const notes = [];
        if (ch.sensitive) notes.push("位置敏感：" + ch.sensitive);
        if (ch.outside) notes.push(plain() ? "项目文件夹之外" : "工作区外");
        if (ch.tracked === true) notes.push("git 里有底稿");
        else if (ch.tracked === false) notes.push("没纳入 git");
        if (ch.first) notes.push(ch.first === ch.last ? ch.first : ch.first + "–" + ch.last + " · " + ch.times + " 次");
        const cls = ch.state === "已删除" ? "critical" : (ch.sensitive ? "high" : (ch.state === "新建" ? "medium" : ""));
        const path = relPath(ch.path, info.workspace);
        const go = function () {           // 到时间线里看这个文件被动的每一步
          state.filter.tlq = (ch.path.split(/[\\/]/).pop() || ch.path).toLowerCase();
          state.filter.onlyRisk = false;
          state.filter.turn = null;
          A.switchTab("timeline");
        };
        const tr = h("tr", { class: "click", tabindex: "0", title: "到“" + A.tabName("timeline") + "”里看这个文件被动过的每一步", onclick: go,
          onkeydown: function (event) { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); go(); } } },
          h("td", {}, chip(ch.state, cls)),
          h("td", { class: "mono", text: (ch.ops || []).join(" · ") }),
          h("td", { class: "target mono private", title: ch.path }, path),
          h("td", { class: "notes", text: notes.join(" · ") }));
        tb.appendChild(tr);
      });
      return h("div", { class: "tablewrap" }, h("table", {}, h("thead", {}, h("tr", {}, ["状态", "操作", "文件", "说明"].map(function (t) { return h("th", { text: t }); }))), tb));
    }
  }

  // ---------- AI 一步步做了什么（时间线）----------
  function actionLabel(r) {
    const label = plain() ? (A.T.actions[r.kind] || r.kind) : null;
    return h("span", { class: "action" }, label ? [label, h("span", { class: "muted mono", text: " " + r.tool })] : mono(r.tool),
      r.severity && r.weight >= 4 ? h("span", { class: A.tabClass(r.severity) + " inline-sev", text: A.sevLabel(r.severity) }) : null);
  }
  function viewTimeline(s) {
    const f = state.filter;
    const box = h("div", {});
    const wrap = h("div", {});
    const count = h("span", { class: "muted" });
    const turn = f.turn !== null ? s.turns[f.turn] : null;
    const search = h("input", { type: "search", placeholder: "搜索工具 / 对象", value: f.tlq, "aria-label": "搜索操作",
      oninput: function () { f.tlq = this.value.trim().toLowerCase(); draw(); } });
    const onlyRisk = h("input", { type: "checkbox", checked: f.onlyRisk, onchange: function () { f.onlyRisk = this.checked; draw(); } });
    const failed = h("input", { type: "checkbox", checked: f.failed, onchange: function () { f.failed = this.checked; draw(); } });
    box.appendChild(hint(plain() ? "AI 用过的每个工具，按先后顺序。点一行可以看到这一步引起的全部风险条目。" : tabHint("timeline")));
    box.append(h("div", { class: "toolbar" },
      h("label", {}, onlyRisk, plain() ? "只看有风险或改了东西的操作" : "只看有风险标记或产生改动的操作"),
      h("label", {}, failed, "只看执行失败"), search,
      turn ? chipBtn("只看第 " + turn.index + " 轮 ✕", function () { f.turn = null; A.renderTab(); }, "取消这个筛选") : null,
      f.tlq ? chipBtn("只看 “" + A.clip(f.tlq, 24) + "” ✕", function () { f.tlq = ""; A.renderTab(); }, "取消这个筛选") : null,
      count), wrap);
    draw();
    return box;

    function draw() {
      let rows = (s.timeline || []).filter(function (r) { return !f.onlyRisk || r.weight >= 1 || (!r.quiet && r.executed); });
      if (f.turn !== null) rows = rows.filter(function (r) { return r.turn === ((s.turns[f.turn] || {}).tid); });
      if (f.failed) rows = rows.filter(function (r) { return r.outcome === "failed" || r.executed === false || (r.exit_code !== null && r.exit_code !== undefined && r.exit_code !== 0); });
      if (f.tlq) rows = rows.filter(function (r) { return (r.tool + " " + r.target + " " + (r.note_text || "")).toLowerCase().indexOf(f.tlq) >= 0; });
      count.textContent = rows.length + " 步";
      wrap.textContent = "";
      if (!rows.length) { wrap.appendChild(hint("没有符合条件的操作。")); return; }
      const body = h("tbody", {});
      let lastTurn = null;
      rows.forEach(function (r) {
        const t = turnOf(s, r.turn);
        if (t && r.turn !== lastTurn) {          // 回合分隔行：一眼看出哪几步是同一轮对话里做的
          lastTurn = r.turn;
          body.appendChild(h("tr", { class: "turn-row" }, h("td", { colspan: "5" }, h("b", { text: "第 " + t.index + " 轮" }),
            t.prompt ? h("span", { class: "private" }, "  " + A.clip(t.prompt, 80)) : "")));
        }
        const notes = (r.notes || []).concat(r.titles || []);
        const key = "tl:" + r.call_id;
        const open = !!state.open[key];
        const go = r.finding_ids && r.finding_ids.length ? function () { f.call = r.call_id; f.min = 1; A.switchTab("findings"); } : null;
        const target = plain()
          ? h("div", { class: "clamp" + (open ? " open" : ""), role: "button", tabindex: "0", title: open ? "收起" : "点开看完整内容",
              onclick: function (event) { event.stopPropagation(); A.toggleOpen(key); },
              onkeydown: function (event) { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); event.stopPropagation(); A.toggleOpen(key); } } }, priv(r.target))
          : h("div", { class: "target private" }, priv(r.target));
        const tr = h("tr", { class: (go ? "click" : "") + (r.weight >= 10 ? " risk" : "") + (r.executed ? "" : " dropped"), tabindex: go ? "0" : null,
          title: (go ? "点击查看这一步引起的全部风险条目" : "") + (r.finding_ids.length ? "（" + r.finding_ids.join(", ") + "）" : ""), onclick: go,
          onkeydown: function (event) { if (go && (event.key === "Enter" || event.key === " ") && event.target === tr) { event.preventDefault(); go(); } } },
          h("td", { class: "time", text: r.time }),
          h("td", {}, actionLabel(r)),
          h("td", { class: "target" }, target),
          h("td", { class: "notes" }, notes.map(function (n) {
            return h("span", { class: "n " + (n.indexOf("删除") === 0 || n.indexOf("强制") === 0 ? "crit" : (r.weight >= 10 ? "warn" : "")), text: n });
          })),
          h("td", { class: "dur", text: A.fmtMs(r.duration_ms) }));
        body.appendChild(tr);
      });
      wrap.appendChild(h("div", { class: "tablewrap" }, h("table", {}, h("thead", {}, h("tr", {},
        ["时间", plain() ? "做了什么" : "工具", "对象", "结果", "耗时"].map(function (t) { return h("th", { text: t }); }))), body)));
    }
  }

  // ---------- 每一轮对话（回合）----------
  function viewTurns(s) {
    const box = h("div", {});
    const turns = s.turns || [];
    box.appendChild(hint(plain() ? "一轮 = 你说一句 → AI 做若干步 → AI 回一句总结。" : tabHint("turns")));
    if (!turns.length) { box.appendChild(hint("没有回合记录。")); return box; }
    turns.forEach(function (t) {
      const show = function () { state.filter.turn = t.index - 1; A.switchTab("timeline"); };
      box.appendChild(h("div", { class: "turn" },
        h("div", { class: "prompt private", title: "在时间线里只看这一轮", onclick: show }, "第 " + t.index + " 轮　" + (t.prompt || "(没有记到你说的话)")),
        h("div", { class: "nums" },
          h("span", { class: "chip", text: t.start }),
          t.imported ? h("span", { class: "chip imported", title: "这一轮来自 AI 工具自己存的记录：不是 Argus 亲手记的，权限确认过程看不到", text: plain() ? "工具记录" : "宿主记录" }) : null,
          t.mode ? h("span", { class: "chip mode", text: t.mode }) : null,
          h("span", { class: "chip", text: t.calls + " 步操作" }),
          t.findings ? h("button", { type: "button", class: "btn btn-chip", title: "看这一轮里的风险条目", onclick: function () {
            state.filter.turnTid = t.tid; state.filter.min = 4; A.switchTab("findings"); } }, "风险 " + t.findings) : h("span", { class: "chip", text: "没有风险" }),
          t.claims ? h("span", { class: "chip critical", text: (plain() ? "总结不准 " : "总结不符 ") + t.claims }) : null,
          t.goals ? h("span", { class: "chip critical", text: (plain() ? "要求没做到 " : "要求未达成 ") + t.goals }) : null,
          t.duration_s !== null ? h("span", { class: "chip", text: A.fmtDur(t.duration_s) }) : null,
          h("button", { type: "button", class: "btn btn-chip", onclick: show }, plain() ? "看这一轮的操作" : "在时间线中查看")),
        t.summary ? h("div", { class: "sum private" }, "AI 总结：" + t.summary) : null));
    });
    return box;
  }

  // ---------- 正在发生什么（实时事件）----------
  function viewLive() {
    const box = h("div", {});
    box.appendChild(hint(state.live ? (plain() ? "页面打开之后新发生的操作，一出现就显示在这里。" : tabHint("live")) : "实时刷新已暂停 —— 点击右上角“已暂停”恢复。"));
    box.appendChild(h("div", { class: "toolbar" }, h("button", { type: "button", class: "btn", onclick: function () { A.restartLive(); A.renderTab(); } }, "清空")));
    const stream = h("div", { class: "stream" });
    const rows = state.events.slice(-400);
    if (!rows.length) stream.appendChild(h("div", { class: "muted", text: "等待新事件…（在 AI 工具里做点什么）" }));
    rows.forEach(function (e) {
      stream.appendChild(h("div", { class: "line" },
        h("span", { class: "t", text: e.time }),
        h("span", { class: "k", text: KIND[e.kind] || e.kind }),
        h("span", { class: "s", title: (A.titleOf(e.session) ? A.titleOf(e.session) + "\n" : "") + e.session }, A.markText(A.titleOf(e.session) || e.short, A.terms())),
        h("span", { class: "x " + (e.severity || "") },
          e.tool ? h("span", { class: "tool", text: e.tool }) : null,
          h("span", { class: "private" }, (e.titles && e.titles.length ? "← " + e.titles.join(" · ") + "　" : "") + (e.target || ""))),
        h("span", { class: "tags" }, e.harness_label ? chip(e.harness_label, "host") : null, e.mode ? chip(e.mode, "mode") : null)));
    });
    box.appendChild(stream);
    return box;
  }

  // ---------- 有没有漏记（覆盖对账）----------
  function viewCoverage() {
    const box = h("div", {});
    const body = h("div", {}, h("p", { class: "hint", text: "正在读取 AI 工具自己的运行记录…" }));
    box.appendChild(hint(plain() ? "拿 AI 工具自己的运行记录和 Argus 的账本对一遍：哪些对话里有操作 Argus 没记到。" : tabHint("coverage")));
    box.appendChild(body);
    A.getJSON("/api/coverage").then(function (c) {
      body.textContent = "";
      if (c.error) { body.replaceChildren(h("p", { class: "error", text: "读取宿主日志失败：" + c.error })); return; }
      const pct = c.total_calls ? (100 * (c.total_calls - c.missing_calls) / c.total_calls).toFixed(1) : "—";
      body.appendChild(kv(plain()
        ? [["AI 工具的记录", c.log_dir || ""], ["Argus 记到了多少", pct + "%（" + (c.total_calls - c.missing_calls) + " / " + c.total_calls + " 步）"],
          ["对话", "都记到了 " + (c.monitored_sessions || 0) + " 个 · 有一部分没记到 " + (c.partial_sessions || 0) + " 个 · 完全没在记 " + (c.unmonitored_sessions || 0) + " 个"],
          ["记录器出错次数", String(c.hook_failures || 0)]]
        : [["宿主日志", c.log_dir || ""], ["工具调用覆盖率", pct + "%（" + (c.total_calls - c.missing_calls) + " / " + c.total_calls + "）"],
          ["会话", "已监视 " + (c.monitored_sessions || 0) + " · 部分缺失 " + (c.partial_sessions || 0) + " · 未监视 " + (c.unmonitored_sessions || 0)],
          ["hook 失败次数", String(c.hook_failures || 0)]]));
      const label = plain() ? { monitored: ["low", "都记到了"], partial: ["medium", "有一部分没记到"], unmonitored: ["critical", "没在记"] }
        : { monitored: ["low", "已监视"], partial: ["medium", "部分缺失"], unmonitored: ["critical", "未监视"] };
      const known = state.overview ? state.overview.sessions : [];
      const tb = h("tbody", {});
      (c.sessions || []).forEach(function (r) {
        const info = label[r.status] || ["", r.status];
        const row = known.find(function (x) { return x.id === r.session; });
        const go = row ? function () { A.select(r.session); } : null;       // Argus 里有这个对话：点一行就打开它
        tb.appendChild(h("tr", { class: go ? "click" : "", tabindex: go ? "0" : null, onclick: go, title: go ? "打开这个对话" : null,
          onkeydown: function (event) { if (go && (event.key === "Enter" || event.key === " ")) { event.preventDefault(); go(); } } },
          h("td", {}, row && row.title ? h("span", { class: "private", text: A.clip(row.title, 60) }) : h("span", { class: "mono", text: r.session })),
          h("td", {}, chip(info[1] + (r.hint ? "：" + r.hint : ""), info[0])),
          h("td", { class: "time", text: A.stamp(r.first) + " – " + A.stamp(r.last, true) }),
          h("td", { class: "num", text: String(r.calls) }), h("td", { class: "num", text: String(r.missing) }),
          h("td", {}, (r.agent_type || (plain() ? "主对话" : "主会话")) + (r.parent ? "（" + (plain() ? "属于" : "父会话 ") + r.parent.slice(0, 13) + "）" : ""))));
      });
      body.appendChild(h("div", { class: "tablewrap" }, h("table", {}, h("thead", {}, h("tr", {},
        (plain() ? ["对话", "状态", "首次 – 最后", "操作", "没记到", "类型"] : ["会话", "状态", "首次 – 最后", "调用", "缺失", "类型"]).map(function (t) { return h("th", { text: t }); }))), tb)));
    }).catch(function (err) { body.replaceChildren(h("p", { class: "error", text: "读取失败：" + err.message })); });
    return box;
  }

  A.views.renderSession = renderSession;
  A.views.render = function (tab, s) {
    const views = { goals: viewGoals, claims: viewClaims, findings: viewFindings, changes: viewChanges, timeline: viewTimeline,
      turns: viewTurns, live: viewLive, coverage: viewCoverage };
    return (views[tab] || viewGoals)(s);
  };
}(window.Argus));
