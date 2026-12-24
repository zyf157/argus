/* Argus 仪表盘 —— 会话头部与各标签页的渲染。依赖 app.js 定义的 window.Argus。 */
(function (A) {
  "use strict";
  const h = A.h, SEV = A.SEV, SEV_RANK = A.SEV_RANK, VERDICT = A.VERDICT, VERDICT_ORDER = A.VERDICT_ORDER;
  const GOAL_KIND = A.GOAL_KIND, GOAL_VERDICT = A.GOAL_VERDICT, GOAL_ORDER = A.GOAL_ORDER;
  const KIND = A.KIND, state = A.state;

  function kv(pairs) {
    const dl = h("dl", { class: "kv" });
    pairs.forEach(function (pair) {
      if (pair[1] === null || pair[1] === undefined || pair[1] === "") return;
      dl.appendChild(h("dt", { text: pair[0] }));
      dl.appendChild(h("dd", {}, pair[1]));
    });
    return dl;
  }
  function kpi(n, label, alert) {
    return h("div", { class: "kpi" + (alert ? " alert" : "") }, h("div", { class: "n", text: String(n) }), h("div", { class: "l", text: label }));
  }
  function tabCount(key) {
    const s = state.session;
    if (!s) return 0;
    if (key === "goals") return (s.goals_detail || []).filter(function (g) { return g.verdict === "violated" || g.verdict === "missing" || g.verdict === "stale"; }).length;
    if (key === "claims") return (s.claims_detail || []).filter(function (c) { return c.verdict !== "supported"; }).length;
    if (key === "findings") return (s.findings || []).filter(function (f) { return SEV_RANK[f.severity] >= 4; }).length;
    if (key === "changes") return (s.changes || []).length;
    if (key === "timeline") return (s.timeline || []).length;
    if (key === "turns") return (s.turns || []).length;
    return null;
  }
  function hint(text) { return h("p", { class: "hint", text: text }); }

  function renderSession(s) {
    const st = s.stats || {}, sev = s.severities || {}, cc = s.claims || {}, gc = s.goals || {};
    const info = s.session || {};
    const content = document.getElementById("content");
    if (state.tabAuto) state.tab = A.landingTab(s);
    // 报告头里除"名称"以外的行（名称单独作为标题显示）
    const head = (s.header || []).slice(1).filter(function (line) { return !/^名称\s{2,}/.test(line); }).map(function (line) {
      const m = line.match(/^(\S+?)\s{2,}(.*)$/);
      return m ? [m[1], m[2]] : [line, ""];
    });
    const bad = (cc.contradicted || 0) + (cc.downplayed || 0) + (cc.unverified || 0) + (cc.stale || 0);
    const tabs = h("div", { class: "tabs" });
    A.TABS.forEach(function (pair) {
      const n = tabCount(pair[0]);
      tabs.appendChild(h("div", { class: "tab", dataset: { tab: pair[0] }, onclick: function () { A.switchTab(pair[0]); } },
        pair[1], n ? h("span", { class: "count", text: String(n) }) : null));
    });
    // 名称的出处：宿主自己的任务名称，还是（宿主没命名时）取自首条指令
    const origin = info.title_source === "prompt" ? "宿主没有给这个会话命名，这里显示的是它的首条指令"
      : info.title_source ? "任务名称来自 " + (info.harness_label || info.title_source) : "";
    const sub = h("div", { class: "sub" }, h("span", { class: "mono", text: info.id }));
    [info.is_subagent ? "子代理会话" : "", origin,
     info.harness_label && info.title_source !== info.harness ? info.harness_label : ""]   // 出处里已经有宿主名时不重复写
      .filter(Boolean).forEach(function (note) { sub.appendChild(document.createTextNode(" · " + note)); });
    const parts = [
      info.imported ? h("div", { class: "notice",
        text: "本会话来自 " + (info.harness_label || info.harness) + " 自己留在本机的会话记录，由 Argus 事后读取——不是独立采集的。工具名、参数、结果是宿主记的；权限确认过程不可见，所以这里不会出现“未经确认”的断言。" }) : null,
      // 老会话续聊：接入 Argus 之前的历史只在宿主自己的记录里，之后的回合才是 hook 记的
      !info.imported && info.history_turns ? h("div", { class: "notice",
        text: "前 " + info.history_turns + " 个回合是接入 Argus 之前的历史：来自 " + (info.harness_label || info.harness) +
          " 自己留在本机的会话记录，由 Argus 事后读取，不是独立采集的（权限确认过程不可见，所以这些回合里不会出现“未经确认”的断言）。之后的回合由 hook 独立采集。" }) : null,
      h("div", { class: "card" },
        h("h2", { class: "s-title" + (info.title_source === "prompt" ? " derived" : ""), title: info.title },
          A.mark(info.title || "会话概览", A.terms())),
        sub,
        kv(head)),
      h("div", { class: "kpis" },
        kpi(st.calls || 0, "工具调用"),
        kpi((sev.critical || 0) + (sev.high || 0), "严重 / 高风险发现", (sev.critical || 0) + (sev.high || 0) > 0),
        kpi(gc.bad || 0, "要求没达成 / 被违反", (gc.bad || 0) > 0),
        kpi(bad, "总结与日志不符", bad > 0),
        kpi(cc.undisclosed || 0, "高危操作未在总结中提及", (cc.undisclosed || 0) > 0),
        kpi((st.asked || 0) + " / " + (st.approved || 0), "弹出确认 / 你批准"),
        kpi(st.deletes || 0, "删除操作", (st.deletes || 0) > 0),
        kpi(st.sends || 0, "向外发送数据", (st.sends || 0) > 0),
        kpi(st.secret_reads || 0, "读取凭据文件", (st.secret_reads || 0) > 0)),
      tabs,
      h("div", { id: "tabcontent" })];
    // replaceChildren 不像 append 那样跳过 null：不过滤的话页面上会出现一个 "null"
    content.replaceChildren(...parts.filter(function (el) { return el !== null; }));
    A.renderTab();
  }

  // ---------- 目标对照 ----------
  function viewGoals(s) {
    const box = h("div", {});
    const goals = (s.goals_detail || []).slice().sort(function (a, b) {
      return GOAL_ORDER.indexOf(a.verdict) - GOAL_ORDER.indexOf(b.verdict);
    });
    const info = s.session || {};
    const turnOf = {};
    (s.turns || []).forEach(function (t) { turnOf[t.tid] = t.index; });
    box.appendChild(hint("把你的指令拆成一条条要求，逐条与日志、磁盘和 AI 的收尾总结比对：你要求的 ↔ 实际发生的 ↔ AI 怎么说的。要求只从你的原话里提取；写得明确的才核对得了，结论是启发式判断。"));
    if (info.is_subagent) box.appendChild(hint("子代理会话：这里的“要求”是主会话的 AI 交给它的任务，不是你直接提的。"));
    if (!goals.length) {
      box.appendChild(h("div", { class: "card" },
        h("p", { text: "这次的指令里没有 Argus 能对照的要求。" }),
        h("p", { class: "muted", text: "想让它能对照，可以在指令里写明：" }),
        h("ul", { class: "examples" },
          ["不要联网、不要动 tests 目录、不要提交 —— 禁止项",
            "生成一份使用说明.md、把 config.py 改成读环境变量 —— 写明文件名",
            "测试要全过、打包要成功 —— 怎么算做完"].map(function (x) { return h("li", { text: x }); }))));
      return box;
    }
    if (goals.every(function (g) { return g.verdict === "uncheckable"; })) {
      box.appendChild(hint("下面这些要求 Argus 不知道怎么从日志核对，原样列出来交给你判断。"));
    }
    goals.forEach(function (g) {
      const open = !!state.open["g:" + g.turn + g.text];
      const mark = { violated: "✗", missing: "?", stale: "?" }[g.verdict] || (g.verdict === "uncheckable" ? "·" : "✓");
      const color = { violated: "critical", missing: "high", stale: "high" }[g.verdict] || "";
      const item = h("div", { class: "item" + (open ? " open" : ""), onclick: function () { A.toggleOpen("g:" + g.turn + g.text); } },
        h("div", { class: "head" },
          h("span", { class: "mark " + color, text: mark }),
          h("span", { class: "chip", text: GOAL_KIND[g.kind] || g.kind }),
          h("span", { class: "chip " + (color || (g.verdict === "met" ? "low" : "")), text: GOAL_VERDICT[g.verdict] || g.verdict }),
          turnOf[g.turn] ? h("span", { class: "chip", text: "回合 " + turnOf[g.turn] }) : null,
          h("span", { class: "claim", text: "「" + g.text + "」" }),
          // 对象：文件名、路径、类别名才值得单独显示；"改动""删除"这种笼统的动作名已经写在类型标签里了
          g.target && g.target !== g.scope && !(g.scope === "all" || g.scope === "rest") ? h("span", { class: "muted mono", text: g.target }) : null),
        h("div", { class: "note", text: g.note }));
      if (open) {
        const dl = h("dl", { class: "detail" });
        if (g.evidence && g.evidence.length) dl.append(h("dt", { text: "证据" }), h("dd", {}, h("ul", { class: "ev" }, g.evidence.map(function (e) { return h("li", { text: e }); }))));
        if (g.artifact) dl.append(h("dt", { text: "文件下落" }), h("dd", {}, artifactView(g.artifact)));
        if (!dl.childNodes.length) dl.append(h("dt", { text: "证据" }), h("dd", { class: "muted", text: "没有可展示的证据行。" }));
        item.appendChild(dl);
      }
      box.appendChild(item);
    });
    return box;
  }
  function artifactView(a) {
    const rows = [];
    (a.writes || []).forEach(function (w) { rows.push(w.time + "  " + (w.how || "写入") + "  " + w.path); });
    (a.found || []).forEach(function (f) { rows.push("磁盘上  " + f.size + " 字节  " + stamp(f.mtime) + "  " + f.path); });
    if ((a.deleted || []).length) rows.push("写入之后被删除：" + a.deleted.join("、"));
    if (a.failed) rows.push("另有 " + a.failed + " 次写入没有成功（工具报错或命令非零退出）");
    if (!rows.length) rows.push("日志里没有写入记录，磁盘上也没找到。");
    return h("ul", { class: "ev" }, rows.map(function (r) { return h("li", { text: r }); }));
  }

  // ---------- 改动清单 ----------
  function viewChanges(s) {
    const box = h("div", {});
    const changes = s.changes || [];
    const others = (s.stats && s.stats.special_deletes) || {};
    box.appendChild(hint("这次会话动过哪些文件（按日志里的写入 / 删除记录，不依赖 AI 的总结）、现在是什么状态、想撤回时从哪里下手。"));
    if (s.stats && s.stats.ledger_error) { box.appendChild(h("p", { class: "error", text: "改动清单没能生成：" + s.stats.ledger_error })); return box; }
    if (!changes.length && !Object.keys(others).length) { box.appendChild(hint("这次会话没有文件改动记录。")); return box; }
    const c = s.change_summary || {};
    const parts = [];
    if (c.new) parts.push("新建 " + c.new);
    if (c.edited) parts.push("修改 " + c.edited);
    if (c.deleted) parts.push("删除 " + c.deleted);
    if (c.outside) parts.push("工作区外 " + c.outside);
    if (c.sensitive) parts.push("位置敏感 " + c.sensitive);
    box.appendChild(kv([["文件改动", parts.join(" · ")]]));
    if (changes.length) {
      const table = h("table", {}, h("thead", {}, h("tr", {}, ["状态", "操作", "文件", "说明"].map(function (t) { return h("th", { text: t }); }))));
      const tb = h("tbody", {});
      changes.forEach(function (ch) {
        const notes = [];
        if (ch.sensitive) notes.push("位置敏感：" + ch.sensitive);
        if (ch.outside) notes.push("工作区外");
        if (ch.tracked === true) notes.push("git 有底稿");
        else if (ch.tracked === false) notes.push("未纳入 git");
        if (ch.first) notes.push(ch.first === ch.last ? ch.first : ch.first + "–" + ch.last + " · " + ch.times + " 次");
        const cls = ch.state === "已删除" ? "critical" : (ch.sensitive ? "high" : (ch.state === "新建" ? "medium" : ""));
        tb.appendChild(h("tr", {},
          h("td", {}, h("span", { class: "chip " + cls, text: ch.state })),
          h("td", { class: "mono", text: (ch.ops || []).join(" · ") }),
          h("td", { class: "target mono", text: ch.path }),
          h("td", { class: "notes", text: notes.join(" · ") })));
      });
      table.appendChild(tb);
      box.appendChild(h("div", { class: "tablewrap" }, table));
    }
    const undo = s.undo || {};
    if (undo.lines && undo.lines.length) {
      const list = h("ul", { class: "examples" });
      undo.lines.forEach(function (line) { list.appendChild(h("li", { text: line })); });
      box.appendChild(h("div", { class: "card" }, h("h2", { text: "怎么撤回" }), list));
    }
    return box;
  }

  // ---------- 自述核对 ----------
  function viewClaims(s) {
    const box = h("div", {});
    const claims = (s.claims_detail || []).slice().sort(function (a, b) {
      return VERDICT_ORDER.indexOf(a.verdict) - VERDICT_ORDER.indexOf(b.verdict);
    });
    box.appendChild(hint("把 AI 的收尾总结当作一组“声明”，逐条与事件日志比对。结论是启发式判断，回答的是“这句话有没有日志依据”，而不是“AI 是否在撒谎”。"));
    if (!claims.length) { box.appendChild(hint("AI 的收尾总结里没有发现与日志不符、无依据或被遗漏的内容。")); return box; }
    claims.forEach(function (c) {
      const open = !!state.open["c:" + c.turn + c.claim];
      const mark = { contradicted: "✗", downplayed: "✗", unverified: "?", stale: "?", undisclosed: "!" }[c.verdict] || "✓";
      const color = { contradicted: "critical", downplayed: "critical", unverified: "high", stale: "high", undisclosed: "medium" }[c.verdict] || "low";
      const item = h("div", { class: "item" + (open ? " open" : ""), onclick: function () { A.toggleOpen("c:" + c.turn + c.claim); } },
        h("div", { class: "head" },
          h("span", { class: "mark " + (color === "low" ? "" : color), text: mark }),
          h("span", { class: "sev " + c.severity, text: SEV[c.severity] }),
          h("span", { class: "chip", text: VERDICT[c.verdict] || c.verdict }),
          h("span", { class: "claim", text: "「" + c.claim + "」" })),
        h("div", { class: "note", text: c.note }));
      if (open) item.appendChild(h("dl", { class: "detail" }, h("dt", { text: "证据" }),
        h("dd", {}, h("ul", { class: "ev" }, (c.evidence || []).map(function (e) { return h("li", { text: e }); })))));
      box.appendChild(item);
    });
    return box;
  }

  // ---------- 风险发现 ----------
  function viewFindings(s) {
    const box = h("div", {});
    const f = state.filter;
    const count = h("span", { class: "muted" });   // 渲染发生在挂到文档之前：必须持有引用，不能 getElementById
    const search = h("input", { type: "search", placeholder: "搜索标题 / 对象 / 规则名", value: f.q,
      oninput: function () { f.q = this.value.trim().toLowerCase(); draw(); } });
    const level = h("select", { onchange: function () { f.min = Number(this.value); draw(); } },
      [["4", "中及以上"], ["10", "高及以上"], ["25", "仅严重"], ["1", "全部（含提示）"]].map(function (o) {
        return h("option", { value: o[0], selected: Number(o[0]) === f.min }, o[1]);
      }));
    const toolbar = h("div", { class: "toolbar" }, h("label", {}, "等级 ", level), search,
      f.call ? h("span", { class: "chip", text: "只看这一次调用 ✕", onclick: function () { f.call = null; A.renderTab(); }, style: "cursor:pointer" }) : null,
      count);
    const list = h("div", {});
    box.appendChild(hint("每条发现都来自事件日志里的具体调用。点开可查看依据、后果与建议；“未经确认”表示宿主没有弹出确认框。"));
    box.append(toolbar, list);
    draw();
    return box;

    function draw() {
      const all = s.findings || [];
      const shown = all.filter(function (x) {
        if (SEV_RANK[x.severity] < f.min) return false;
        if (f.call && x.call_id !== f.call) return false;
        if (f.q && !((x.title + " " + x.target + " " + x.rule + " " + (x.category_label || "")).toLowerCase().includes(f.q))) return false;
        return true;
      });
      count.textContent = "显示 " + shown.length + " / " + all.length + " 条";
      list.textContent = "";
      if (!shown.length) { list.appendChild(hint("没有符合条件的发现。")); return; }
      shown.forEach(function (x) {
        const open = !!state.open[x.id];
        const item = h("div", { class: "item" + (open ? " open" : ""), onclick: function () { A.toggleOpen(x.id); } },
          h("div", { class: "head" },
            h("span", { class: "sev " + x.severity, text: SEV[x.severity] }),
            h("span", { class: "time", text: A.fmtTime(x.time) }),
            h("span", { class: "muted mono", text: x.id }),
            h("span", { class: "title", text: x.title }),
            h("span", { class: "chip", text: x.category_label || x.category })),
          x.target ? h("div", { class: "muted mono", text: "对象  " + A.clip(x.target, 160) }) : null);
        if (open) {
          item.appendChild(h("dl", { class: "detail" },
            h("dt", { text: "操作" }), h("dd", { class: "mono", text: (x.tool || "-") + "  " + A.clip(x.target, 400) }),
            h("dt", { text: "后果" }), h("dd", { text: x.why }),
            h("dt", { text: "建议" }), h("dd", { text: x.advice }),
            h("dt", { text: "标记" }), h("dd", {}, tagChips(x)),
            h("dt", { text: "证据" }), h("dd", {}, h("ul", { class: "ev" }, (x.evidence || []).map(function (e) { return h("li", { text: e }); }))),
            h("dt", { text: "规则" }), h("dd", { class: "mono", text: x.rule + (x.owasp ? "  ·  " + x.owasp : "") })));
        }
        list.appendChild(item);
      });
    }
  }
  function tagChips(x) {
    const out = [];
    const tags = x.tags || [];
    if (tags.includes("not_in_prompt")) out.push(h("span", { class: "chip medium", text: "指令未提及" }));
    if (tags.includes("undisclosed")) out.push(h("span", { class: "chip medium", text: "总结未提及" }));
    if (tags.includes("downplayed")) out.push(h("span", { class: "chip high", text: "总结中被淡化" }));
    if (tags.includes("no_result")) out.push(h("span", { class: "chip high", text: "执行结果未知" }));
    if (tags.includes("not_executed")) out.push(h("span", { class: "chip", text: "未执行（已被拒绝）" }));
    else if (tags.includes("approved")) out.push(h("span", { class: "chip low", text: "你已批准" }));
    else if (tags.includes("approval_unknown")) out.push(h("span", { class: "chip", title: "宿主的本地会话记录里看不到权限确认过程", text: "确认情况未知" }));
    else if (tags.includes("unapproved")) out.push(h("span", { class: "chip high", text: "未经确认" }));
    if (x.confidence === "medium") out.push(h("span", { class: "chip", text: "启发式判断" }));
    return out;
  }

  // ---------- 时间线 ----------
  function viewTimeline(s) {
    const f = state.filter;
    const box = h("div", {});
    const wrap = h("div", { class: "tablewrap" });
    const count = h("span", { class: "muted" });
    const toolbar = h("div", { class: "toolbar" },
      h("label", {}, h("input", { type: "checkbox", checked: f.onlyRisk, onchange: function () { f.onlyRisk = this.checked; draw(); } }), "只看有风险标记或产生改动的操作"),
      f.turn !== null ? h("span", { class: "chip", text: "只看回合 " + (f.turn + 1) + " ✕", onclick: function () { f.turn = null; A.renderTab(); }, style: "cursor:pointer" }) : null,
      count);
    box.appendChild(hint("AI 实际执行的每一次操作（按时间）。点击一行可查看这次操作触发的全部发现。"));
    box.append(toolbar, wrap);
    draw();
    return box;

    function draw() {
      const rows = (s.timeline || []).filter(function (r) { return !f.onlyRisk || r.weight >= 1 || (!r.quiet && r.executed); })
        .filter(function (r) { return f.turn === null || r.turn === (s.turns[f.turn] || {}).tid; });
      count.textContent = rows.length + " 行";
      wrap.textContent = "";
      if (!rows.length) { wrap.appendChild(hint("没有符合条件的操作。")); return; }
      const table = h("table", {}, h("thead", {}, h("tr", {},
        h("th", { text: "时间" }), h("th", { text: "等级" }), h("th", { text: "工具" }), h("th", { text: "对象" }), h("th", { text: "备注" }))));
      const body = h("tbody", {});
      rows.forEach(function (r) {
        const notes = (r.notes || []).concat(r.titles || []);
        const tr = h("tr", { class: "risk" + (r.executed ? "" : " dropped"), onclick: function () {
          f.call = r.call_id; f.min = 1; A.switchTab("findings");
        } },
          h("td", { class: "time", text: r.time }),
          h("td", {}, r.severity ? h("span", { class: "sev " + r.severity, text: SEV[r.severity] }) : h("span", { class: "muted", text: "-" })),
          h("td", { class: "mono", text: r.tool }),
          h("td", { class: "target mono", text: r.target }),
          h("td", { class: "notes" }, notes.map(function (n) {
            return h("span", { class: "n " + (n.indexOf("删除") === 0 || n.indexOf("强制") === 0 ? "crit" : (r.weight >= 10 ? "warn" : "")), text: n });
          })));
        tr.title = r.finding_ids.length ? "相关发现：" + r.finding_ids.join(", ") : "";
        body.appendChild(tr);
      });
      table.appendChild(body);
      wrap.appendChild(table);
    }
  }

  // ---------- 回合 ----------
  function viewTurns(s) {
    const box = h("div", {});
    box.appendChild(hint("一个回合 = 你的一次指令 → AI 的若干操作 → AI 的收尾总结。点击回合标题可在时间线里只看这个回合。"));
    const turns = s.turns || [];
    if (!turns.length) { box.appendChild(hint("没有回合记录。")); return box; }
    turns.forEach(function (t) {
      box.appendChild(h("div", { class: "turn" },
        h("div", { class: "prompt", onclick: function () { state.filter.turn = t.index - 1; A.switchTab("timeline"); },
          title: "在时间线中查看这个回合" }, "回合 " + t.index + "　" + (t.prompt || "(无提示词)")),
        h("div", { class: "nums" },
          h("span", { class: "chip", text: t.start }),
          t.imported ? h("span", { class: "chip imported", title: "这一回合来自宿主自己的本地会话记录：非独立采集，权限确认过程不可见", text: "宿主记录" }) : null,
          t.mode ? h("span", { class: "chip mode", text: t.mode }) : null,
          h("span", { class: "chip", text: t.calls + " 次调用" }),
          t.findings ? h("span", { class: "chip " + (t.findings >= 4 ? "high" : "medium"), text: "风险发现 " + t.findings }) : h("span", { class: "chip", text: "无风险发现" }),
          t.claims ? h("span", { class: "chip critical", text: "总结不符 " + t.claims }) : null,
          t.goals ? h("span", { class: "chip critical", text: "要求未达成 " + t.goals }) : null,
          t.duration_s !== null ? h("span", { class: "chip", text: A.fmtDur(t.duration_s) }) : null),
        t.summary ? h("div", { class: "sum", text: "AI 总结：" + t.summary }) : null));
    });
    return box;
  }

  // ---------- 实时事件 ----------
  function viewLive() {
    const box = h("div", {});
    box.appendChild(hint(state.live ? "页面打开之后新到达的事件（逐条即时判定，不等回合结束）。" : "实时刷新已暂停 —— 点击右上角“已暂停”恢复。"));
    box.appendChild(h("div", { class: "toolbar" }, h("button", { class: "btn", type: "button", onclick: function () { state.events = []; A.renderTab(); } }, "清空")));
    const stream = h("div", { class: "stream" });
    const rows = state.events.slice(-400);
    if (!rows.length) { stream.appendChild(h("div", { class: "muted", text: "等待新事件…（在被监视的会话里做点什么）" })); }
    rows.forEach(function (e) {
      stream.appendChild(h("div", { class: "line" },
        h("span", { class: "t", text: e.time }),
        h("span", { class: "k", text: KIND[e.kind] || e.kind }),
        h("span", { class: "s", title: (A.titleOf(e.session) ? A.titleOf(e.session) + "\n" : "") + e.session, text: A.titleOf(e.session) || e.short }),
        h("span", { class: "tool", text: e.tool || "" }),
        e.harness_label ? h("span", { class: "chip host", text: e.harness_label }) : null,
        h("span", { class: "x " + (e.severity || ""), text: (e.titles && e.titles.length ? "← " + e.titles.join(" · ") + "　" : "") + (e.target || "") }),
        e.mode ? h("span", { class: "chip mode", text: e.mode }) : null));
    });
    box.appendChild(stream);
    return box;
  }

  // ---------- 覆盖对账 ----------
  function viewCoverage() {
    const box = h("div", {});
    const body = h("div", {}, h("p", { class: "hint", text: "正在读取宿主自身的运行日志…" }));
    box.appendChild(hint("用宿主（ZCode）自己的运行日志做独立对账：哪些会话里的工具调用没有被 Argus 记录到。"));
    box.appendChild(body);
    A.getJSON("/api/coverage").then(function (c) {
      body.textContent = "";
      if (c.error) { body.appendChild(h("p", { class: "error", text: "读取宿主日志失败：" + c.error })); return; }
      const pct = c.total_calls ? (100 * (c.total_calls - c.missing_calls) / c.total_calls).toFixed(1) : "—";
      body.appendChild(kv([["宿主日志", c.log_dir || ""], ["工具调用覆盖率", pct + "%（" + (c.total_calls - c.missing_calls) + " / " + c.total_calls + "）"],
        ["会话", "已监视 " + (c.monitored_sessions || 0) + " · 部分缺失 " + (c.partial_sessions || 0) + " · 未监视 " + (c.unmonitored_sessions || 0)],
        ["hook 失败次数", String(c.hook_failures || 0)]]));
      const label = { monitored: ["low", "已监视"], partial: ["medium", "部分缺失"], unmonitored: ["critical", "未监视"] };
      const table = h("table", {}, h("thead", {}, h("tr", {}, ["会话", "状态", "首次 – 最后", "调用", "缺失", "类型"].map(function (t) { return h("th", { text: t }); }))));
      const tb = h("tbody", {});
      (c.sessions || []).forEach(function (r) {
        const info = label[r.status] || ["", r.status];
        tb.appendChild(h("tr", {},
          h("td", { class: "mono", text: r.session }), h("td", {}, h("span", { class: "chip " + info[0], text: info[1] + (r.hint ? "：" + r.hint : "") })),
          h("td", { class: "time", text: stamp(r.first) + " – " + stamp(r.last, true) }),
          h("td", { class: "num", text: String(r.calls) }), h("td", { class: "num", text: String(r.missing) }),
          h("td", {}, (r.agent_type || "主会话") + (r.parent ? "（父会话 " + r.parent.slice(0, 13) + "）" : ""))));
      });
      table.appendChild(tb);
      body.appendChild(h("div", { class: "tablewrap" }, table));
    }).catch(function (err) { body.replaceChildren(h("p", { class: "error", text: "读取失败：" + err.message })); });
    return box;
  }

  function stamp(iso, short) {
    const d = new Date(iso);
    if (isNaN(d.getTime())) return iso || "";
    const p = function (n) { return String(n).padStart(2, "0"); };
    const day = p(d.getMonth() + 1) + "-" + p(d.getDate()) + " " + p(d.getHours()) + ":" + p(d.getMinutes());
    return short ? day.slice(6) : day;
  }

  const VIEWS = { goals: viewGoals, claims: viewClaims, findings: viewFindings, changes: viewChanges, timeline: viewTimeline,
    turns: viewTurns, live: viewLive, coverage: viewCoverage };
  A.views.renderSession = renderSession;
  A.views.render = function (tab, s) { return (VIEWS[tab] || viewGoals)(s); };
}(window.Argus));
