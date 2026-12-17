// IDS dashboard pages. Every value from a record is attacker-controlled
// text (a User-Agent, a query, a matched payload), so it is only ever put
// into the page as text: through el(), which uses text nodes, never
// innerHTML. The server's Content-Security-Policy backs this up.
"use strict";

(function () {
  const body = document.body;
  const page = body.dataset.page;
  const poll = (Number(body.dataset.poll) || 5) * 1000;
  const view = document.getElementById("view");
  const nf = new Intl.NumberFormat("en-US");
  const pf = new Intl.NumberFormat("en-US", { style: "percent", maximumFractionDigits: 1 });
  const SVG = "http://www.w3.org/2000/svg";
  const pageSize = 50; // rows per page of the alerts list, as in query.go

  // el builds an element. Strings and numbers become text nodes.
  function el(tag, attrs, ...children) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === undefined || v === null || v === false) continue;
      if (k === "class") node.className = v;
      else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
      else node.setAttribute(k, v === true ? "" : String(v));
    }
    append(node, children);
    return node;
  }

  function append(node, children) {
    for (const c of children.flat(Infinity)) {
      if (c === undefined || c === null || c === false) continue;
      node.appendChild(c instanceof Node ? c : document.createTextNode(String(c)));
    }
  }

  // refill replaces a node's children as append adds them: lists are
  // flattened and null is skipped (replaceChildren would write "null").
  function refill(node, ...children) {
    node.replaceChildren();
    append(node, children);
  }

  function svg(tag, attrs) {
    const node = document.createElementNS(SVG, tag);
    for (const [k, v] of Object.entries(attrs || {})) node.setAttribute(k, String(v));
    return node;
  }

  // icon draws one of Carbon's icons, 16 pixels, from the set every page
  // holds (static/carbon/icons.svg); slot puts it into a component's slot.
  function icon(name, slot) {
    const node = svg("svg", { class: "icon", width: 16, height: 16, "aria-hidden": "true", focusable: "false" });
    if (slot) node.setAttribute("slot", slot);
    const use = svg("use", { href: "#icon-" + name });
    node.append(use);
    return node;
  }

  // Rows that open a page (Y4 of docs/dashboard/development-plan-dashboard-carbon.md):
  // the whole row is the link, lights up under the pointer and ends with
  // a ›. Its first link, in the text colour (class row-link), is the one
  // the keyboard reaches; a click anywhere else in the row follows it.
  // Links to other pages (a rule number, a count) and fields keep their
  // own click.
  function linkedRow(href, onOpen, ...cells) {
    return el("tr", {
      class: "linked",
      onclick: (e) => {
        if (e.target.closest("a, button, input, label, select, textarea, [role=button], cds-button, td.pick")) return;
        if (window.getSelection && String(window.getSelection())) return; // selecting text, not opening
        if (onOpen) onOpen();
        if (e.ctrlKey || e.metaKey) window.open(href, "_blank", "noopener");
        else location.assign(href);
      },
    }, cells, el("td", { class: "go" }, icon("chevron--right")));
  }

  // goHead is the head of the › column.
  const goHead = () => el("th", { class: "go" });

  // aboutText sets the text behind the page's ⓘ (the "about" template),
  // where it depends on the data.
  function aboutText(text) {
    const box = document.getElementById("about-text");
    if (box && box.textContent !== text) box.textContent = text;
  }

  // about is Carbon's toggletip: an ⓘ beside a title that opens a longer
  // explanation on a click (Y5).
  function about(text, label) {
    return el("cds-toggletip", { class: "about", alignment: "bottom-start", "button-label": label || "About this" },
      el("span", { slot: "body-text" }, text));
  }

  // An ⓘ's bubble opens below it and to the right, at most 18rem wide
  // (Carbon's). Near the window's right edge, as on a phone, it opens to
  // the side with more room, no wider than that room, so it stays inside
  // the window. Carbon puts the bubble's edge 26 pixels past the ⓘ's
  // centre; once it is open (the frame after the click), any rest that
  // still sticks out is taken off its width.
  document.addEventListener("click", (e) => {
    const tip = e.target instanceof Element ? e.target.closest("cds-toggletip.about") : null;
    if (!tip || tip.open || !tip.shadowRoot) return;
    const button = tip.shadowRoot.querySelector(".cds--toggletip-button") || tip;
    const b = button.getBoundingClientRect();
    const centre = b.left + b.width / 2, edge = document.documentElement.clientWidth - 16;
    const full = 288, right = edge - centre + 26, left = centre + 26 - 16;
    const toRight = right >= full || right >= left;
    tip.alignment = toRight ? "bottom-start" : "bottom-end";
    const text = tip.querySelector('[slot="body-text"]');
    tip.style.setProperty("--about-width", Math.min(full, toRight ? right : left) - 32 + "px");
    requestAnimationFrame(() => {
      const box = tip.shadowRoot.querySelector(".cds--popover-content");
      if (!tip.open || !box || !text) return;
      const r = box.getBoundingClientRect();
      const over = Math.max(r.right - edge, 16 - r.left, 0);
      if (over > 0) tip.style.setProperty("--about-width", Math.max(120, text.getBoundingClientRect().width - over) + "px");
    });
  }, true);

  // more is an ⓘ at the end of a short line, with the rest of the line's
  // explanation behind it (H2). In a form row's label a click on it opens
  // the text and does not reach the field.
  function more(text, label) {
    const tip = about(text, label || "More about this");
    tip.addEventListener("click", (e) => e.preventDefault());
    return tip;
  }

  // brief is one short line with the rest behind an ⓘ at its end (H2);
  // short may hold elements, such as code.
  function brief(short, rest, cls) {
    return el("p", { class: (cls || "muted") + " brief" }, short, " ", more(rest));
  }

  // reasonText shows a reason written in a configuration: whole when it is
  // short, else its first sentence, with the whole of it behind an ⓘ (H2).
  function reasonText(text) {
    if (!text || text.length <= 100) return text || "";
    const m = text.match(/^(.{20,100}?[.;:])\s/);
    const head = m ? m[1] : text.slice(0, 90).replace(/\s+\S*$/, "") + "…";
    return [head, " ", more(text, "The whole reason")];
  }

  // aboutCard is a card with its explanation behind an ⓘ beside its title.
  function aboutCard(title, text, ...content) {
    return el("section", { class: "card" }, el("div", { class: "title-row card-title" }, el("h2", {}, title), about(text, "About " + title.toLowerCase())), ...content);
  }

  // goLink is a link that leaves the page for another, in a sentence or
  // on a line of its own: Carbon's link with an arrow at its end.
  function goLink(href, text) {
    return el("a", { class: "go-link", href }, text, icon("arrow--right"));
  }

  // pageButtons are the two buttons of a list of pages, as Carbon's
  // pagination has them: icons, with their names as tooltips.
  function pageButtons(page, pages, go, newer = "Newer", older = "Older") {
    const b = (label, name, off, to, align) => el("cds-button", {
      kind: "ghost", size: "sm", "tooltip-text": label, "tooltip-position": "bottom", "tooltip-alignment": align, disabled: off,
      onclick: (e) => { if (!e.currentTarget.disabled) go(to); },
    }, icon(name, "icon"));
    return el("span", { class: "page-buttons" },
      b(newer, "chevron--left", page <= 1, page - 1),
      b(older, "chevron--right", page >= pages, page + 1, "end"));
  }

  // viewAll is the small button at the right of a card's head that opens
  // the full list (Y4).
  function viewAll(href, label) {
    return el("cds-button", { kind: "tertiary", size: "sm", href, class: "view-all" }, label || "View all", icon("arrow--right", "icon"));
  }

  // stored and store keep small choices of this browser: the period, the
  // theme, and the list an alert was opened from. Without storage (a
  // private window, blocked site data) the defaults hold.
  function stored(kind, key) {
    try { return window[kind].getItem(key); } catch (e) { return null; }
  }

  function store(kind, key, value) {
    try { window[kind].setItem(key, value); } catch (e) { /* not kept */ }
  }

  // ---- Times (U6): one style everywhere, 24-hour, in the browser's zone ----

  const thisYear = new Date().getFullYear();
  const fmtDay = new Intl.DateTimeFormat("en-US", { month: "short", day: "numeric" });
  const fmtDayYear = new Intl.DateTimeFormat("en-US", { year: "numeric", month: "short", day: "numeric" });
  const fmtClock = new Intl.DateTimeFormat("en-US", { hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23" });
  const fmtHM = new Intl.DateTimeFormat("en-US", { hour: "2-digit", minute: "2-digit", hourCycle: "h23" });

  function toDate(v) {
    if (!v) return null;
    const d = v instanceof Date ? v : new Date(v);
    return isNaN(d) || d.getFullYear() < 1970 ? null : d;
  }

  function day(d) {
    return (d.getFullYear() === thisYear ? fmtDay : fmtDayYear).format(d);
  }

  // fmtTime writes a moment as "Oct 23, 23:52:48", with the year only when
  // it is not this year.
  function fmtTime(v) {
    const d = toDate(v);
    return d ? `${day(d)}, ${fmtClock.format(d)}` : "–";
  }

  // fmtSpan writes a period: "Oct 24, 00:00–00:30", or "Oct 23, 18:00 –
  // Oct 24, 00:00" across days.
  function fmtSpan(from, to) {
    const a = toDate(from), b = toDate(to);
    if (!a || !b) return "–";
    if (a.toDateString() === b.toDateString()) return `${day(a)}, ${fmtHM.format(a)}–${fmtHM.format(b)}`;
    return `${day(a)}, ${fmtHM.format(a)} – ${day(b)}, ${fmtHM.format(b)}`;
  }

  // ago writes how long ago a moment was: "3 min ago".
  function ago(v) {
    const d = toDate(v);
    if (!d) return "";
    const s = Math.max(0, (Date.now() - d.getTime()) / 1000);
    if (s < 60) return "just now";
    if (s < 3600) return `${Math.floor(s / 60)} min ago`;
    if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
    const days = Math.floor(s / 86400);
    return days === 1 ? "1 day ago" : `${days} days ago`;
  }

  // hostPort writes an address with its port: "203.0.113.7:443", or
  // "[::1]:443" for IPv6, whose colons would be read as the port's.
  function hostPort(ip, port) {
    if (!ip) return "";
    if (!port) return ip;
    return ip.includes(":") ? `[${ip}]:${port}` : `${ip}:${port}`;
  }

  function short(text, n) {
    text = String(text || "");
    return text.length > n ? text.slice(0, n - 1) + "…" : text;
  }

  function bytes(n) {
    if (n < 1024) return nf.format(n) + " B";
    if (n < 1 << 20) return (n / 1024).toFixed(1) + " kB";
    return (n / (1 << 20)).toFixed(1) + " MB";
  }

  function query(params) {
    const q = new URLSearchParams();
    for (const [k, v] of Object.entries(params)) if (v !== "" && v !== undefined && v !== null) q.set(k, v);
    return q.toString();
  }

  // ---- Attack groups and score categories ----

  // groups mirrors the table in store.go: the attack group of a rule, by
  // the number of its CRS file. A Go test checks that the two agree.
  const groups = {
    901: "Setup", 905: "Common exceptions", 911: "Method enforcement", 913: "Scanner detection",
    920: "Protocol enforcement", 921: "Protocol attack", 922: "Multipart attack",
    930: "Path traversal and file access", 931: "Remote file inclusion", 932: "Remote command execution",
    933: "PHP injection", 934: "Generic attack", 941: "Cross-site scripting", 942: "SQL injection",
    943: "Session fixation", 944: "Java attack", 949: "Anomaly score",
    // The response files (docs/engine/development-plan-response-rules.md).
    950: "Data leakage", 951: "SQL error leakage", 952: "Java error leakage", 953: "PHP leakage",
    954: "IIS leakage", 955: "Web shell", 956: "Ruby error leakage", 959: "Outbound score", 980: "Correlation",
  };
  const notAttacks = [901, 905, 949, 959, 980];
  // isResponseRule is true for a rule of CRS's response files, 950 and up.
  const isResponseRule = (id) => Math.floor(id / 1000) >= 950 && Math.floor(id / 1000) <= 999;
  // Own rules have ids 1,000 to 99,999 (engine.OwnFirstID, OwnLastID; a Go
  // test checks them) and a group of their own.
  const ownIDs = [1000, 99999];
  const ownGroup = "Own rules";
  const isOwn = (id) => id >= ownIDs[0] && id <= ownIDs[1];
  const attackGroups = Object.entries(groups).filter(([n]) => !notAttacks.includes(Number(n))).map(([, g]) => g).concat(ownGroup, "Other");
  const groupOf = (id) => groups[Math.floor(id / 1000)] || (isOwn(id) ? ownGroup : "Other");
  // The points CRS adds for each severity (REQUEST-901 of CRS 4.30.0), which
  // an own rule's severity gives it.
  const severityPoints = { CRITICAL: 5, ERROR: 4, WARNING: 3, NOTICE: 2 };
  // forWhom says which requests an own rule is for.
  const forWhom = (apps) => !apps || !apps.length ? "every request" :
    apps.map((a) => a === "none" ? "requests of no application" : a).join(", ");
  // scoring is true for the rules that add up a score: 949 the request's,
  // 959 the response's.
  const scoring = (id) => [949, 959].includes(Math.floor(id / 1000));

  // categories names the per-attack scores of CRS after the rule files that
  // raise them in CRS 4.30.0: rce is raised by files 932, 934 and 944, and
  // http_violation by 920 and 921.
  const categories = {
    lfi: "Path traversal and file access", rfi: "Remote file inclusion",
    rce: "Command execution (RCE, generic, Java)", php_injection: "PHP injection",
    xss: "Cross-site scripting", sql_injection: "SQL injection",
    session_fixation: "Session fixation", http_violation: "HTTP protocol violation",
  };

  // ---- Data from the server ----

  // api fetches a JSON answer. Without a login the page goes to the login,
  // which brings it back here (U8).
  async function api(path) {
    const res = await fetch(path, { credentials: "same-origin", headers: { Accept: "application/json" } });
    if (res.status === 401) {
      location.assign("/login?" + query({ next: location.pathname + location.search }));
      throw new Error("login required");
    }
    let data;
    try {
      data = await res.json();
    } catch (e) {
      throw new Error(res.ok ? "the answer could not be read" : `${res.status} ${res.statusText}`);
    }
    if (!res.ok) {
      const err = new Error(data.error || res.statusText);
      err.status = res.status;
      throw err;
    }
    return data;
  }

  // last is the previous answer, so that a poll that brings nothing new
  // leaves the page alone: an open section, the focus and a tooltip stay.
  let last = "";

  // same reports whether an answer is the one shown already. The end of
  // the period ("range") moves on every call and is left out.
  function same(key, data) {
    const text = key + "\n" + JSON.stringify(data, (k, v) => (k === "range" ? undefined : v));
    if (text === last) return true;
    last = text;
    return false;
  }

  // drawn is true once the view shows data.
  let drawn = false;

  // replace puts a new view on screen. Unless the user just changed what
  // is shown, a section the user opened or closed stays that way.
  function replace(node, keep = true) {
    const was = new Map();
    if (keep) for (const d of view.querySelectorAll("details[data-key]")) was.set(d.dataset.key, d.open);
    view.replaceChildren(node);
    for (const d of view.querySelectorAll("details[data-key]")) {
      if (was.has(d.dataset.key)) d.open = was.get(d.dataset.key);
    }
    fitChips(view);
    drawn = true;
    view.classList.remove("loading");
  }

  // ---- Live updates (V6, U5) ----

  const live = {
    box: document.getElementById("live"),
    text: document.getElementById("updated"),
    button: document.getElementById("pause"),
    notice: document.getElementById("notice"),
    paused: false,
    stale: false,
    at: null,
    run: null,
  };

  function showLive() {
    if (!live.box) return;
    live.box.classList.toggle("paused", live.paused);
    live.box.classList.toggle("stale", live.stale);
    const state = live.paused ? "Paused" : live.stale ? "Not updating" : "Live";
    live.text.textContent = state + (live.at ? " · updated " + fmtClock.format(live.at) : "");
    live.button.textContent = live.paused ? "Resume" : "Pause";
  }

  if (live.button) {
    live.button.addEventListener("click", () => {
      live.paused = !live.paused;
      showLive();
      if (!live.paused && live.run) live.run();
    });
  }

  function succeeded() {
    live.at = new Date();
    live.stale = false;
    if (live.notice) live.notice.hidden = true;
    view.classList.remove("loading");
    showLive();
  }

  // failed shows an error. Data already on screen stays there, with a bar
  // above it (P1); only a page that has nothing yet shows the error alone.
  function failed(err) {
    view.classList.remove("loading");
    if (!drawn || !live.notice) {
      last = ""; // the next answer must replace the message
      view.replaceChildren(banner("error", "Could not load the data.", err.message));
      return;
    }
    live.stale = true;
    refill(live.notice, banner("warning", "Could not update.", `${err.message}. ` +
      (live.at ? `The data below is from ${fmtClock.format(live.at)}. ` : "") +
      `Trying again every ${poll / 1000} seconds.`));
    live.notice.hidden = false;
    showLive();
  }

  // every runs load now and then every few seconds, unless paused. A run
  // asked for while one is under way follows it, so a change the user
  // makes is never lost.
  function every(load) {
    let busy = false, again = false;
    const run = async () => {
      if (busy) { again = true; return; }
      busy = true;
      do {
        again = false;
        try {
          await load();
          succeeded();
        } catch (err) {
          if (err.message !== "login required") failed(err);
        }
      } while (again);
      busy = false;
    };
    live.run = run;
    run();
    setInterval(() => { if (!live.paused) run(); }, poll);
    return run;
  }

  // ---- The period (P5) ----

  const ranges = ["1h", "24h", "7d", "all"];

  // period is the chosen time range: from the address, else the last
  // choice in this browser, else 24 hours. Its control is Carbon's content
  // switcher in the page's head; with none, no item is selected (a period
  // of the alerts list chosen on a chart).
  const period = {
    value: (() => {
      const v = new URLSearchParams(location.search).get("range") || stored("localStorage", "ids.range");
      return ranges.includes(v) ? v : "24h";
    })(),
    group: document.getElementById("period"),
    show(none) {
      if (this.group) this.group.value = none ? "" : this.value;
    },
    onChange(fn) {
      if (!this.group) return;
      this.show();
      segmented(this.group, this.value, (v) => {
        if (!ranges.includes(v)) return;
        this.value = v;
        store("localStorage", "ids.range", v);
        fn(v);
      });
    },
  };

  // segmented wires a content switcher: one choice of a few.
  function segmented(group, value, pick) {
    group.value = value;
    group.addEventListener("cds-content-switcher-selected", (e) => pick(e.detail.item.value));
  }

  // inputText says where a run's requests came from: live copies, request
  // files, or request files replayed on their own clock (ids-offline
  // -replay), whose records carry the requests' times.
  function inputText(input) {
    if (input && input.kind === "live") return `live: copies from a proxy over ${input.socket || "a Unix socket"} (ids-live)`;
    if (input && input.kind === "replay") return `a replay of request files, done ${fmtTime(input.replayed)}: the records carry the requests' own times, not the time of the analysis (ids-offline -replay)`;
    return "request files (ids-offline)";
  }

  // ---- Small parts ----

  function badge(rec, incomplete = true) {
    return el("span", { class: "badges" },
      rec.alert ? el("span", { class: "badge alert", title: alertBy(rec.alert_by) || null }, "Alert") : el("span", { class: "badge" }, "Below threshold"),
      incomplete && rec.incomplete ? el("span", { class: "badge incomplete" }, "Incomplete") : null);
  }

  // alertBy says what made a record an alert (F6): "by the rules and the
  // profile". It is empty for a run without applications.
  function alertBy(by) {
    const names = { rules: "the rules", "response rules": "the response rules", profile: "the profile", ml: "the ML layer" };
    return by && by.length ? "Alert by " + by.map((b) => names[b] || b).join(" and ") : "";
  }

  // profileBadge says that the profile found something (F9); its tooltip
  // names the kinds of finding.
  function profileBadge(kinds) {
    return kinds && kinds.length ? el("span", { class: "badge profile", title: "Profile findings: " + kinds.join(", ") }, "Profile") : null;
  }

  // responseBadge says that a response rule found something in the
  // record's response (B7 of docs/engine/development-plan-response-rules.md);
  // its tooltip gives the outbound score.
  function responseBadge(r) {
    return r.response ? el("span", { class: "badge response", title: `A response rule found something; the response's score is ${nf.format(r.outbound || 0)}` }, "Response") : null;
  }

  // ---- The ML layer (ML11 of docs/ml/development-plan-ml-layer.md) ----

  // mlNum writes an ML score or threshold to 2 decimals: the bins of the
  // histograms are 0.25 wide, so more says nothing more.
  const mlNum = (v) => (typeof v === "number" ? v.toFixed(2) : "–");
  const mlModes = {
    off: "off: the model does not run",
    monitor: "monitor: its findings are recorded, not alerts",
    alert: "alert: its finding makes the request an alert",
  };
  const mlRuleNames = { path: "sensitive path", deser: "serialized object" };

  // fieldText names a field of the request as the ML layer splits it:
  // "query id", "path".
  function fieldText(f) {
    if (!f) return "";
    return (f.name ? `${f.location} ${f.name}` : f.location) + (f.base64 ? " (its base64 text)" : "");
  }

  // mlHitText says what a side rule found.
  function mlHitText(h) {
    const what = mlRuleNames[h.rule] || h.rule;
    const detail = [h.name, h.format, h.check, h.decoding ? "after " + h.decoding : ""].filter(Boolean).join(", ");
    return `${what}${detail ? " (" + detail + ")" : ""}${h.field ? " in " + fieldText(h.field) : ""}`;
  }

  // foundByBadges names what found a record in the list: the rules, the
  // profile, the ML layer with its score.
  function foundByBadges(r) {
    const by = r.found_by || [];
    const rules = by.includes("rules") || by.includes("response rules");
    return el("span", { class: "badges" },
      rules ? el("span", { class: "badge found" }, "Rules") : null,
      by.includes("profile") ? el("span", { class: "badge found" }, "Profile") : null,
      by.includes("ml") ? el("span", { class: "badge ml", title: r.ml_score !== undefined ? "The ML layer's score: " + mlNum(r.ml_score) : null }, "ML") : null,
      !rules && !by.includes("ml") && !by.includes("profile") ? el("span", { class: "muted" }, "–") : null);
  }

  // markedExcerpt puts a field's excerpt in as text, with the places of
  // its strongest pieces marked. The excerpt is the request's own text:
  // attacker-controlled, so only ever a text node.
  function markedExcerpt(excerpt, grams) {
    const marked = new Array(excerpt.length).fill(false);
    for (const [text, share] of grams || []) {
      if (!text || !(share > 0)) continue;
      for (let i = excerpt.indexOf(text); i >= 0; i = excerpt.indexOf(text, i + 1)) {
        for (let j = i; j < i + text.length; j++) marked[j] = true;
      }
    }
    const parts = [];
    let start = 0;
    for (let i = 1; i <= excerpt.length; i++) {
      if (i === excerpt.length || marked[i] !== marked[start]) {
        const piece = excerpt.slice(start, i);
        parts.push(marked[start] ? el("mark", {}, piece) : piece);
        start = i;
      }
    }
    return parts;
  }

  // mlCard is the ML layer's part of a request: the score against the
  // threshold, the field it came from, the excerpt with its strongest
  // pieces marked, the side rules' hits and the try model's result.
  function mlCard(m, opts = {}) {
    if (!m) return null;
    const hits = m.rules || [];
    const scored = typeof m.score === "number";
    const t = m.try;
    const grams = (m.grams || []).filter(([, share]) => share > 0);
    return card(opts.title || "ML layer", kv([
      ["Model", m.model],
      ["Mode", opts.noMode ? "" : mlModes[m.mode] || m.mode],
      ["Score", scored ? [el("strong", {}, mlNum(m.score)), " ", el("span", { class: "muted" }, m.score > m.threshold ? `over the threshold ${mlNum(m.threshold)}` : `below the threshold ${mlNum(m.threshold)}`)]
        : "no field was scored"],
      ["Field", scored ? fieldText(m.field) : ""],
      ["Side rules", hits.length ? el("ul", { class: "plain" }, hits.map((h) => el("li", {}, mlHitText(h)))) : ""],
      ["Skipped", (m.skipped || []).length ? m.skipped.map(fieldText).join(", ") + " (the application's ML exceptions)" : ""],
      ["Inspected", m.inspected === "complete" || !m.inspected ? "" : "partly: " + m.reason],
      ["Try model", t ? `${t.model}: ${typeof t.score === "number" ? mlNum(t.score) + (t.exceeded ? " over its threshold " : " below its threshold ") + mlNum(t.threshold) : "no field scored"}${(t.rules || []).length ? ", " + t.rules.map(mlHitText).join("; ") : ""}. It never makes an alert.` : ""]]),
    m.masked ? el("p", { class: "muted" }, "The field holds a secret (a password, a token, a cookie), so its text and pieces are masked in the record.")
      : m.excerpt ? [
        el("p", { class: "muted" }, "The field's text as the model read it (decoded, in lower case), around the pieces that raised the score most, marked:"),
        el("pre", { class: "block ml-excerpt" }, markedExcerpt(m.excerpt, grams)),
        grams.length ? el("p", { class: "muted" }, "What the strongest pieces add to the score: ", grams.slice(0, 8).map(([text, share], i) => [i ? ", " : "", el("code", {}, JSON.stringify(text)), " +" + mlNum(share)])) : null]
        : scored && opts.valuesHidden ? el("p", { class: "muted" }, opts.valuesHidden) : null);
  }

  // Verdicts of marks (G1): their names and a badge for each.
  const verdictNames = {
    not_reviewed: "Not reviewed", real_attack: "Real attack", expected: "Expected",
    false_positive: "False positive", undetermined: "Undetermined",
  };
  const verdictHelp = {
    not_reviewed: "nobody has marked it yet",
    real_attack: "a real attack",
    expected: "real, but allowed: for example your own scanner or a penetration test",
    false_positive: "the rule was wrong about this request",
    undetermined: "looked at, but it can't be told",
  };
  const verdictOrder = ["not_reviewed", "real_attack", "expected", "false_positive", "undetermined"];
  function verdictBadge(v) {
    v = v || "not_reviewed";
    return el("span", { class: "badge verdict " + v.replace("_", "-"), title: verdictHelp[v] || null }, verdictNames[v] || v);
  }
  // assistantMark is the assistant's mark that no person has confirmed or
  // replaced (MA4): shown beside the person's verdict, never as one.
  function assistantMark(v) {
    return v ? el("span", { class: "assistant-mark", title: "Marked with an access token, by the assistant. No person has confirmed it, so it doesn't count as a review." },
      "Assistant: " + (verdictNames[v] || v).toLowerCase()) : null;
  }
  // analyst is true when the user may mark alerts and use the test tab (G3).
  const analyst = ["analyst", "admin"].includes(body.dataset.role);

  // appName is how an application is named on the pages.
  const appName = (name) => (name === "none" ? "No application" : name);

  function severity(s) {
    const kind = { CRITICAL: "critical", ERROR: "error", WARNING: "warning", NOTICE: "notice" }[String(s || "").toUpperCase()] || "none";
    return el("span", { class: "sev " + kind }, s || "no severity");
  }

  // chips lists short values. With max, it keeps to one line of at most max
  // chips: fitChips folds the ones that don't fit into a "+N" chip whose
  // tooltip names them.
  function chips(list, href, max) {
    list = (list || []).map(String);
    const one = max !== undefined;
    return el("span", { class: "chips" + (one ? " one" : ""), "data-max": one ? max : null },
      list.map((x) => {
        const title = one ? x : null; // the only chip left may still be cut short
        return href ? el("a", { class: "chip", href: href(x), title }, x) : el("span", { class: "chip", title }, x);
      }),
      one && list.length > 1 ? el("span", { class: "chip more", hidden: true }) : null);
  }

  // fitChips shows each one-line chip list in root with whole chips only
  // (P23): from the end, chips that don't fit their cell go into "+N".
  function fitChips(root) {
    for (const box of root.querySelectorAll(".chips.one")) {
      const items = [...box.children].filter((c) => !c.classList.contains("more"));
      const more = box.querySelector(".chip.more");
      let shown = Math.min(items.length, Number(box.dataset.max) || items.length);
      const show = () => {
        items.forEach((c, i) => { c.hidden = i >= shown; });
        if (!more) return;
        const rest = items.slice(shown).map((c) => c.textContent);
        more.hidden = rest.length === 0;
        more.textContent = `+${rest.length}`;
        more.title = rest.join(", ");
      };
      box.classList.add("measure"); // whole widths: no chip shrinks
      show();
      while (shown > 1 && box.scrollWidth > box.clientWidth + 1) {
        shown--;
        show();
      }
      box.classList.remove("measure");
    }
  }

  let fitting = null;
  window.addEventListener("resize", () => {
    clearTimeout(fitting);
    fitting = setTimeout(() => { if (view) fitChips(view); }, 150);
  });

  function card(title, ...content) {
    return el("section", { class: "card" }, title ? el("h2", {}, title) : null, ...content);
  }

  // headedCard is a card with an action at the right of its title, such
  // as viewAll.
  function headedCard(title, action, ...content) {
    return el("section", { class: "card" }, el("div", { class: "card-head" }, el("h2", {}, title), action), ...content);
  }

  function kv(pairs) {
    const dl = el("dl", { class: "kv" });
    for (const [k, v] of pairs) {
      if (v === undefined || v === null || v === "") continue;
      dl.append(el("dt", {}, k), el("dd", {}, v));
    }
    return dl;
  }

  // copyButton copies text to the clipboard (the page is HTTPS): Carbon's
  // copy icon, with what happened in its label for a moment.
  function copyButton(text, what) {
    const label = el("span", {}, "Copy");
    return el("button", {
      type: "button", class: "copy", title: "Copy " + what, "aria-label": "Copy " + what,
      onclick: async () => {
        try {
          await navigator.clipboard.writeText(text);
          label.textContent = "Copied";
        } catch (err) {
          label.textContent = "Not copied";
        }
        setTimeout(() => { label.textContent = "Copy"; }, 1500);
      },
    }, icon("copy"), label);
  }

  // ---- Overview ----

  // tile is a number with a label and notes below it, one line each.
  function tile(label, value, notes, hero) {
    return el("div", { class: "card tile" + (hero ? " hero" : "") },
      el("div", { class: "label" }, label),
      el("div", { class: "value" }, nf.format(value)),
      [].concat(notes).filter(Boolean).map((n) => el("div", { class: "note" }, n)));
  }

  // banner is Carbon's inline notification, low contrast: a status icon,
  // a title and a sentence. kind is "error", "warning", "success" or
  // "info". The title goes into its slot, not the title attribute, which
  // the browser would show as a tooltip.
  function banner(kind, title, text) {
    // Messages from the server start in lower case; here they follow a
    // title, as a sentence of their own.
    if (typeof text === "string" && text) text = text[0].toUpperCase() + text.slice(1);
    return el("cds-inline-notification", { kind, "low-contrast": true, "hide-close-button": true, role: kind === "error" ? "alert" : "status" },
      el("span", { slot: "title" }, title), text ? el("span", { slot: "subtitle" }, text) : null);
  }

  // The sources and reasons of a gap (docs/records/records-format.md, section 5.1).
  const gapSources = { copier: "the proxy's copier", ids: "ids-live" };
  const gapReasons = {
    "queue full": "queue full",
    "not connected": "ids-live not reachable",
    "refused by the IDS": "too large for ids-live",
    "IDS stopped": "ids-live stopped before analysing",
  };
  const gapReason = (g) => `${gapReasons[g.reason] || g.reason} (${gapSources[g.source] || g.source})`;

  // liveBanners say when the live input is not working (stage 6): ids-live
  // has written nothing for over two minutes (the user's option A, 18
  // November 2026), or no proxy is connected to it.
  function liveBanners(live) {
    if (!live) return null;
    if (live.stale) {
      const since = live.last_counts || live.start;
      return banner("error", `ids-live has written nothing since ${fmtTime(since)} (${ago(since)}).`,
        "No requests are being analysed: ids-live has stopped, crashed or hangs. It writes counts every minute while it runs.");
    }
    if (live.copiers === 0) {
      return banner("warning", "No copier connected.",
        `In the last minute no proxy was connected to ids-live${live.socket ? " on " + live.socket : ""}, so no copies arrive. Check that Caddy runs with ids_copy.`);
    }
    return null;
  }

  // gapsCard lists what the live input could not analyse (T7, T8).
  function gapsCard(o) {
    return el("section", { class: "card" },
      el("div", { class: "card-head" }, el("h2", {}, "Not analysed"),
        el("span", { class: "muted" }, o.gap_count === 0 ? "" : o.gap_count > o.gaps.length
          ? `the newest ${o.gaps.length} of ${nf.format(o.gap_count)} gaps` : `${o.gap_count} ${o.gap_count === 1 ? "gap" : "gaps"}`)),
      o.gaps.length ? [
        el("ul", { class: "plain" }, o.not_analysed_by.map((m) => el("li", {}, el("strong", {}, nf.format(m.missed)), " ", gapReason(m)))),
        el("div", { class: "table-wrap" }, el("table", {},
          el("thead", {}, el("tr", {}, el("th", {}, "Time span"), el("th", { class: "num" }, "Missed"), el("th", {}, "Reason"))),
          el("tbody", {}, o.gaps.map((g) => el("tr", {},
            el("td", { class: "nowrap" }, g.from === g.to ? fmtTime(g.from) : fmtSpan(g.from, g.to)),
            el("td", { class: "num" }, nf.format(g.missed)),
            el("td", {}, gapReason(g)))))))]
        : el("p", { class: "muted" }, "Every request that reached the proxy in this period was analysed."));
  }

  // unknownAppsCard lists the application names the proxy gave that the
  // configuration does not have (T6).
  function unknownAppsCard(o) {
    return el("section", { class: "card" },
      el("div", { class: "card-head" }, el("h2", {}, "Unknown application names")),
      el("p", { class: "muted" }, "The proxy named these applications, but the configuration has none of these names, so their requests ran as no application: the rules only, without a profile."),
      el("ul", { class: "plain" }, o.unknown_applications.map((i) => el("li", {}, el("code", {}, i.key), " · ", nf.format(i.count), i.count === 1 ? " request" : " requests"))));
  }

  // columns draws records over time: alerts at the bottom, the other
  // records above them, with a tooltip per column and a table twin. A bar
  // whose period has not ended is drawn lighter (P13). The chart is one tab
  // stop: the arrow keys move between bars (P16), and a click or Enter
  // lists the records of a bar (P19).
  // With analysed false the chart leaves out the requests analysed, which
  // the IDS counts for all of its requests only (an application's or a
  // rule's chart).
  function columns(o, pick, analysed = true) {
    const series = o.series, n = series.length, width = o.bucket_seconds * 1000;
    const end = toDate(o.range.to);
    const ends = (b) => new Date(toDate(b.start).getTime() + width);
    const partial = (b) => end !== null && ends(b) > end;

    const wrap = el("div", {
      class: "chart", tabindex: 0, role: "group",
      "aria-label": "Records over time. The arrow keys move between bars; Enter lists the records of a bar.",
    });
    const W = Math.max(300, Math.round(view.clientWidth - 34)), H = 200, top = 8, left = 40, bottom = 24;
    const plotW = W - left - 8, plotH = H - top - bottom;
    const maxV = Math.max(1, ...series.map((b) => b.records));
    const step = niceStep(maxV);
    const yMax = Math.ceil(maxV / step) * step;
    const y = (v) => top + plotH - (v / yMax) * plotH;
    const band = plotW / n;
    const barW = Math.max(2, Math.min(24, band - 2));

    const chart = svg("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "Records and alerts over time" });
    for (let v = 0; v <= yMax; v += step) {
      chart.append(svg("line", { class: v === 0 ? "baseline" : "gridline", x1: left, x2: W - 8, y1: y(v), y2: y(v) }));
      const t = svg("text", { class: "tick", x: left - 6, y: y(v) + 4, "text-anchor": "end" });
      t.textContent = compact(v);
      chart.append(t);
    }
    const tip = el("div", { class: "tooltip", hidden: true, "aria-live": "polite" });
    const hits = [];
    let active = -1;

    const show = (i) => {
      const b = series[i], others = b.records - b.alerts;
      if (active >= 0) hits[active].classList.remove("active");
      active = i;
      hits[i].classList.add("active");
      refill(tip,
        el("div", { class: "when" }, fmtSpan(b.start, ends(b)), partial(b) ? " (so far)" : ""),
        el("div", { class: "line" }, el("span", { class: "key alerts" }), el("strong", {}, nf.format(b.alerts)), "alerts"),
        el("div", { class: "line" }, el("span", { class: "key others" }), el("strong", {}, nf.format(others)), "other records"),
        analysed ? el("div", { class: "line" }, el("span", { class: "key" }), el("strong", {}, nf.format(b.analysed)), "requests analysed") : null,
        b.records > 0 ? el("div", { class: "hint" }, "Click to list these records") : null);
      tip.hidden = false;
      const box = wrap.getBoundingClientRect();
      const px = ((left + (i + 0.5) * band) / W) * box.width;
      tip.style.left = Math.min(Math.max(0, px - 100), box.width - tip.offsetWidth) + "px";
      tip.style.top = "0px";
    };
    const hide = () => {
      tip.hidden = true;
      if (active >= 0) hits[active].classList.remove("active");
    };

    series.forEach((b, i) => {
      const x = left + i * band + (band - barW) / 2;
      const others = b.records - b.alerts;
      const part = partial(b) ? " partial" : "";
      if (b.alerts > 0) chart.append(svg("path", { class: "alerts" + part, d: barPath(x, y(b.alerts), barW, y(0) - y(b.alerts), others === 0) }));
      if (others > 0) {
        const gap = b.alerts > 0 ? 2 : 0; // a 2px surface gap between the two parts
        const h = y(b.alerts) - y(b.records) - gap;
        if (h > 0) chart.append(svg("path", { class: "others" + part, d: barPath(x, y(b.records), barW, h, true) }));
      }
      const hit = svg("rect", { class: "hit" + (b.records > 0 ? " has" : ""), x: left + i * band, y: top, width: band, height: plotH });
      hit.addEventListener("pointerenter", () => show(i));
      hit.addEventListener("pointerleave", hide);
      hit.addEventListener("click", () => { if (b.records > 0) pick(b.start, ends(b)); });
      hits.push(hit);
      chart.append(hit);
    });
    wrap.addEventListener("keydown", (e) => {
      const moves = { ArrowLeft: -1, ArrowRight: 1 };
      if (e.key in moves || e.key === "Home" || e.key === "End") {
        e.preventDefault();
        const from = active < 0 ? n - 1 : active;
        show(e.key === "Home" ? 0 : e.key === "End" ? n - 1 : Math.min(n - 1, Math.max(0, from + (active < 0 ? 0 : moves[e.key]))));
      } else if (e.key === "Enter" && active >= 0 && series[active].records > 0) {
        pick(series[active].start, ends(series[active]));
      } else if (e.key === "Escape") {
        hide();
      }
    });
    wrap.addEventListener("blur", hide);

    // Time labels at least 110 px apart, on round times of the browser's
    // zone (P15): every 10 minutes, 3 hours, at midnight… Each sits where
    // its moment falls, which may be inside a bar (UTC bars of 6 hours).
    // The day is written at the first label and where it changes; a label
    // at midnight is the day alone.
    const steps = [60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400, 172800, 604800, 2592000];
    const stepMs = 1000 * (steps.find((s) => s >= o.bucket_seconds && (s / o.bucket_seconds) * band >= 110) || o.bucket_seconds * Math.ceil(110 / band));
    const t0 = toDate(series[0].start).getTime();
    const offset = (ms) => new Date(ms).getTimezoneOffset() * 60000; // UTC minus local
    let prevDay = "";
    for (let local = Math.ceil((t0 - offset(t0)) / stepMs) * stepMs; ; local += stepMs) {
      const ms = local + offset(local);
      if (ms >= t0 + n * width) break;
      const d = new Date(ms), dayText = day(d);
      const midnight = d.getHours() === 0 && d.getMinutes() === 0;
      const text = midnight && stepMs >= 86400000 ? dayText : dayText !== prevDay ? `${dayText}, ${fmtHM.format(d)}` : fmtHM.format(d);
      prevDay = dayText;
      const x = left + ((ms - t0) / width) * band;
      let anchor = "middle";
      if (x - 40 < left) anchor = "start";
      else if (x + 40 > W - 8) anchor = "end";
      const t = svg("text", { class: "tick", x, y: H - 6, "text-anchor": anchor });
      t.textContent = text;
      chart.append(t);
    }
    wrap.append(chart, tip);

    const rows = series.filter((b) => b.records > 0 || (analysed && b.analysed > 0));
    const table = el("details", { class: "table-view", "data-key": "table" }, el("summary", {}, "Show as a table"),
      el("div", { class: "table-wrap" }, el("table", {},
        el("thead", {}, el("tr", {}, el("th", {}, "Period"), analysed ? el("th", { class: "num" }, "Analysed") : null, el("th", { class: "num" }, "Records"), el("th", { class: "num" }, "Alerts"))),
        el("tbody", {}, rows.length ? rows.map((b) => el("tr", {},
          el("td", {}, fmtSpan(b.start, ends(b)), partial(b) ? " (so far)" : ""),
          analysed ? el("td", { class: "num" }, nf.format(b.analysed)) : null, el("td", { class: "num" }, nf.format(b.records)), el("td", { class: "num" }, nf.format(b.alerts))))
          : el("tr", {}, el("td", { colspan: analysed ? 4 : 3, class: "muted" }, "Nothing in this period."))))));
    return [wrap, table];
  }

  // barPath is a column with 4px rounded corners at its top end only.
  function barPath(x, yTop, w, h, roundTop) {
    const r = roundTop ? Math.min(4, w / 2, h) : 0;
    return `M${x},${yTop + h}V${yTop + r}Q${x},${yTop} ${x + r},${yTop}H${x + w - r}Q${x + w},${yTop} ${x + w},${yTop + r}V${yTop + h}Z`;
  }

  function niceStep(max) {
    const raw = max / 4;
    const p = Math.pow(10, Math.floor(Math.log10(raw)));
    for (const m of [1, 2, 5, 10]) if (raw <= m * p) return Math.max(1, m * p);
    return Math.max(1, 10 * p);
  }

  function compact(v) {
    if (v >= 1e6) return (v / 1e6).toFixed(v % 1e6 ? 1 : 0) + "M";
    if (v >= 1e3) return (v / 1e3).toFixed(v % 1e3 ? 1 : 0) + "K";
    return String(v);
  }

  function toplist(items, label, href) {
    if (!items.length) return el("p", { class: "empty" }, "Nothing in this period.");
    const maxV = Math.max(...items.map((i) => i.count));
    return el("ol", { class: "toplist" }, items.map((it) => {
      const bar = el("div", { class: "bar" });
      bar.style.width = (100 * it.count / maxV).toFixed(1) + "%";
      const content = [el("div", { class: "row" }, el("span", { class: "name" }, label(it)),
        el("span", { class: "end" }, el("span", { class: "count" }, nf.format(it.count)), href ? el("span", { class: "go" }, icon("chevron--right")) : null)),
      el("div", { class: "track" }, bar)];
      return el("li", {}, href ? el("a", { href: href(it) }, content) : content);
    }));
  }

  // listTable is a table of records, one line each, that opens a record
  // on a click. Its rows are kept for the detail page's back link and
  // steps (P26).
  function listTable(rows, opts) {
    // Fixed column widths (app.css, table.list): a long request or many
    // chips is cut short in its cell instead of pushing the last column
    // out of the card.
    const cols = [];
    if (opts.pick) cols.push(["", "", "pick"]);
    cols.push(["Time", "", "time"], ["Score", "num", "score"]);
    if (opts.status) cols.push(["Status", "", "status"]);
    if (opts.verdict) cols.push(["Review", "", "review"]);
    if (opts.found) cols.push(["Found by", "", "found"]);
    cols.push(["Client", "", "client"]);
    if (opts.apps) cols.push(["Application", "", "app"]);
    // With both Status and Review, the attack groups give their room to
    // the request; the rules still name what matched.
    const groupsCol = !(opts.status && opts.verdict);
    cols.push(["Request", "", "request"]);
    if (groupsCol) cols.push(["Attack groups", "", "groups"]);
    if (opts.rules) cols.push(["Rules", "", "rules"]);
    cols.push(["", "go", "go"]);
    const remember = () => store("sessionStorage", "ids.list", JSON.stringify({ url: location.pathname + location.search, ids: rows.map((r) => r.id) }));
    // opts.pick is the set of chosen record IDs, with opts.onPick called
    // when it changes; the head's box chooses the whole page.
    const pageBox = opts.pick ? el("input", {
      type: "checkbox", "aria-label": "Choose every record of this page",
      onchange: (e) => { for (const r of rows) { if (e.target.checked) opts.pick.add(r.id); else opts.pick.delete(r.id); } opts.onPick(); },
    }) : null;
    if (pageBox) pageBox.checked = rows.length > 0 && rows.every((r) => opts.pick.has(r.id));
    return el("div", { class: "table-wrap" }, el("table", { class: "wide rows list" + (opts.status && opts.apps ? " many" : "") + (opts.verdict ? " reviewed" : "") + (opts.pick ? " picking" : "") + (opts.found ? " found" : "") },
      el("colgroup", {}, cols.map(([, , c]) => el("col", { class: c }))),
      el("thead", {}, el("tr", {}, cols.map(([h, c]) => c === "go" ? goHead() : el("th", { class: c }, c === "pick" ? pageBox : h)))),
      el("tbody", {}, rows.map((r) => {
        const link = "/alerts/" + encodeURIComponent(r.id);
        const target = `${r.method} ${r.host || ""}${r.path}`;
        // With the Application column, the application stands for the
        // host, and the cell keeps its room for the path.
        const host = opts.apps && r.application && r.application !== "none" ? "" : r.host || "";
        return linkedRow(link, remember,
          opts.pick ? el("td", { class: "pick" }, el("input", {
            type: "checkbox", checked: opts.pick.has(r.id), "aria-label": "Choose the record of " + fmtTime(r.time),
            onchange: (e) => { if (e.target.checked) opts.pick.add(r.id); else opts.pick.delete(r.id); opts.onPick(); },
          })) : null,
          el("td", {}, el("a", { class: "row-link", href: link, onclick: remember }, fmtTime(r.time))),
          el("td", { class: "num" }, r.incomplete ? el("span", { class: "badge incomplete", title: "The analysis could not inspect every part" }, "Incomplete") : null,
            profileBadge(r.profile_kinds), responseBadge(r), " ", nf.format(r.score)),
          opts.status ? el("td", {}, badge(r, false)) : null,
          opts.verdict ? el("td", {}, verdictBadge(r.verdict), assistantMark(r.assistant_verdict)) : null,
          opts.found ? el("td", {}, foundByBadges(r)) : null,
          el("td", { class: "mono", title: r.ip || null }, r.ip || "–"),
          opts.apps ? el("td", { title: appName(r.application || "none") }, appName(r.application || "none")) : null,
          el("td", {}, el("span", { class: "clip", title: target + (r.user_agent ? "\nUser-Agent: " + r.user_agent : "") },
            el("span", { class: "mono" }, r.method + " "), host + r.path)),
          groupsCol ? el("td", {}, chips(r.groups, null, 3)) : null,
          opts.rules ? el("td", {}, chips(r.rules.filter((id) => !scoring(id)), opts.rules, 3),
            r.tried && r.tried.length ? el("div", { class: "tried-chips", title: "Rules tried out: they found something here and added nothing to the score." }, chips(r.tried, opts.rules, 2)) : null) : null);
      }))));
  }

  // appFilter wires the application filter of a page's filter bar (W1):
  // "All applications" by default, kept in the page's address. Its choices
  // come with the answers; it shows once there are applications. pick is
  // called with the new choice.
  function appFilter(form, chosen, pick) {
    const select = form && form.elements.app;
    let choices = null;
    if (select) {
      select.addEventListener("change", () => pick(select.value));
      form.addEventListener("submit", (e) => e.preventDefault());
    }
    return (names) => {
      if (!select || names.join("\n") === choices) return;
      choices = names.join("\n");
      const value = select.value || chosen;
      refill(select, el("option", { value: "" }, "All applications"), names.map((n) => el("option", { value: n }, appName(n))));
      if (value && !names.includes(value)) select.append(el("option", { value }, appName(value)));
      select.value = value;
      form.hidden = names.length === 0 && !value;
    };
  }

  // appLink is the address of an application's page, or of its tab.
  const appLink = (name, tab) => "/applications/" + encodeURIComponent(name) + (tab ? "/" + tab : "");

  // modeText says what an application's mode means (F6).
  const modeText = (mode) => (mode === "alert" ? "alert: a profile finding makes the request an alert" : "monitor: profile findings are recorded, not alerts");

  // overviewPage is the overview of every request, or of one application
  // chosen in its filter bar (W1). On an application's page it is the
  // Summary tab, with the application fixed and its settings first (W3).
  function overviewPage() {
    const fixed = body.dataset.app || "";
    const form = fixed ? null : document.getElementById("filters");
    let app = fixed || new URLSearchParams(location.search).get("app") || "";
    const address = () => (fixed ? location.pathname : "/") + "?" + query({ range: period.value, app: fixed ? "" : app });
    const showApps = appFilter(form, app, (v) => {
      app = v;
      history.replaceState(null, "", address());
      view.classList.add("loading");
      run();
    });
    const load = async () => {
      const range = period.value;
      const url = "/api/overview?" + query({ range, app });
      const calls = [api(url), api("/api/alerts?" + query({ range, kind: "alerts", app }))];
      if (fixed) calls.push(api("/api/applications/" + encodeURIComponent(fixed) + "?" + query({ range })));
      const [o, latest, info] = await Promise.all(calls);
      showApps(latest.applications);
      const newest = latest.rows.slice(0, 8);
      if (same(url, { o, newest, info })) return;
      const alertsLink = (extra) => "/alerts?" + query({ range, app, ...extra });
      const nothing = o.recorded === 0 && o.analysed === 0;
      const share = (v) => (o.analysed > 0 ? pf.format(v / o.analysed) + " of requests analysed" : "");
      const pick = (from, to) => {
        const start = toDate(o.range.from);
        if (start && start > toDate(from)) from = start; // the first bar starts before the period
        location.assign("/alerts?" + query({ kind: "all", app, from: toDate(from).toISOString(), to: to.toISOString() }));
      };
      const ruleName = (i) => [el("strong", {}, i.key), " ", i.msg || i.label, i.msg ? el("span", { class: "muted" }, " · " + i.label) : null];
      const ruleHref = (i) => "/rules/" + encodeURIComponent(i.key) + "?" + query({ range });
      // The live input's parts show when the newest run is live, or when
      // the period has gaps from an earlier one; they are not kept per
      // application.
      const liveInput = !app && (o.live || o.not_analysed > 0);
      const missedNote = o.not_analysed_by.slice(0, 2).map((m) => `${nf.format(m.missed)} ${gapReasons[m.reason] || m.reason}`).join(" · ");
      const reviewed = o.alerts ? [`${nf.format(o.not_reviewed)} not reviewed`,
        o.by_assistant ? el("a", { href: "/alerts?" + query({ range, app, review: "by_assistant" }) }, ` · ${nf.format(o.by_assistant)} marked by the assistant`) : null] : "";
      const tiles = app ? [
        tile("Alerts", o.alerts, [o.last_alert ? "last alert " + ago(o.last_alert) : "", reviewed], true),
        tile("Records", o.recorded, "a finding or an incomplete analysis"),
        tile("Marked false positive", o.false_positives, "records of this period"),
        tile("Incomplete analyses", o.incomplete, "parts that could not be inspected")] : [
        tile("Alerts", o.alerts, o.analysed > 0 || o.last_alert ? [share(o.alerts), o.last_alert ? "last alert " + ago(o.last_alert) : "", reviewed] : "score reached the threshold", true),
        tile("Records", o.recorded, "a finding or an incomplete analysis"),
        tile("Requests analysed", o.analysed, o.profiled ? ["from the counts of the IDS", `${nf.format(o.no_profile)} of no application: the rules only, no profile`] : "from the counts of the IDS"),
        liveInput ? tile("Not analysed", o.not_analysed, o.not_analysed > 0 ? missedNote : "nothing was dropped") : null,
        tile("Incomplete analyses", o.incomplete, share(o.incomplete) || "parts that could not be inspected")];
      replace(el("div", { class: "stack" },
        liveBanners(o.live),
        info ? appSettingsCard(info) : null,
        el("div", { class: "tiles" }, tiles),
        card("Records over time",
          el("div", { class: "legend" },
            el("span", { class: "key" }, el("span", { class: "swatch alerts" }), "Alerts"),
            el("span", { class: "key" }, el("span", { class: "swatch others" }), "Records below the threshold"),
            el("span", { class: "key" }, el("span", { class: "swatch partial" }), "Period not over yet")),
          app && !fixed ? el("p", { class: "muted" }, `The records of ${app === "none" ? "requests of no application" : "the application " + app}. The IDS counts the requests it analysed for all applications together, so they are not shown here.`) : null,
          nothing ? el("p", { class: "empty" }, app ? "No records of this application in this period." : "No records in this period. Run the IDS with records, or choose a longer period.") : columns(o, pick, !app)),
        o.ml ? overviewMLCard(o.ml, alertsLink, range) : null,
        headedCard("Latest alerts", latest.total ? viewAll(alertsLink({}), "View all alerts") : null,
          newest.length ? listTable(newest, { apps: !app && latest.applications.length > 1, verdict: true, found: !!(o.ml || latest.ml) }) : el("p", { class: "empty" }, "No alerts in this period.")),
        liveInput || o.unknown_applications.length ? el("div", { class: "grid-2" },
          liveInput ? gapsCard(o) : null,
          o.unknown_applications.length ? unknownAppsCard(o) : null) : null,
        el("div", { class: "grid-2x2" },
          card("Rules that fired most", toplist(o.top_rules, ruleName, ruleHref)),
          card("Attack groups", toplist(o.top_groups, (i) => i.key, (i) => alertsLink({ kind: "all", group: i.key }))),
          card("Where in the request", toplist(o.top_locations, (i) => i.key, (i) => alertsLink({ kind: "all", location: i.key }))),
          card("Client IP addresses", toplist(o.top_ips, (i) => i.key, (i) => alertsLink({ kind: "all", ip: i.key })))),
        info ? card("Paths with the most records", toplist(info.top_paths, (i) => el("span", { class: "mono" }, i.key))) : null));
    };
    const run = every(load);
    period.onChange(() => {
      history.replaceState(null, "", address());
      view.classList.add("loading");
      run();
    });
  }

  // overviewMLCard is the Overview's part on the ML layer (ML11): what
  // it found in the period, and for each application in monitor mode the
  // alerts it would have made.
  function overviewMLCard(m, alertsLink, range) {
    const head = m.model ? `The model ${m.model} scores every request.` : "The newest run has no ML layer; these are the records of earlier runs that had one.";
    return headedCard("ML layer", viewAll("/model?" + query({ range }), "The model's page"),
      el("p", { class: "muted" }, head),
      kv([
        ["Found by the ML layer", [el("strong", {}, nf.format(m.found)), " records"]],
        ["Alerts it made", [el("strong", {}, nf.format(m.alerts)), " ", el("span", { class: "muted" }, "in alert mode")]],
        ["Not found by the rules", m.only_ml ? el("a", { href: alertsLink({ kind: "all", found_by: "ml" }) }, `${nf.format(m.only_ml)} records`) : "0 records"]]),
      m.monitor.length ? [
        el("h3", {}, "In monitor mode: the alerts it would have made"),
        toplist(m.monitor.map((i) => ({ ...i, label: appName(i.key) })), (i) => i.label, (i) => alertsLink({ kind: "all", app: i.key }))] : null);
  }

  // appSettingsCard is an application's settings, first on its Summary
  // tab (W3).
  function appSettingsCard(info) {
    const a = info.application;
    if (!a.running) {
      return card(`Settings of ${a.name}`, banner("warning", "Not in the running configuration.",
        `The newest run, started ${fmtTime(info.run_time)}, has no application ${a.name}; its records are older. Its settings are no longer known.`));
    }
    return card(`Settings of ${a.name}`, kv([
      ["Hosts", el("span", { class: "mono" }, a.hosts.join(", "))],
      ["Paths", a.paths && a.paths.length ? el("span", { class: "mono" }, a.paths.join(", ")) : "every path of its hosts"],
      ["Profile file", el("code", {}, a.profile)],
      ["Mode", modeText(a.mode)],
      ["Paranoia level", a.paranoia_level === info.default_level ? `${a.paranoia_level} (the default is ${info.default_level})` : `${a.paranoia_level}, its own (the default is ${info.default_level})`],
      ["Rule exceptions", el("a", { href: appLink(a.name, "rules") }, a.exceptions.length ? `${a.exceptions.length} on its Rules tab` : "none; its Rules tab shows every rule")],
      ["Notes", a.notes && a.notes.length ? a.notes.map((n) => el("div", { class: "sub" }, n)) : ""]]));
  }

  // ---- Applications (W1–W3) ----

  function applicationsPage() {
    const addNotice = el("div", { "aria-live": "polite" });
    const newName = el("input", { name: "name", placeholder: "shop-2", maxlength: 64, autocomplete: "off", spellcheck: "false" });
    const newHosts = el("input", { name: "hosts", placeholder: "shop.example.com, shop.example.com:8443", autocomplete: "off", spellcheck: "false" });
    const newPaths = el("input", { name: "paths", placeholder: "every path", autocomplete: "off", spellcheck: "false" });
    const addForm = aboutCard("Add an application", "It starts in monitor mode with a profile that allows every path, at the default level, until its profile is written. The change is pending under Settings for every application, where it is applied with its preview.",
      el("div", { class: "inline-form" }, formRow("Name", newName), formRow("Hosts", newHosts), formRow("Paths", newPaths),
        el("button", { type: "button", class: "small", onclick: async () => {
          const ch = await addChange("global", { kind: "add_app", name: newName.value.trim(), hosts: lines(newHosts.value), paths: lines(newPaths.value) }, addNotice);
          if (ch) { append(addNotice.firstChild, [" ", goLink("/settings", "Apply it under Settings")]); newName.value = newHosts.value = newPaths.value = ""; }
        } }, "Add the application, pending", icon("add"))));
    const run = every(async () => {
      const range = period.value;
      const url = "/api/applications?" + query({ range });
      const p = await api(url);
      if (same(url, p)) return;
      const alerts = (name, extra) => "/alerts?" + query({ range, app: name, ...extra });
      const count = (n, href) => (n ? el("a", { href }, nf.format(n)) : "0");
      // A row opens the application's page; the one of no application
      // opens its records.
      const row = (a, none) => linkedRow(none ? alerts("none", { kind: "all" }) : appLink(a.name), null,
        el("td", {}, none ? el("a", { class: "row-link", href: alerts("none", { kind: "all" }) }, "Requests of no application")
          : el("a", { class: "row-link", href: appLink(a.name) }, a.name), !none && !a.running ? el("div", { class: "sub" }, "not in the running configuration") : null),
        el("td", { class: "mono" }, none ? el("span", { class: "muted" }, "every other host and path") : a.hosts.map((h) => el("div", {}, h + (a.paths && a.paths.length ? " " + a.paths.join(", ") : "")))),
        el("td", {}, none ? el("span", { class: "muted" }, "rules only") : a.running ? a.mode : "–"),
        el("td", {}, a.running ? String(a.paranoia_level) : "–"),
        el("td", { class: "num" }, none || !a.running ? "–" : el("a", { href: appLink(a.name, "rules") }, nf.format(a.exceptions.length))),
        el("td", { class: "num" }, count(a.alerts, alerts(a.name, {}))),
        el("td", { class: "num" }, count(a.not_reviewed, alerts(a.name, { review: "not_reviewed" }))),
        el("td", { class: "num" }, count(a.false_positives, alerts(a.name, { kind: "all", review: "false_positive" }))),
        el("td", { class: "nowrap" }, a.last_alert ? ago(a.last_alert) : "–"));
      const head = [["Application", ""], ["Hosts", ""], ["Mode", ""], ["Level", ""], ["Exceptions", "num"], ["Alerts", "num"], ["Not reviewed", "num"], ["False positives", "num"], ["Last alert", ""]];
      // The page's ⓘ says how requests of no application are analysed.
      aboutText("Each application has its own profile, paranoia level and rule exceptions, on its own page. " +
        `Requests of no application run at the default level ${p.default_level}, with the rules only` +
        (p.require_profile ? ", and get a no_profile finding (require_profile)." : "."));
      replace(el("div", { class: "stack" },
        addNotice,
        p.applications.length ? card(null, el("div", { class: "table-wrap" }, el("table", { class: "wide apps" },
          el("thead", {}, el("tr", {}, head.map(([h, c]) => el("th", { class: c }, h)), goHead())),
          el("tbody", {}, p.applications.map((a) => row(a, false)), row(p.none, true)))))
          : card(null, el("p", { class: "empty" }, "The running configuration has no applications. An application is named with its hosts and a profile file under \"applications\" in the product configuration."),
            p.none.records ? el("p", { class: "card-foot" }, `${nf.format(p.none.records)} records of no application in this period. `, viewAll(alerts("none", { kind: "all" }), "View them")) : null),
        adminRole ? addForm : null));
    });
    period.onChange(() => {
      history.replaceState(null, "", "/applications?" + query({ range: period.value }));
      view.classList.add("loading");
      run();
    });
  }

  // applicationPage is one application's page: its Summary tab, the
  // overview of its records, its Rules tab or its History tab (W3). Its
  // pending changes are above every tab (W7).
  function applicationPage() {
    const object = "app:" + body.dataset.app;
    changesPanel(object, document.getElementById("changes"));
    if (body.dataset.tab === "rules") rulesPage();
    else if (body.dataset.tab === "history") historyPage(object);
    else if (body.dataset.tab === "settings") appSettingsTab(object, body.dataset.app);
    else if (body.dataset.tab === "profile") profileTab(object, body.dataset.app);
    else overviewPage();
  }

  // ---- Settings: one application's (W3), and every application's (W4) ----

  // formRow is a label, its control and a line of help.
  // sentence writes a note of the server, a clause, as a sentence.
  const sentence = (n) => n ? n[0].toUpperCase() + n.slice(1) + "." : "";
  // A form row's help is a short line; given as [short, rest], the rest is
  // behind an ⓘ at its end (H2).
  const formRow = (label, control, help) => el("label", { class: "form-row" }, el("span", { class: "field-label" }, label), control,
    help ? el("span", { class: "help" }, Array.isArray(help) ? [help[0], " ", more(help[1])] : help) : null);
  // mlExceptionText says what an ML exception skips: "The model skips
  // cookie JSESSIONID on /shop/*".
  const mlExceptionText = (ex) => `The model skips ${fieldText(ex)}${ex.paths && ex.paths.length ? " on " + ex.paths.join(", ") : ""}${ex.note ? " (" + ex.note + ")" : ""}`;

  // mlSettingsCard is an application's ML settings on its Settings tab
  // (ML11): the mode, the threshold with its preview, the exceptions. add
  // makes a button that adds a change, as the tab's other forms do.
  function mlSettingsCard(object, name, m, add, can) {
    const mode = el("select", { name: "ml-mode", disabled: !can },
      el("option", { value: "" }, `The policy's: ${m.default_mode}`),
      ["off", "monitor", "alert"].map((v) => el("option", { value: v }, mlModes[v])));
    mode.value = m.mode || "";
    const threshold = el("input", { name: "ml-threshold", type: "number", step: "0.01", min: "-1000", max: "1000", inputmode: "decimal", autocomplete: "off",
      placeholder: `The model's: ${mlNum(m.threshold)}`, disabled: !analyst });
    if (typeof m.own_threshold === "number") threshold.value = String(m.own_threshold);
    const thresholdChange = () => {
      const v = threshold.value.trim();
      return v === "" ? { kind: "ml_threshold" } : { kind: "ml_threshold", ml_threshold: Number(v) };
    };
    const previewBox = el("div", { "aria-live": "polite" });
    const preview = async () => {
      refill(previewBox, el("p", { class: "muted" }, "Working it out…"));
      try {
        const answer = await send("/api/changes/preview", { object, change: thresholdChange() });
        refill(previewBox, answer.ml_threshold ? mlThresholdTable(answer.ml_threshold) : el("p", { class: "muted" }, "The threshold in force would not change."));
      } catch (err) {
        if (err.message !== "login required") refill(previewBox, banner("error", "No preview.", err.message));
      }
    };
    const loc = el("select", { name: "ml-location" }, m.locations.map((l) => el("option", { value: l }, l)));
    const fieldName = el("input", { name: "ml-name", placeholder: "A parameter, cookie or header", autocomplete: "off", spellcheck: "false" });
    const fieldPaths = el("input", { name: "ml-paths", placeholder: "Every path", autocomplete: "off", spellcheck: "false" });
    const reason = el("input", { name: "ml-reason", placeholder: "Why? It is shown with the exception", maxlength: 1000, autocomplete: "off" });
    const exceptionChange = () => ({
      kind: "ml_exception", reason: reason.value.trim(),
      ml_exception: { location: loc.value, name: fieldName.value.trim() || undefined, paths: fieldPaths.value.trim() ? lines(fieldPaths.value) : undefined },
    });
    return card(`ML layer for ${name}`,
      brief(`The model ${m.model} scores each field of ${name}'s requests; the request's score is its highest field's.`,
        "A score over the threshold, or a side rule's hit (a sensitive path, a serialized object), is the ML layer's finding. In monitor mode it is recorded; in alert mode it makes the request an alert. An ML exception makes the model skip a field it is wrong about, perhaps on some paths only."),
      el("div", { class: "form-grid" },
        formRow("ML mode", mode, "Off, monitor or alert for this application; by default the policy's, set under Settings for every application."),
        add(`Set the ML mode for ${name}`, () => ({ kind: "ml_mode", mode: mode.value })),
        formRow("ML threshold", threshold, [`Higher finds fewer requests. Empty for the model's, ${mlNum(m.threshold)}.`,
          "The preview counts the requests of the last hour, day and week the new threshold would find. Above the threshold in force it is exact; below it, the requests in between come from the score histograms."]),
        analyst ? el("span", { class: "button-row" },
          el("button", { type: "button", class: "small", onclick: preview }, "Preview"),
          add(can ? `Set the ML threshold for ${name}` : `Propose the ML threshold for ${name}`, thresholdChange, true)) : null),
      previewBox,
      el("h3", {}, "ML exceptions"),
      m.exceptions.length ? el("ul", { class: "plain entries" }, m.exceptions.map((ex) => el("li", {},
        el("div", {}, mlExceptionText(ex), " · ", reasonText(ex.reason)),
        add("Take back for " + name, () => ({ kind: "ml_exception_remove", ml_exception: { location: ex.location, name: ex.name, paths: ex.paths } })))))
        : el("p", { class: "muted" }, `${name} has none: the model reads every field.`),
      analyst ? el("div", { class: "inline-form" }, formRow("Location", loc), formRow("Name", fieldName), formRow("Paths", fieldPaths), formRow("Reason", reason),
        add(can ? `Add for ${name}` : `Propose for ${name}`, exceptionChange, true)) : null);
  }

  // mlGlobalCard is the ML layer's part of the settings for every
  // application: the model, the try model and the policy's mode (section
  // 6.4 of docs/ml/build-plan-ml-layer.md).
  function mlGlobalCard(m, add, can) {
    const usable = m.models.filter((x) => !x.error);
    const refText = (r) => (r ? `${r.name} ${r.version}` : "");
    const choice = (x) => el("option", { value: refText(x) }, `${x.name} ${x.version} (${x.engine}, threshold ${mlNum(x.threshold)})`);
    const model = el("select", { name: "ml-model", disabled: !can }, el("option", { value: "" }, "None: no ML layer"), usable.map(choice));
    model.value = refText(m.model);
    const tryModel = el("select", { name: "ml-try", disabled: !can }, el("option", { value: "" }, "None"), usable.filter((x) => refText(x) !== refText(m.model)).map(choice));
    tryModel.value = refText(m.try);
    const mode = el("select", { name: "ml-default-mode", disabled: !can }, ["off", "monitor", "alert"].map((v) => el("option", { value: v }, mlModes[v])));
    mode.value = m.mode || "monitor";
    const ref = (select) => {
      const [name, version] = select.value.split(" ");
      return select.value ? { name, version } : {};
    };
    return card("ML layer, for every application",
      brief(m.model ? `The model ${refText(m.model)} scores every request; each application's mode, threshold and exceptions are on its Settings tab.` : "There is no ML layer: no model scores the requests.",
        "A model is a package in the models folder, checked against its own test vectors when it is opened. A try model runs beside the model and never makes an alert: its results show on the Model page before it takes the model's place."),
      kv([
        ["Model", m.model ? el("a", { href: "/model" }, refText(m.model)) : "none"],
        ["Try model", m.try ? refText(m.try) + ", never makes an alert" : ""],
        ["Mode", m.model ? mlModes[m.mode] || m.mode : ""],
        ["Read per request", m.model ? `at most ${nf.format(m.max_chars)} characters` : ""],
        ["Models folder", m.folder ? el("code", {}, m.folder) : ""]]),
      el("div", { class: "form-grid" },
        formRow("Model", model, usable.length ? "Changing it starts the layer, stops it, or puts another model in its place." : "No model package is in the models folder."),
        add("Set the ML model for every application", () => ({ kind: "ml_model", ...ref(model) })),
        m.model ? [
          formRow("Try model", tryModel, "Runs beside the model on every request; its results are recorded, never alerts."),
          add("Set the try model", () => ({ kind: "ml_try", ...ref(tryModel) })),
          formRow("Mode", mode, "For the applications without a mode of their own, and the requests of no application."),
          add("Set the ML mode for every application", () => ({ kind: "ml_default_mode", mode: mode.value }))] : null),
      m.models.filter((x) => x.error).map((x) => el("p", { class: "muted" }, `${x.name || "?"} ${x.version || ""}: ${x.error}`)));
  }

  // lines splits a list typed one per line, or with commas.
  const lines = (text) => text.split(/[\n,]/).map((x) => x.trim()).filter(Boolean);

  // exceptionTarget and exceptionText say what an exception changes, as the
  // IDS's startup report does: "group 933 off", "tag attack-sqli skips
  // ARGS:q on /search" (docs/engine/development-plan-config-format.md).
  const exceptionTarget = (ex) => ex.setting ? "setting " + ex.setting : ex.group ? "group " + ex.group : ex.tag ? "tag " + ex.tag : "rule " + ex.rule;
  function exceptionText(ex) {
    if (ex.setting) return `setting ${ex.setting} = "${ex.value}"`;
    const change = ex.off ? "off" : ex.try_out ? "tried out" : "skips " + (ex.skip || []).join(", ");
    return `${exceptionTarget(ex)} ${change}` + (ex.paths && ex.paths.length ? " on " + ex.paths.join(", ") : "");
  }
  const upperFirst = (text) => text.charAt(0).toUpperCase() + text.slice(1);
  // exceptionKey names an exception for exception_remove: what it names
  // and its paths.
  const exceptionKey = (ex) => ({ rule: ex.rule || undefined, group: ex.group || undefined, tag: ex.tag || undefined, setting: ex.setting || undefined, paths: ex.paths && ex.paths.length ? ex.paths : undefined });

  // exceptionsCard lists exceptions with a button that takes each back, and
  // a form for a new one: a rule, a CRS file's group or a tag, off,
  // skipping places or tried out; with paths for an application, with a
  // setting for every application (Q4, Q5).
  function exceptionsCard(object, title, help, list, opts) {
    const notice = el("div", { "aria-live": "polite" });
    const can = adminRole || (analyst && object !== "global");
    const take = (ex) => adminRole ? el("button", { type: "button", class: "small", onclick: () => addChange(object, { kind: "exception_remove", exception: exceptionKey(ex) }, notice) }, "Take back") : null;
    const entries = list.length ? el("ul", { class: "plain entries" }, list.map((ex) => el("li", {},
      el("div", {}, el("code", {}, exceptionText(ex)), " · ", reasonText(ex.reason)),
      ex.no_effect ? el("div", { class: "sub" }, "No effect now: " + ex.no_effect) : null,
      ex.rule_ids && ex.rule_ids.length ? el("div", { class: "sub" }, `${nf.format(ex.rule_ids.length)} ${ex.rule_ids.length === 1 ? "rule" : "rules"}`) : null,
      take(ex)))) : el("p", { class: "muted" }, opts.none);
    if (!can) return card(title, brief(help[0], help[1]), notice, entries);
    const what = el("select", { name: "exception-what" },
      el("option", { value: "rule" }, "A rule"), el("option", { value: "group" }, "A group: a CRS file"), el("option", { value: "tag" }, "A tag"),
      opts.settings ? el("option", { value: "setting" }, "A CRS setting") : null);
    const id = el("input", { name: "exception-id", autocomplete: "off", spellcheck: "false" });
    const setting = opts.settings ? el("select", { name: "exception-setting" }, opts.settings.map((st) => el("option", { value: st.name }, `${st.name} (${st.kind === "flag" ? "0 or 1" : st.kind})`))) : null;
    const value = el("input", { name: "exception-value", autocomplete: "off", spellcheck: "false", placeholder: "Its value" });
    const change = el("select", { name: "exception-change" },
      el("option", { value: "off" }, "Off"), el("option", { value: "skip" }, "Skips places"), el("option", { value: "try_out" }, "Tried out: it finds, and is not counted"));
    const places = el("input", { name: "exception-places", placeholder: "ARGS:search, REQUEST_COOKIES:session", autocomplete: "off", spellcheck: "false" });
    const paths = opts.paths ? el("input", { name: "exception-paths", placeholder: "every path; or /search, /api/*", autocomplete: "off", spellcheck: "false" }) : null;
    const reason = el("input", { name: "exception-reason", placeholder: "Why? It is shown with the exception", maxlength: 1000, autocomplete: "off" });
    const rows = {
      id: formRow("Which", id), setting: setting ? formRow("Setting", setting) : null, value: formRow("Value", value),
      change: formRow("Change", change), places: formRow("Places to skip", places),
      paths: paths ? formRow("Only on paths", paths) : null,
    };
    const show = () => {
      const w = what.value;
      id.placeholder = { rule: "Rule number, such as 942100", group: "File number, such as 933", tag: "Tag, such as attack-sqli" }[w] || "";
      rows.id.hidden = w === "setting";
      if (rows.setting) rows.setting.hidden = w !== "setting";
      rows.value.hidden = w !== "setting";
      rows.change.hidden = w === "setting";
      if (rows.paths) rows.paths.hidden = w === "setting";
      // A group is off or tried out; only a rule or a tag skips.
      change.querySelector('option[value="skip"]').disabled = w === "group";
      if (w === "group" && change.value === "skip") change.value = "off";
      rows.places.hidden = w === "setting" || change.value !== "skip";
    };
    what.addEventListener("change", show);
    change.addEventListener("change", show);
    show();
    const make = () => {
      const w = what.value, ex = {};
      if (w === "setting") {
        ex.setting = setting.value;
        ex.value = value.value.trim();
      } else {
        const v = id.value.trim();
        if (w === "tag") ex.tag = v; else ex[w] = Number(v);
        if (change.value === "skip") ex.skip = lines(places.value);
        else ex[change.value] = true;
        if (paths && lines(paths.value).length) ex.paths = lines(paths.value);
      }
      return { kind: "exception", exception: ex, reason: reason.value.trim() };
    };
    return card(title, brief(help[0], help[1]), notice, entries,
      el("div", { class: "inline-form" }, formRow("What", what), rows.id, rows.setting, rows.value, rows.change, rows.places, rows.paths, formRow("Reason", reason),
        el("button", { type: "button", class: "small", onclick: () => addChange(object, make(), notice) }, adminRole ? "Add to the pending changes" : "Propose")));
  }

  function appSettingsTab(object, name) {
    const notice = el("div", { "aria-live": "polite" });
    every(async () => {
      const url = "/api/applications/" + encodeURIComponent(name) + "/settings";
      const a = await api(url);
      if (same(url, a)) return;
      if (!a.configured || a.error) {
        replace(card(null, banner("warning", "The settings can't be shown.", a.error)));
        return;
      }
      const can = adminRole;
      const add = (label, make, who) => (who === undefined ? can : who) ? el("button", { type: "button", class: "small", onclick: () => { const ch = make(); if (ch) addChange(object, ch, notice); } }, label) : null;
      const mode = el("select", { name: "mode", disabled: !can }, ["monitor", "alert"].map((m) => el("option", { value: m }, modeText(m))));
      mode.value = a.mode;
      const level = el("select", { name: "level", disabled: !can }, el("option", { value: "0" }, `The default (${a.default_level})`), [1, 2, 3, 4].map((n) => el("option", { value: String(n) }, `Level ${n}`)));
      level.value = String(a.level);
      const hosts = el("textarea", { name: "hosts", rows: 3, disabled: !can, spellcheck: "false" }, a.hosts.join("\n"));
      const paths = el("textarea", { name: "paths", rows: 2, disabled: !can, spellcheck: "false", placeholder: "every path of its hosts" }, a.paths.join("\n"));
      const crs = a.exceptions.filter((ex) => ex.setting);
      const rulesExcepted = a.exceptions.filter((ex) => ex.rule && !(ex.paths && ex.paths.length) && !ex.try_out).length;
      // The exceptions the Rules tab does not show row by row: a group, a
      // tag, some paths only, a rule tried out.
      const scoped = a.exceptions.filter((ex) => !ex.setting && (ex.group || ex.tag || (ex.paths && ex.paths.length) || ex.try_out));
      const setName = el("select", { name: "setting" }, a.settings.map((st) => el("option", { value: st.name }, `${st.name} (${st.kind === "flag" ? "0 or 1" : st.kind})`)));
      const setValue = el("input", { name: "value", placeholder: "Its value for " + name, autocomplete: "off", spellcheck: "false" });
      const setReason = el("input", { name: "setting-reason", placeholder: "Why? It is shown with the setting", maxlength: 1000, autocomplete: "off" });
      const block = `ids_copy {\n    application ${a.name}\n    socket ${a.socket || "/run/ids/copy.sock"}\n}`;
      replace(el("div", { class: "stack" }, notice,
        card(`How ${name}'s requests are analysed`,
          el("div", { class: "form-grid" },
            formRow("Mode", mode, "In alert mode a profile finding makes the request an alert; in monitor mode it is recorded only."),
            add(`Set the mode for ${name}`, () => ({ kind: "mode", mode: mode.value })),
            formRow("Paranoia level", level, `For ${name} only. The default is set for every application under Settings.`),
            add(`Set the level for ${name}`, () => ({ kind: "level", level: Number(level.value) }))),
          el("p", { class: "muted" }, `Rule exceptions: ${rulesExcepted} ${rulesExcepted === 1 ? "rule is" : "rules are"} off or skip places for ${name}; each is changed on `, el("a", { href: appLink(name, "rules") }, "its Rules tab"), ".")),
        a.ml ? mlSettingsCard(object, name, a.ml, add, can) : null,
        exceptionsCard(object, `Exceptions by group, tag or path for ${name}`,
          [`For ${name} only: a CRS file's group or a tag of rules, off, skipping places or tried out, perhaps on some paths only.`,
            "A rule tried out finds as before; its findings are recorded, marked, and add nothing to the score, so an alert can't come from it. Paths are exact, or end in /*; a path with . or .. parts, a backslash, or an encoded dot or slash fits none of them."],
          scoped, { paths: true, none: `${name} has none; its rules' own exceptions are on its Rules tab.` }),
        card(`Which requests are ${name}'s`,
          el("div", { class: "form-grid" },
            formRow("Hosts", hosts, "The Host values of its requests, one per line, with the port when they carry one."),
            add(`Set the hosts of ${name}`, () => ({ kind: "hosts", hosts: lines(hosts.value) })),
            formRow("Paths", paths, "Path prefixes, one per line, for applications that share a host; empty for every path."),
            add(`Set the paths of ${name}`, () => ({ kind: "paths", paths: lines(paths.value) })))),
        card(`CRS settings for ${name}`,
          brief(`CRS's settings changed for ${name} only; each needs a reason.`, "A profile may change some of CRS's settings for its application only, such as the methods it allows or the longest argument."),
          crs.length ? el("ul", { class: "plain entries" }, crs.map((ex) => el("li", {}, el("div", {}, el("code", {}, `${ex.setting} = "${ex.value}"`), " · ", reasonText(ex.reason)),
            add("Back to the default for " + name, () => ({ kind: "setting_remove", setting: ex.setting }))))) : el("p", { class: "muted" }, `${name} has CRS's default for every setting.`),
          analyst ? el("div", { class: "inline-form" }, formRow("Setting", setName), formRow("Value", setValue), formRow("Reason", setReason),
            add(can ? `Add for ${name}` : `Propose for ${name}`, () => ({ kind: "setting", setting: setName.value, value: setValue.value.trim(), reason: setReason.value.trim() }), true)) : null),
        card("The proxy's side (Caddy)",
          brief(`Put this in ${name}'s site block in the Caddyfile, then reload Caddy.`, "Caddy's copier says which application each copy belongs to. The block goes beside reverse_proxy. The dashboard does not change Caddy itself (W18)."),
          el("div", { class: "raw-tools" }, copyButton(block, "the ids_copy block")), el("pre", { class: "block" }, block),
          a.socket ? null : brief("The socket shown is an example.", "The configuration names no live socket; use the socket ids-live listens on.")),
        card(null, kv([["Profile file", el("code", {}, a.profile)]]),
          el("p", { class: "muted" }, "Its endpoints, parameters, cookies and headers are on ", el("a", { href: appLink(name, "profile") }, "its Profile tab"), "."),
          can ? el("button", { type: "button", class: "small danger", onclick: () => {
            if (window.confirm(`Remove the application ${name}? Once applied, its requests run as requests of no application. Its profile file is kept.`)) addChange(object, { kind: "remove_app" }, notice);
          } }, `Remove the application ${name}…`, icon("trash-can")) : null)));
    });
  }

  // profileTab is an application's Profile tab (W15, W16): suggestions
  // from its records, and its profile as JSON, checked as one types, for
  // what the forms of the Settings and Rules tabs don't cover: endpoints,
  // parameters, cookies and headers.
  async function profileTab(object, name) {
    const notice = el("div", { "aria-live": "polite" });
    const status = el("p", { class: "muted check-status", "aria-live": "polite" });
    const editor = el("textarea", { class: "editor profile-editor", rows: 28, spellcheck: "false", autocomplete: "off", autocapitalize: "off", wrap: "off", readonly: !adminRole, "aria-label": `The profile of ${name}, as JSON` });
    let p;
    try {
      p = await api("/api/applications/" + encodeURIComponent(name) + "/profile");
    } catch (err) {
      if (err.message !== "login required") failed(err);
      return;
    }
    if (!p.configured || (p.error && !p.text)) {
      replace(card(null, banner("warning", "The profile can't be shown.", p.error)));
      return;
    }
    editor.value = p.text;
    let timer = null;
    const check = async () => {
      try {
        const r = await send("/api/applications/" + encodeURIComponent(name) + "/profile/check", { text: editor.value });
        refill(status, r.ok ? `It reads correctly: ${r.endpoints} ${r.endpoints === 1 ? "endpoint" : "endpoints"}, mode ${r.mode}, ${r.exceptions} ${r.exceptions === 1 ? "exception" : "exceptions"}.${editor.value === p.text ? " It is the file as it is." : " Changed, not added yet."}`
          : el("span", { class: "error" }, "It does not read: " + r.error));
        return r.ok;
      } catch (err) {
        if (err.message !== "login required") refill(status, el("span", { class: "error" }, "Not checked: " + err.message));
        return false;
      }
    };
    editor.addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(check, 400); });

    // A suggestion goes into the editor's text, where it can be read and
    // corrected before the profile is added to the pending changes.
    const addToEditor = (sg, types) => {
      let doc;
      try { doc = JSON.parse(editor.value); } catch (e) {
        refill(notice, banner("error", "The editor's text is not JSON.", "Correct it first; the check below says where."));
        return;
      }
      if (sg.only_alerts && !window.confirm(`Every record of ${sg.method} ${sg.path} is an alert of the rules: it is more likely an attack than a part of ${name}. Allow it in the profile all the same?`)) return;
      doc.endpoints = doc.endpoints || [];
      let ep = sg.endpoint ? doc.endpoints.find((x) => x.path === sg.endpoint && (x.method === sg.method || (x.methods || []).includes(sg.method))) : null;
      if (!ep) {
        ep = { note: `Added from the records on ${fmtTime(new Date())}`, method: sg.method, path: sg.path };
        doc.endpoints.push(ep);
      }
      const params = sg.params.filter((prm) => types[prm.name] && types[prm.name].on);
      if (params.length) {
        ep.params = ep.params || {};
        for (const prm of params) ep.params[prm.name] = { in: prm.in, type: types[prm.name].type };
      }
      editor.value = JSON.stringify(doc, null, 2) + "\n";
      check();
      refill(notice, banner("success", "Added to the editor.", `${sg.method} ${sg.path}${params.length ? " with " + params.map((x) => x.name).join(", ") : ""}. Read it in the editor below, then add the profile to the pending changes.`));
    };
    const typeNames = { string: "text", integer: "integer", number: "number", boolean: "true or false" };
    // maxParams is how many parameters a row shows before "more".
    const maxParams = 8;
    const rows = p.suggestions.map((sg) => {
      const chosen = {};
      const lines = sg.params.map((prm) => {
        chosen[prm.name] = { on: !prm.only_alerts, type: "string" };
        const box = el("input", { type: "checkbox", checked: !prm.only_alerts, "aria-label": `Add ${prm.name}`, onchange: (e) => { chosen[prm.name].on = e.target.checked; } });
        const sel = el("select", { "aria-label": `Type of ${prm.name}`, onchange: (e) => { chosen[prm.name].type = e.target.value; } }, Object.entries(typeNames).map(([v, t]) => el("option", { value: v }, t)));
        return el("div", { class: "param" + (prm.only_alerts ? " attack" : "") }, adminRole ? box : null, el("code", { class: "clip", title: prm.name }, prm.name),
          el("span", { class: "muted" }, ` ${prm.in}, ${nf.format(prm.seen)}×`), prm.only_alerts ? el("span", { class: "badge alert", title: "Every record that sent it is an alert of the rules: more likely an attack's own parameter" }, "only in alerts") : null, adminRole ? sel : null);
      });
      const shownParams = lines.length > maxParams ? [lines.slice(0, maxParams), el("details", {}, el("summary", {}, `${lines.length - maxParams} more`), lines.slice(maxParams))] : lines;
      return el("tr", {},
        el("td", { class: "mono" }, sg.method),
        el("td", { class: "mono wrap" }, sg.path),
        el("td", { class: "num" }, nf.format(sg.seen), sg.files ? el("div", { class: "sub" }, `${nf.format(sg.files)} in files`) : null),
        el("td", { class: "wrap" }, sg.endpoint ? el("code", {}, sg.endpoint) : el("span", { class: "muted" }, "no endpoint takes it")),
        el("td", { class: "wrap" }, lines.length ? shownParams : el("span", { class: "muted" }, "–")),
        el("td", {}, sg.only_alerts && sg.seen ? el("span", { class: "badge alert", title: "Every record of it is an alert of the rules: more likely an attack than a part of the application" }, "Only in alerts") : sg.seen ? `${nf.format(sg.alerts)} of ${nf.format(sg.seen)}` : "–"),
        adminRole ? el("td", {}, el("button", { type: "button", class: "small", onclick: () => addToEditor(sg, chosen) }, "Add to the editor")) : null);
    });
    replace(el("div", { class: "stack" }, notice,
      card(`Seen in ${name}'s traffic, not in its profile`,
        brief("Paths and parameters of the records that the profile doesn't have.", "From the records: a request is recorded when it has a finding, so these are the paths and parameters the profile found unknown, and paths the rules found something in. A path seen only in alerts is marked: it is more likely an attack than a part of the application. " +
          (p.files && p.files.length ? `The requests of the last analysis in Analyse files (${p.files.join(", ")}) are counted too, with their bodies' parameters.` : "Request files analysed in Analyse files add their requests, with the bodies' parameters.")),
        rows.length ? el("div", { class: "table-wrap" }, el("table", { class: "wide suggestions" },
          el("thead", {}, el("tr", {}, ["Method", "Path", "Records", "Endpoint in the profile", "Parameters it doesn't take", "Alerts", adminRole ? "" : null].filter((h) => h !== null).map((h, i) => el("th", { class: i === 2 ? "num" : "" }, h)))),
          el("tbody", {}, rows))) : el("p", { class: "empty" }, "Nothing: every path and parameter in the records is in the profile.")),
      card(`The profile of ${name}`,
        brief(["Its file is ", el("code", {}, p.file), "."], `Endpoints, parameters, cookies and headers are written here, as docs/engine/profile-format.md describes; the mode, the level and the exceptions have forms on the Settings and Rules tabs. ` +
          (adminRole ? "The whole profile is added to the pending changes, with the same preview and undo as any change." : "An admin changes it.")),
        editor, status,
        adminRole ? el("div", { class: "form-actions" },
          el("button", { type: "button", class: "primary", onclick: async () => { if (await check()) addChange(object, { kind: "profile", text: editor.value }, notice); } }, `Add this profile of ${name} to the pending changes`), " ",
          el("button", { type: "button", onclick: () => { editor.value = p.text; check(); } }, "Back to the file as it is")) : null)), false);
    check();
  }

  // ---- Tools › Analyse files (W14) ----

  async function analysePage() {
    let info;
    try {
      info = await api("/api/analyse");
    } catch (err) {
      if (err.message !== "login required") failed(err);
      return;
    }
    const params = new URLSearchParams(location.search);
    const notice = el("div", { "aria-live": "polite" });
    const option = (value, label) => el("option", { value }, label);
    const source = el("select", { name: "source" }, option("upload", "Files from this computer"), info.folder.length ? option("folder", "Files of the example folder") : null);
    const files = el("input", { type: "file", name: "files", multiple: true, accept: ".json,application/json" });
    const folder = el("select", { name: "folder", multiple: true, size: 8 }, option("*", `All ${info.folder.length} files`), info.folder.map((f) => option(f.name, `${f.name} (${f.tests} ${f.tests === 1 ? "request" : "requests"})`)));
    const configSel = el("select", { name: "config" }, info.configs.map((c) => option(String(c.index), c.name + (c.ids ? " · the IDS's own" : ""))));
    const levelSel = el("select", { name: "level" }, option("0", "As configured"), [1, 2, 3, 4].map((n) => option(String(n), "Level " + n)));
    const appSel = el("select", { name: "application" });
    const fillApps = () => {
      const c = info.configs[Number(configSel.value)] || { applications: [] };
      refill(appSel, option("", "By Host and path"), c.applications.map((a) => option(a, a)));
    };
    configSel.addEventListener("change", fillApps);
    fillApps();
    const writeSel = info.write ? el("select", { name: "write" }, option("", "Nothing: show the result only"), option("records", "A run of records, at the time of the analysis"), option("replay", "A replay: records at the requests' own times")) : null;
    // The rules: the configuration's, or a mix of the sandbox's (X13).
    const mixes = info.mixes || [];
    const rulesSel = mixes.length ? el("select", { name: "rules" }, option("", "The configuration's"),
      mixes.map((m) => option(m.id, `The mix ${m.name} · ${m.rules} ${m.rules === 1 ? "rule" : "rules"} · ${m.config}`))) : null;
    const rulesRow = rulesSel ? formRow("Rules", rulesSel, "A mix of the sandbox runs its own rules, at every level, for every request, with its settings and exceptions, on its configuration.") : null;
    const fileRow = formRow("Request files", files, `JSON files in ids-offline's format, ${Math.round(info.max_bytes / (1 << 20))} MB at most together.`);
    const folderRow = formRow("Example files", folder, "Hold Ctrl to choose several.");
    const showSource = () => { fileRow.hidden = source.value !== "upload"; folderRow.hidden = source.value !== "folder"; };
    source.addEventListener("change", showSource);
    const configRow = formRow("Configuration", configSel), levelRow = formRow("Paranoia level", levelSel),
      appRow = formRow("Application", appSel, "By Host and path, as the IDS decides, or every request as one application's."),
      writeRow = writeSel ? formRow("Write into the records", writeSel, ["Shown on every page; ids-live must not be running.", "A run of records appears on every page, for everyone. ids-live must not be running, as one program writes the records folder at a time."]) : null;
    // A mix has its configuration and runs every rule of it for every
    // request; its results are not written into the records.
    const showRules = () => {
      const m = rulesSel && rulesSel.value;
      for (const row of [configRow, levelRow, appRow, writeRow]) if (row) row.hidden = !!m;
    };
    if (rulesSel) {
      rulesSel.addEventListener("change", showRules);
      if (mixes.some((m) => m.id === params.get("mix"))) rulesSel.value = params.get("mix");
    }
    // The Test tab links here with a CRS rule's file, or * for every file,
    // and its configuration, level and application (S5); nothing starts
    // until Analyse is pressed.
    const askedFile = params.get("file");
    if (askedFile && info.folder.length && (askedFile === "*" || info.folder.some((f) => f.name === askedFile))) {
      source.value = "folder";
      for (const o of folder.options) o.selected = o.value === askedFile;
    }
    const askedConfig = info.configs.find((c) => c.name === params.get("config"));
    if (askedConfig) {
      configSel.value = String(askedConfig.index);
      fillApps();
    }
    if (["1", "2", "3", "4"].includes(params.get("level"))) levelSel.value = params.get("level");
    if (params.get("application") && [...appSel.options].some((o) => o.value === params.get("application"))) appSel.value = params.get("application");
    showSource();
    showRules();
    const start = el("button", { type: "button", class: "primary" }, "Analyse", icon("play"));
    const status = el("div", { "aria-live": "polite" });
    const resultBox = el("div", { class: "stack when-filled" });

    start.addEventListener("click", async () => {
      const form = new FormData();
      form.append("config", configSel.value);
      if (rulesSel && rulesSel.value) form.append("mix", rulesSel.value);
      else {
        form.append("level", levelSel.value);
        form.append("application", appSel.value);
        if (writeSel) form.append("write", writeSel.value);
      }
      if (source.value === "upload") for (const f of files.files) form.append("files", f, f.name);
      else for (const o of folder.selectedOptions) form.append("folder", o.value);
      start.disabled = true;
      try {
        const res = await fetch("/api/analyse", { method: "POST", body: form, credentials: "same-origin", headers: { Accept: "application/json" } });
        const answer = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(answer.error || res.statusText);
        refill(notice);
        watch();
      } catch (err) {
        refill(notice, banner("error", "Not started.", err.message));
        start.disabled = false;
      }
    });

    let timer = null;
    const watch = () => { clearTimeout(timer); timer = setTimeout(load, 700); };
    const expText = (e) => !e ? "" : e.met ? "met" : [e.missing && e.missing.length ? "missing " + e.missing.join(", ") : "", e.unwanted && e.unwanted.length ? "unwanted " + e.unwanted.join(", ") : "", e.missing_log ? "log missing" : "", e.unwanted_log ? "unwanted log" : ""].filter(Boolean).join("; ");
    let shownJob = "";
    // Who started an analysis: a person, or the assistant with a token of
    // theirs (MA6).
    const analysedBy = (j) => j.via ? `the assistant, with the access token ${j.via} of ${j.user}` : j.user;
    const load = async () => {
      let p;
      try { p = await api("/api/analyse"); } catch (err) { return; }
      const j = p.job;
      start.disabled = !!(j && j.running);
      if (!j) return;
      if (j.running) {
        const bar = el("div", { class: "progress" }, el("div", { class: "bar" }));
        bar.firstChild.style.width = (j.total ? (100 * j.done / j.total).toFixed(1) : 0) + "%";
        refill(status, card(null, el("p", {}, `Analysing ${nf.format(j.done)} of ${nf.format(j.total)} requests of ${j.files.length} ${j.files.length === 1 ? "file" : "files"}, with ${j.mix ? "the mix " + j.mix + " of " : ""}${j.config}, started by ${analysedBy(j)}…`), bar,
          el("button", { type: "button", class: "small", onclick: async () => { try { await send("/api/analyse/stop", {}); } catch (err) { /* it ended */ } } }, "Stop", icon("stop"))));
        watch();
        return;
      }
      refill(status);
      const key = j.id + j.ended;
      if (key === shownJob) return;
      shownJob = key;
      drawResult(j);
    };

    const drawResult = (j) => {
      const prof = j.profiled;
      const total = j.summary.reduce((t, g) => {
        for (const k of ["tests", "flagged", "passed", "failed", "not_inspected"]) t[k] += g[k];
        if (prof) for (const k of ["findings", "unknown_endpoints", "alerts", "no_application"]) t.profile[k] += g.profile[k];
        return t;
      }, { tests: 0, flagged: 0, passed: 0, failed: 0, not_inspected: 0, profile: { findings: 0, unknown_endpoints: 0, alerts: 0, no_application: 0 } });
      const head = ["File", "Rule", "Requests", "Flagged", "Passed", "Failed", "Not inspected"].concat(prof ? ["Profile", "Unknown path", "P. alerts", "No app"] : []);
      const line = (name, status, g, strong) => el("tr", { class: strong ? "total" : null },
        el("td", { class: "mono" }, name), el("td", {}, status || "–"),
        [g.tests, g.flagged, g.passed, g.failed, g.not_inspected].map((v) => el("td", { class: "num" }, nf.format(v))),
        prof ? [g.profile.findings, g.profile.unknown_endpoints, g.profile.alerts, g.profile.no_application].map((v) => el("td", { class: "num" }, nf.format(v))) : null);
      const filter = el("select", { name: "rows" }, option("all", "Every request"), option("alerts", "Alerts"), option("unmet", "Expectations not met"));
      // A stack: the table, and the line that shows more 16 px under it.
      const table = el("div", { class: "stack" });
      let limit = 50;
      const drawRows = () => {
        const rows = j.rows.filter((r) => filter.value === "all" || (filter.value === "alerts" ? r.alert : r.expectation && !r.expectation.met));
        refill(table, rows.length ? el("div", { class: "table-wrap" }, el("table", { class: "wide analysed" },
          el("thead", {}, el("tr", {}, ["#", "File", "Request", "Application", "Score", "Rules", "Expectation"].map((h, i) => el("th", { class: i === 4 ? "num" : "" }, h)))),
          el("tbody", {}, rows.slice(0, limit).map((r) => el("tr", {},
            el("td", { class: "num" }, String(r.index)),
            el("td", { class: "mono" }, r.source),
            el("td", {}, el("span", { class: "clip", title: (r.name ? r.name + "\n" : "") + r.method + " " + r.path }, el("span", { class: "mono" }, r.method + " "), r.path)),
            el("td", {}, r.application ? appName(r.application) : "–"),
            el("td", { class: "num" }, r.alert ? el("span", { class: "badge alert" }, String(r.score)) : String(r.score),
              r.ml_score !== undefined || r.ml_found ? el("div", { class: "sub", title: "The ML layer's score" + (r.ml_found ? "; it found the request" : "") },
                `ML ${mlNum(r.ml_score)}${r.ml_found ? ", found" : ""}`) : null),
            el("td", {}, chips(r.rules.filter((id) => !scoring(id)), (id) => "/rules/" + id, 4)),
            el("td", { class: r.expectation && !r.expectation.met ? "error" : "" }, expText(r.expectation) || "–"))))))
          : el("p", { class: "empty" }, "No request is shown with this choice."),
          rows.length > limit ? el("p", {}, el("span", { class: "muted" }, `${nf.format(limit)} of ${nf.format(rows.length)} shown${j.rows.length < j.requests ? `; the result keeps the first ${nf.format(j.rows.length)} requests one by one, the summary counts all ${nf.format(j.requests)}` : ""}. `),
            el("button", { type: "button", class: "small", onclick: () => { limit += 50; drawRows(); } }, "Show 50 more")) : null);
        fitChips(table);
      };
      filter.addEventListener("change", () => { limit = 50; drawRows(); });
      // Trying the pending changes on these requests (W8).
      const tryNotice = el("div", { "aria-live": "polite" });
      const objectSel = el("select", { name: "object" }, option("global", "Every application"));
      api("/api/applications?range=all").then((a) => {
        append(objectSel, a.applications.filter((x) => x.running).map((x) => option("app:" + x.name, x.name)));
        if (params.get("try")) objectSel.value = params.get("try");
      }).catch(() => {});
      const tryIt = async () => {
        refill(tryNotice, el("p", { class: "muted" }, "Running the requests twice: with the configuration as it is, and with the pending changes…"));
        try {
          const t = await send("/api/analyse/try", { object: objectSel.value });
          refill(tryNotice, el("div", { class: "preview stack" },
            el("p", {}, `Of the ${nf.format(t.requests)} requests ${t.reach === "every application" ? "" : "of " + t.reach + " "}in these files, `,
              el("strong", {}, nf.format(t.alerts_before)), " are alerts now and ", el("strong", {}, nf.format(t.alerts_after)), " would be with the pending changes for ", t.reach, ": ",
              `${nf.format(t.added)} more, ${nf.format(t.removed)} fewer.`),
            t.examples.length ? el("div", { class: "table-wrap" }, el("table", { class: "wide" },
              el("thead", {}, el("tr", {}, ["File", "Request", "Score now", "Score after", "", "Rules"].map((h) => el("th", {}, h)))),
              el("tbody", {}, t.examples.map((x) => el("tr", {}, el("td", { class: "mono" }, x.source), el("td", { class: "mono wrap" }, x.path), el("td", {}, String(x.before)), el("td", {}, String(x.after)),
                el("td", {}, x.alert ? "becomes an alert" : "no longer an alert"), el("td", {}, chips(x.rules, (id) => "/rules/" + id, 4))))))) : null));
        } catch (err) {
          if (err.message !== "login required") refill(tryNotice, banner("error", "Not tried.", err.message));
        }
      };
      refill(resultBox,
        j.error ? banner("error", "The analysis did not finish.", j.error) : null,
        j.stopped ? banner("warning", "Stopped.", `${nf.format(j.requests)} of ${nf.format(j.total)} requests were analysed before the stop.`) : null,
        card(`${j.files.length} ${j.files.length === 1 ? "file" : "files"}, ${nf.format(j.requests)} requests, with ${j.mix ? "the mix " + j.mix : j.config}`,
          kv([["Started", `${fmtTime(j.started)} by ${analysedBy(j)}`],
            ...(j.mix ? [["Rules", `the mix ${j.mix} of ${j.config}: ${count(j.mix_rules, "rule")}, at every level, for every request`]]
              : [["Level", j.level ? String(j.level) : "as configured"], ["Application", j.application || "by Host and path"]]),
            ["Alerts", nf.format(j.alerts)], ["Expectations not met", nf.format(j.unmet)],
            ["Records", j.record_run ? [`${nf.format(j.written)} written as run `, el("code", {}, j.record_run.slice(0, 8)), j.write === "replay" ? ", a replay on the requests' own times" : ", at the time of the analysis"] : "none written"]]),
          j.summary.length ? el("div", { class: "table-wrap" }, el("table", { class: "wide summary" },
            el("thead", {}, el("tr", {}, head.map((h, i) => el("th", { class: i >= 2 ? "num" : "" }, h)))),
            el("tbody", {}, j.summary.map((g) => line(g.source, g.rule_status, g)), j.summary.length > 1 ? line("total", "", total, true) : null))) : null,
          el("p", { class: "muted" }, "Flagged: the score reached the threshold. Failed: a CRS test's expectation was not met although the whole request was inspected; not inspected: the body could not be read." +
            (prof ? " Profile: requests with a profile finding; unknown path: of these, paths no endpoint takes; p. alerts: alerts because of a profile in alert mode; no app: requests of no application." : "")),
          j.notes && j.notes.length ? el("ul", { class: "plain notes" }, j.notes.map((n) => el("li", { class: "muted" }, sentence(n)))) : null,
          j.mix_id && j.user === me ? el("div", { class: "button-row" }, goLink("/sandbox?" + query({ mix: j.mix_id }), "The mix in the sandbox")) : null),
        card("Each request", el("div", { class: "inline-form" }, formRow("Show", filter)), table),
        card("Try pending changes on these requests",
          el("p", { class: "muted" }, "The preview of a change works it out from the records; a change that adds detection (a higher level, a rule back on, new CRS settings) needs requests. Here these requests run with the configuration as it is and as the pending changes would make it."),
          el("div", { class: "inline-form" }, formRow("Pending changes for", objectSel), el("button", { type: "button", class: "small", onclick: tryIt }, "Try them")), tryNotice));
      drawRows();
    };

    replace(el("div", { class: "stack" }, notice,
      card("What to analyse",
        el("div", { class: "form-grid analyse-form" },
          formRow("From", source), fileRow, folderRow, rulesRow, configRow, levelRow, appRow, writeRow),
        el("div", { class: "form-actions" }, start)),
      status, resultBox), false);
    load();
  }

  // ---- Monitor › Clients and Endpoints (W23) ----

  // listPage runs a list page with the period and the application filter
  // (W1); draw turns the answer into the view.
  function listPage(path, draw) {
    const form = document.getElementById("filters");
    let app = new URLSearchParams(location.search).get("app") || "";
    const address = () => location.pathname + "?" + query({ range: period.value, app });
    const showApps = appFilter(form, app, (v) => { app = v; history.replaceState(null, "", address()); view.classList.add("loading"); run(); });
    const run = every(async () => {
      const url = path + "?" + query({ range: period.value, app });
      const d = await api(url);
      showApps(d.applications || []);
      if (same(url, d)) return;
      draw(d, { range: period.value, app });
    });
    period.onChange(() => { history.replaceState(null, "", address()); view.classList.add("loading"); run(); });
  }

  function clientsPage() {
    listPage("/api/clients", (d, f) => {
      const alerts = (ip, extra) => "/alerts?" + query({ range: f.range, app: f.app, ip, ...extra });
      replace(el("div", { class: "stack" },
        card(null, d.rows.length ? [el("div", { class: "table-wrap" }, el("table", { class: "wide" },
          el("thead", {}, el("tr", {}, [["Client", ""], ["Alerts", "num"], ["Records", "num"], ["First", ""], ["Last", ""], ["Applications", ""], ["Attack groups", ""], ["Marked", ""]].map(([h, c]) => el("th", { class: c }, h)), goHead())),
          el("tbody", {}, d.rows.map((c) => { const page = "/clients/" + encodeURIComponent(c.ip) + "?" + query({ range: f.range }); return linkedRow(page, null,
            el("td", { class: "mono" }, el("a", { class: "row-link", href: page }, c.ip)),
            el("td", { class: "num" }, c.alerts ? el("a", { href: alerts(c.ip, {}) }, nf.format(c.alerts)) : "0"),
            el("td", { class: "num" }, el("a", { href: alerts(c.ip, { kind: "all" }) }, nf.format(c.records))),
            el("td", { class: "nowrap" }, fmtTime(c.first)),
            el("td", { class: "nowrap" }, ago(c.last)),
            el("td", {}, c.applications.map(appName).join(", ")),
            el("td", {}, chips(c.groups, null, 2)),
            el("td", { class: "nowrap" }, [c.real_attacks ? `${nf.format(c.real_attacks)} real attack` : "", c.false_positives ? `${nf.format(c.false_positives)} false positive` : ""].filter(Boolean).join(", ") || "–")); })))),
          d.total > d.rows.length ? el("p", { class: "muted" }, `The first ${d.rows.length} of ${nf.format(d.total)} addresses.`) : null]
          : el("p", { class: "empty" }, "No recorded request has a client address in this period."))));
    });
  }

  function endpointsPage() {
    listPage("/api/endpoints", (d, f) => {
      replace(el("div", { class: "stack" },
        card(null, d.rows.length ? [el("div", { class: "table-wrap" }, el("table", { class: "wide" },
          el("thead", {}, el("tr", {}, [["Request", ""], ["Application", ""], ["Alerts", "num"], ["Records", "num"], ["Clients", "num"], ["Attack groups", ""], ["False positives", "num"], ["Last", ""]].map(([h, c]) => el("th", { class: c }, h)))),
          el("tbody", {}, d.rows.map((e) => el("tr", {},
            el("td", {}, el("span", { class: "clip", title: e.method + " " + e.path }, el("span", { class: "mono" }, e.method + " "), e.path)),
            el("td", {}, e.application === "none" ? appName("none") : el("a", { href: appLink(e.application) }, e.application)),
            el("td", { class: "num" }, nf.format(e.alerts)),
            el("td", { class: "num" }, nf.format(e.records)),
            el("td", { class: "num" }, nf.format(e.clients)),
            el("td", {}, chips(e.groups, null, 2)),
            el("td", { class: "num" }, nf.format(e.false_positives)),
            el("td", { class: "nowrap" }, ago(e.last))))))),
          d.total > d.rows.length ? el("p", { class: "muted" }, `The first ${d.rows.length} of ${nf.format(d.total)}.`) : null]
          : el("p", { class: "empty" }, "Nothing recorded in this period."))));
    });
  }

  function clientPage() {
    const ip = body.dataset.id;
    const run = every(async () => {
      const range = period.value;
      const url = "/api/clients/" + encodeURIComponent(ip) + "?" + query({ range });
      const c = await api(url);
      if (same(url, c)) return;
      const alerts = (extra) => "/alerts?" + query({ range, ip, kind: "all", ...extra });
      const pick = (from, to) => location.assign("/alerts?" + query({ kind: "all", ip, from: toDate(from).toISOString(), to: to.toISOString() }));
      replace(el("div", { class: "stack" },
        el("div", { class: "tiles" },
          tile("Alerts", c.alerts, c.last ? "last " + ago(c.last) : "", true),
          tile("Records", c.records, c.first ? "since " + fmtTime(c.first) : ""),
          tile("Marked real attack", c.verdicts.real_attack || 0, ""),
          tile("Marked false positive", c.verdicts.false_positive || 0, "")),
        headedCard("Records over time", c.records ? viewAll(alerts({}), "View all records") : null,
          el("div", { class: "legend" }, el("span", { class: "key" }, el("span", { class: "swatch alerts" }), "Alerts"), el("span", { class: "key" }, el("span", { class: "swatch others" }), "Records below the threshold")),
          c.records ? columns(c, pick, false) : el("p", { class: "empty" }, "Nothing from this address in this period."),),
        c.records ? el("div", { class: "grid-2x2" },
          card("Paths", toplist(c.top_paths, (i) => el("span", { class: "mono" }, i.key))),
          card("Rules", toplist(c.top_rules, (i) => [el("strong", {}, i.key), " ", i.label], (i) => "/rules/" + i.key)),
          card("Attack groups", toplist(c.top_groups, (i) => i.key, (i) => alerts({ group: i.key }))),
          card("Applications", toplist(c.applications, (i) => appName(i.key), (i) => alerts({ app: i.key })))) : null,
        c.user_agents.length ? card("User-Agents", toplist(c.user_agents, (i) => el("span", { class: "mono" }, i.key))) : null));
    });
    period.onChange(() => { history.replaceState(null, "", location.pathname + "?" + query({ range: period.value })); view.classList.add("loading"); run(); });
  }

  // ---- System › Records (W19) ----

  function recordsPage() {
    const notice = el("div", { "aria-live": "polite" });
    every(async () => {
      const p = await api("/api/records-page");
      if (same("/api/records-page", p)) return;
      const total = p.files.reduce((n, f) => n + f.size, 0);
      const runSel = el("select", { name: "run" }, p.runs.map((r) => el("option", { value: r.run }, `${r.run.slice(0, 8)} · ${r.kind} · started ${fmtTime(r.started)} · ${nf.format(r.records)} records`)));
      const before = el("input", { type: "date", name: "before" });
      const reason = el("input", { name: "reason", placeholder: "Why? The change log keeps it", maxlength: 1000, autocomplete: "off" });
      const password = el("input", { type: "password", name: "password", placeholder: "Your password", autocomplete: "current-password" });
      const del = async (what) => {
        const label = what.run ? `the run ${what.run.slice(0, 8)}` : `every record older than ${what.before}`;
        if (!window.confirm(`Delete ${label}? Deleted records can't be brought back.`)) return;
        try {
          const a = await send("/api/records/delete", Object.assign({ reason: reason.value.trim(), password: password.value }, what.run ? { run: what.run } : { before: new Date(what.before + "T00:00:00").toISOString() }));
          password.value = "";
          refill(notice, banner("success", `${nf.format(a.lines)} lines deleted.`, "The change log keeps the deletion."));
        } catch (err) {
          if (err.message !== "login required") refill(notice, banner("error", "Nothing was deleted.", err.message));
        }
      };
      const st = p.settings;
      replace(el("div", { class: "stack" }, notice,
        card("Kept now", kv([
          ["Folder", el("code", {}, p.dir)],
          ["Files", `${p.files.length}, ${bytes(total)} together`],
          ["Runs", nf.format(p.runs.length)],
          ["How long records are kept", st ? `files of ${st.max_file_mb} MB, the newest ${st.keep_files} kept` + (st.max_age_days ? `; full files closed more than ${st.max_age_days} days ago are deleted` : "; no age limit") : "the IDS's configuration is not known to the dashboard"],
          ["How long marks are kept", p.marks_max_age_days ? `the marks of alerts older than ${p.marks_max_age_days} days are dropped once a day` : `forever: ${nf.format(p.marks)} marked records, each keeping its alert's client address (C6)`]]),
          brief("Size and age limits are set under Settings.", "Records are kept by size and age under Settings for every application, where ids-live applies them; the marks' age is a setting of the dashboard, under Dashboard settings."),
          el("div", { class: "table-wrap" }, el("table", {},
            el("thead", {}, el("tr", {}, el("th", {}, "File"), el("th", { class: "num" }, "Size"), el("th", {}, "Last written"))),
            el("tbody", {}, p.files.map((f) => el("tr", {}, el("td", { class: "mono" }, f.name), el("td", { class: "num" }, bytes(f.size)), el("td", {}, fmtTime(f.modified)))))))),
        card("Runs", el("div", { class: "table-wrap" }, el("table", { class: "wide" },
          el("thead", {}, el("tr", {}, [["Run", ""], ["Kind", ""], ["Started", ""], ["Records", "num"], ["Alerts", "num"], ["Oldest record", ""], ["Newest record", ""]].map(([h, c]) => el("th", { class: c }, h)))),
          el("tbody", {}, p.runs.map((r) => el("tr", {},
            el("td", { class: "mono" }, r.run.slice(0, 8)),
            el("td", {}, r.kind),
            el("td", { class: "nowrap" }, fmtTime(r.started)),
            el("td", { class: "num" }, nf.format(r.records)),
            el("td", { class: "num" }, nf.format(r.alerts)),
            el("td", { class: "nowrap" }, r.oldest ? fmtTime(r.oldest) : "–"),
            el("td", { class: "nowrap" }, r.newest ? fmtTime(r.newest) : "–"))))))),
        card("Export", el("p", { class: "muted" }, "Every record kept, or those the alerts list's filters choose, with the Export links there."),
          el("div", { class: "button-row" }, el("a", { class: "button small", href: "/api/export?" + query({ format: "csv", kind: "all", range: "all" }) }, "All records as CSV", icon("download")),
            el("a", { class: "button small", href: "/api/export?" + query({ format: "jsonl", kind: "all", range: "all" }) }, "All records as JSON Lines", icon("download")))),
        adminRole ? card("Delete records",
          p.busy ? banner("warning", "ids-live is running.", "It writes the records folder, so nothing can be deleted while it runs: stop it first with systemctl stop ids-live where it is installed, scripts/ids-live-ctl stop otherwise.") : null,
          brief("Deleting can't be undone.", "Marks of deleted records stay, with their alert's summary, until their age runs out."),
          el("div", { class: "form-grid" }, formRow("Reason", reason), formRow("Your password", password)),
          p.runs.length ? el("div", { class: "inline-form" }, formRow("A run", runSel), el("button", { type: "button", class: "small danger", onclick: () => del({ run: runSel.value }) }, "Delete this run", icon("trash-can"))) : null,
          el("div", { class: "inline-form" }, formRow("Everything older than", before), el("button", { type: "button", class: "small danger", onclick: () => { if (before.value) del({ before: before.value }); } }, "Delete older records", icon("trash-can")))) : null));
    });
  }

  // ---- Administration › Dashboard settings (W20) ----

  async function dashSettingsPage() {
    let p;
    try { p = await api("/api/dashboard-settings"); } catch (err) { if (err.message !== "login required") failed(err); return; }
    const notice = el("div", { "aria-live": "polite" });
    const idle = el("input", { type: "number", name: "idle", min: 1, max: 1440, value: p.session_idle_minutes });
    const marks = el("input", { type: "number", name: "marks", min: 0, max: 3650, value: p.marks_max_age_days || "", placeholder: "forever" });
    const configs = el("textarea", { name: "configs", rows: 4, spellcheck: "false" }, p.test_configs.join("\n"));
    const folder = el("input", { name: "folder", value: p.test_requests_dir, spellcheck: "false", placeholder: "none" });
    const names = el("textarea", { name: "names", rows: 3, spellcheck: "false", placeholder: "none" }, p.cert_names.join("\n"));
    const reason = el("input", { name: "reason", placeholder: "Why? The change log keeps it", maxlength: 1000, autocomplete: "off" });
    const password = el("input", { type: "password", name: "password", placeholder: "Your password", autocomplete: "current-password" });
    const save = el("button", { type: "button", class: "primary", onclick: async () => {
      try {
        const a = await send("/api/dashboard-settings", { session_idle_minutes: Number(idle.value), marks_max_age_days: Number(marks.value) || 0,
          test_configs: lines(configs.value), test_requests_dir: folder.value.trim(), cert_names: lines(names.value), reason: reason.value.trim(), password: password.value });
        password.value = "";
        refill(notice, banner("success", "Saved.", `Written to ${a.saved} and taken at once.` + (a.fingerprint ? ` The dashboard made a new certificate with the new names; its fingerprint is ${a.fingerprint}. Browsers ask to trust it again.` : "") +
          (a.certificate_error ? " The certificate could not be made: " + a.certificate_error : "")));
      } catch (err) {
        if (err.message !== "login required") refill(notice, banner("error", "Not saved.", err.message));
      }
    } }, "Save the dashboard settings");
    replace(el("div", { class: "stack" }, notice,
      card("Settings",
        el("div", { class: "form-grid analyse-form" },
          formRow("Idle time, minutes", idle, "A login ends after this long without use."),
          formRow("Marks kept, days", marks, ["Older marks are dropped once a day; empty keeps them.", "The marks of alerts older than this are dropped once a day. Each mark keeps its alert's client address (C6)."]),
          formRow("Test tab configurations", configs, "Product configurations, one per line; relative paths start at the folder of the configuration file."),
          formRow("Example folder", folder, "Request files that the Test tab and Analyse files offer."),
          formRow("Extra certificate names", names, p.own_cert ? ["One per line; a new certificate is made at once.", "Names and addresses the dashboard's own certificate should carry too, such as an address it is reached at through a VPN."] : ["Not used: the certificate files are given.", "The dashboard serves certificate files given in its configuration, so it makes no certificate of its own."])),
        el("div", { class: "form-grid" }, formRow("Reason", reason), formRow("Your password", password)),
        el("div", { class: "form-actions" }, save)),
      card("In the configuration file, changed by hand", kv([
        ["File", el("code", {}, p.file)],
        ["Address", el("code", {}, p.listen)],
        ["Certificate", p.own_cert ? ["its own, ", el("code", { class: "wrap" }, p.fingerprint)] : "certificate files of the configuration"],
        ["Names it carries", p.cert_names_on.join(", ")],
        ["Records folder", el("code", {}, p.records_dir)],
        ["State folder", el("code", {}, p.state_dir)],
        ["The IDS's configuration", p.ids_config ? el("code", {}, p.ids_config) : "not named (ids_config): changes to the IDS are off"]]),
        brief("Changed in the file; then start the dashboard again.", "These stay on the command line on purpose (W21): with a wrong address or certificate, nobody could reach this page to put it right."))), false);
  }

  // settingsPage is System › Settings: the settings for every application
  // (W4), on one page, each control naming its reach (W5).
  function settingsPage() {
    changesPanel("global", document.getElementById("changes"));
    alertsOutCard(document.getElementById("alerts-out-box"));
    const notice = el("div", { "aria-live": "polite" });
    every(async () => {
      const p = await api("/api/settings");
      if (same("/api/settings", p)) return;
      if (p.file) aboutText(`These settings are for every application, from the configuration ${p.file}. An application's own paranoia level, mode and exceptions are on its page and win over these.`);
      if (!p.configured || p.error) {
        replace(card(null, banner("warning", "The settings can't be shown.", p.error)));
        return;
      }
      const can = adminRole;
      const add = (label, make) => can ? el("button", { type: "button", class: "small", onclick: () => { const ch = make(); if (ch) addChange("global", ch, notice); } }, label) : null;
      const num = (name, value, help, min, max) => el("input", { name, type: "number", value: value || "", min, max, placeholder: help, disabled: !can, inputmode: "numeric" });
      // Rule files
      const boxes = p.rule_files.map((f) => el("input", { type: "checkbox", checked: f.on, disabled: !can || (f.needed && f.on), "aria-label": f.name }));
      const filesTable = el("div", { class: "table-wrap" }, el("table", { class: "wide" },
        el("thead", {}, el("tr", {}, el("th", {}, "Loaded"), el("th", {}, "File"), el("th", { class: "num" }, "Rules"), el("th", {}, ""))),
        el("tbody", {}, p.rule_files.map((f, i) => el("tr", {},
          el("td", {}, boxes[i]),
          el("td", { class: "mono" }, f.name),
          el("td", { class: "num" }, f.on ? nf.format(f.rules) : "–"),
          el("td", { class: "muted" }, f.needed ? "needed: without it CRS does not work" : ""))))));
      // Levels
      const level = el("select", { name: "default-level", disabled: !can }, [1, 2, 3, 4].map((n) => el("option", { value: String(n) }, `Level ${n}`)));
      level.value = String(p.default_level);
      const upTo = (n) => Object.entries(p.rules_at_level).filter(([l]) => Number(l) >= 1 && Number(l) <= n).reduce((sum, [, c]) => sum + c, 0);
      const own = Object.entries(p.own_levels);
      // Rules off for everyone
      const exId = el("input", { name: "exclude-rule", inputmode: "numeric", placeholder: "Rule number", size: 10, disabled: !can });
      const exReason = el("input", { name: "exclude-reason", placeholder: "Why? It is shown on the rule's page", maxlength: 1000, disabled: !can });
      // Analysis
      const limit = num("body-limit", p.body_limit ? Math.round(p.body_limit / 1024) : "", `${nf.format(Math.round(p.body_limit_default / 1024))} kB, the default`, 1, Math.floor(p.body_limit_max / 1024));
      const require = el("input", { type: "checkbox", name: "require-profile", checked: p.require_profile, disabled: !can });
      // Records
      const r = p.records, rd = p.records_defaults;
      const maxFile = r ? num("max-file", r.max_file_mb, rd.max_file_mb + " MB, the default", 1, 1024) : null;
      const keep = r ? num("keep-files", r.keep_files, rd.keep_files + ", the default", 1, 1000) : null;
      const full = r ? el("input", { type: "checkbox", name: "full-requests", checked: r.full_requests, disabled: !can }) : null;
      const secrets = r ? el("input", { name: "secret-names", value: (r.secret_names || []).join(", "), placeholder: "none besides the built-in ones", disabled: !can }) : null;
      const maxAge = r ? num("max-age", r.max_age_days, "no age limit", 0, 3650) : null;
      // Live input
      const l = p.live, ld = p.live_defaults;
      const workers = num("workers", l.workers, ld.workers + ", the default", 1, 64);
      const qCopies = num("queue-copies", l.queue_copies, nf.format(ld.queue_copies) + ", the default", 1, 1000000);
      const qMB = num("queue-mb", l.queue_mb, ld.queue_mb + " MB, the default", 1, 4096);
      const frame = num("frame-mb", l.max_frame_mb, ld.max_frame_mb + " MB, the default", 1, 1024);
      const n = (input, fallback) => Number(input.value) || fallback;
      const f1 = p.format >= 1;
      const current = p.rule_set ? p.rule_set.split(" ").pop() : "";
      const others = (p.rule_set_versions || []).filter((v) => v !== current);
      const version = others.length ? el("select", { name: "rule-set-version", disabled: !can }, others.map((v) => el("option", { value: v }, v))) : null;
      const ruleSetCard = f1 ? card("Rule set, for every application",
        kv([["Rule set", el("code", {}, p.rule_set || "–")], ["Policy", el("code", {}, p.policy)]]),
        brief("A policy of format 1 names its rule set by version; its files are not chosen one by one.", "It loads crs-setup.conf.example, the policy's own setup files, and every REQUEST file of the rule set in name order. A group or tag of rules is turned off below, as an exception."),
        version ? el("div", { class: "inline-form" }, formRow("Another version on this machine", version),
          add("Change the version for every application", () => ({ kind: "rule_set", rule_set: version.value })))
          : el("p", { class: "muted" }, "No other version of the rule set is on this machine; a new one goes beside it, as coreruleset-<version>."),
        version ? el("p", { class: "muted" }, "The change's preview has the upgrade report: the rules new, gone and changed, what the engine can't run, and the exceptions and settings to look at. Nothing changes before it is applied.") : null,
        el("div", { class: "table-wrap" }, el("table", { class: "wide" },
          el("thead", {}, el("tr", {}, el("th", {}, "File"), el("th", { class: "num" }, "Rules"))),
          el("tbody", {}, p.rule_files.map((f) => el("tr", {}, el("td", { class: "mono" }, f.name), el("td", { class: "num" }, nf.format(f.rules))))))))
        : card("Rule files, for every application", filesTable,
          el("div", { class: "form-actions" }, add("Load the checked rule files for every application", () => ({ kind: "files", files: p.rule_files.filter((f, i) => boxes[i].checked).map((f) => f.path) }))));
      const noMachine = f1 && !p.machine ? el("p", { class: "muted" }, "The dashboard's ids_config names the policy alone, which has no records or live settings; they are in its machine file. Name the machine file in ids_config to change them here.") : null;
      replace(el("div", { class: "stack" }, notice,
        ruleSetCard,
        card("Paranoia level",
          el("div", { class: "form-grid" },
            formRow("Default level", level, ["For requests of no application and applications without their own.", `Level 1 runs ${nf.format(upTo(1))} rules, 2 runs ${nf.format(upTo(2))}, 3 runs ${nf.format(upTo(3))}, 4 runs ${nf.format(upTo(4))}.`]),
            add("Set the default level (for requests of no application and applications without their own)", () => ({ kind: "default_level", level: Number(level.value) }))),
          own.length ? el("p", { class: "muted" }, "With a level of their own: " + own.map(([a, v]) => `${a} (${v})`).join(", ") + ".") : el("p", { class: "muted" }, "No application has a level of its own.")),
        card("Rules off for every application",
          p.excluded.length ? el("ul", { class: "plain entries" }, p.excluded.map((ex) => el("li", {}, el("div", {}, el("a", { href: "/rules/" + ex.id }, String(ex.id)), ex.msg ? " " + ex.msg : ""), el("div", { class: "sub" }, reasonText(ex.reason)),
            add(`Back on for every application`, () => ({ kind: "include", rule: ex.id }))))) : el("p", { class: "muted" }, "None."),
          can ? el("div", { class: "inline-form" }, formRow("Rule", exId), formRow("Reason", exReason),
            add("Switch off for every application", () => ({ kind: "exclude", rule: Number(exId.value), reason: exReason.value.trim() }))) : null),
        p.ml ? mlGlobalCard(p.ml, add, can) : null,
        f1 ? exceptionsCard("global", "Other exceptions for every application",
          ["The policy's exceptions besides a rule off: a group or tag, places skipped, rules tried out, CRS settings.", "They apply to every request, of every application and of none. An application's own setting wins over one given here."],
          p.exceptions, { settings: p.settings, none: "None." }) : null,
        card("Analysis",
          el("div", { class: "form-grid" },
            formRow("Body limit, kB", limit, ["How much of each body is inspected; empty for the default.", "The rest of a longer body is not inspected, and the request is marked partly inspected."]),
            add("Set the body limit for every application", () => ({ kind: "body_limit", number: limit.value ? Number(limit.value) * 1024 : 0 })),
            el("label", { class: "check-row" }, require, " A request of no application gets a no_profile finding (require_profile)"),
            add("Set it for every request of no application", () => ({ kind: "require_profile", on: require.checked })))),
        card("Records",
          noMachine ? noMachine : r ? [kv([["Folder", el("code", {}, r.dir)]]), el("p", { class: "muted" }, "The folder stays in the configuration file: the IDS and the dashboard both depend on it."),
            el("div", { class: "form-grid" },
              formRow("File size, MB", maxFile, "When the current file reaches it, a new one starts."),
              formRow("Files kept", keep, "Older files are deleted, the current one included in the count."),
              formRow("Days kept", maxAge, "Full files closed longer ago are deleted, once a day; empty for no age limit."),
              el("label", { class: "check-row" }, full, " Full requests: an alert's record keeps every header and the body (more personal data)"),
              formRow("Extra secret names", secrets, ["Parameters whose values are masked, separated by commas.", "Besides password, token, session and the other names built in."])),
            el("div", { class: "form-actions" }, add("Set the records settings", () => ({ kind: "records", records: { max_file_mb: n(maxFile, rd.max_file_mb), keep_files: n(keep, rd.keep_files), full_requests: full.checked, secret_names: lines(secrets.value), max_age_days: Number(maxAge.value) || 0 } })))]
            : el("p", { class: "muted" }, "The configuration has no records section, so it names no records folder; ids-live is then given one with -records.")),
        noMachine ? card("Live input", noMachine.cloneNode(true)) : card("Live input",
          kv([["Socket", l.socket ? el("code", {}, l.socket) : "not in the configuration; ids-live is given one with -socket"]]),
          brief(["Taken when ids-live starts again: ", el("code", {}, "systemctl restart ids-live"), " or ", el("code", {}, "scripts/ids-live-ctl restart"), "."], "The queue and the workers are made at ids-live's start. The socket stays in the configuration file, as Caddy's side names it too."),
          el("div", { class: "form-grid" },
            formRow("Workers", workers, "Copies analysed at the same time; more take more of the server's CPU."),
            formRow("Queue, copies", qCopies, "Copies that may wait; past it they are dropped and counted as gaps."),
            formRow("Queue, MB", qMB, "The same limit in memory."),
            formRow("Largest copy, MB", frame, "The copier cuts a copy's body to fit.")),
          el("div", { class: "form-actions" }, add("Set the live input settings", () => ({ kind: "live", live: { workers: n(workers, ld.workers), queue_copies: n(qCopies, ld.queue_copies), queue_mb: n(qMB, ld.queue_mb), max_frame_mb: n(frame, ld.max_frame_mb) } }))))));
    });
  }

  // ---- Alerts sent out (docs/alerts/development-plan-alerts-out.md, section 11) ----

  // The facilities a syslog destination may use, and the defaults of a
  // destination's settings (internal/alerts/config.go).
  const facilities = ["local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7", "user", "daemon", "auth", "authpriv", "security"];
  const alertDefaults = {
    syslog: { transport: "tls", format: "json", facility: "local0", form: "record", per_minute: 0, max_bytes: { tls: 8192, tcp: 8192, udp: 1452 } },
    webhook: { body: "json", form: "summary", per_minute: 30, max_bytes: 20480 },
  };

  // destFilters says what a destination's filter lets through.
  function destFilters(d) {
    const f = d.only;
    if (!f) return "everything";
    const parts = [];
    if (f.types && f.types.length) parts.push(f.types.join(", "));
    if (f.applications && f.applications.length) parts.push("of " + f.applications.join(", "));
    if (f.score_from) parts.push(`score ${f.score_from} or more`);
    return parts.length ? parts.join("; ") : "everything";
  }

  // destState is a destination's state, as ids-alerts writes it.
  function destState(row, running) {
    const st = row.state;
    if (row.waits) return el("div", {}, el("div", {}, el("span", { class: "badge off" }, "Waits")), row.waits);
    if (!st) return el("span", { class: "muted" }, running ? "nothing sent yet" : "–");
    return el("div", {},
      st.last_error ? el("div", {}, el("div", {}, el("span", { class: "badge failing" }, st.error_since ? `Fails since ${fmtTime(st.error_since)}` : "Last error")), el("div", { class: "wrap" }, st.last_error)) : null,
      el("div", {}, st.last_sent ? `Last sent ${fmtTime(st.last_sent)} (${ago(st.last_sent)})` : "Nothing sent yet"),
      el("div", { class: "sub" }, `${nf.format(st.sent)} sent, ${nf.format(st.waiting)} waiting, ${nf.format(st.not_sent)} not sent`));
  }

  // alertsOutCard is the Settings page's card of the destinations
  // ids-alerts sends alerts and health events to: their state, and for an
  // admin the forms that add, change and remove them as pending changes,
  // and the test button. It reads its data on its own, every few seconds;
  // an open form is left alone.
  function alertsOutCard(box) {
    if (!box) return;
    const notice = el("div", { "aria-live": "polite" });
    const head = el("div", { class: "stack" });
    const table = el("div", {});
    const form = el("div", {});
    let key = "", data = null;
    const testing = new Set();

    const test = async (name) => {
      testing.add(name);
      draw(data);
      try {
        const a = await send("/api/alerts-out/test", { name });
        refill(notice, banner(a.sent ? "success" : "error", `Test to ${name}: ${a.sent ? "sent" : "not sent"}.`, a.result));
      } catch (err) {
        if (err.message !== "login required") refill(notice, banner("error", `Test to ${name}: not sent.`, err.message));
      }
      testing.delete(name);
      draw(data);
    };
    const remove = (name) => {
      if (!window.confirm(`Remove the destination ${name}? It goes to the pending changes; when they are applied, its secrets are deleted and its place in the records is forgotten.`)) return;
      addChange("global", { kind: "alerts_remove", name }, notice);
    };

    const draw = (a) => {
      if (!a.configured) {
        refill(head, el("p", { class: "muted" }, "The alerts sent out are set in the machine file. ", a.why || ""));
        refill(table);
        return;
      }
      const n = a.destinations.length;
      refill(head,
        a.problem ? banner("error", "ids-alerts says something is wrong.", a.problem) : null,
        n && !a.running ? banner("warning", "ids-alerts is not running.", `Nothing is sent: ${a.state_error || "it has not written its state"}. Where the IDS is installed: systemctl status ids-alerts.`) : null,
        a.secrets_error ? banner("error", "The secrets file can't be read.", a.secrets_error) : null,
        kv([
          ["ids-alerts", a.running ? `runs${a.version ? ", version " + a.version : ""}; its state was written ${fmtTime(a.written)}` : n ? "not running" : "waits for a destination"],
          ["Events name this machine", a.host + (a.hostname ? "" : " (its own name)")],
          ["Links in events lead to", a.dashboard_url || "nowhere: no dashboard address is set"],
          ["Machine file", el("code", {}, a.machine_file)],
          ["Secrets file", el("code", {}, a.secrets_file)]]),
        a.admin ? el("div", { class: "form-actions" },
          el("button", { type: "button", class: "small", onclick: () => openSection(a) }, "Change the links and the machine's name"),
          el("button", { type: "button", class: "small", onclick: () => openForm(null) }, "Add a destination", icon("add"))) : null,
        // A message starts with a program's name, in lower case: it is
        // given as is.
        a.open.map((p) => banner("warning", `Health: ${p.check}${p.destination ? " of " + p.destination : ""}, since ${fmtTime(p.since)}.`, [p.message])));
      refill(table, n ? el("div", { class: "table-wrap" }, el("table", { class: "wide alerts-out" },
        el("thead", {}, el("tr", {}, ["Name", "Sends", "Address", "Gets", "Secrets", "State"].map((h) => el("th", {}, h)), a.admin ? el("th", {}, "") : null)),
        el("tbody", {}, a.destinations.map((row) => {
          const d = row.destination, sys = d.kind === "syslog";
          const def = alertDefaults[d.kind] || {};
          const per = d.per_minute === undefined || d.per_minute === null ? def.per_minute : d.per_minute;
          return el("tr", {},
            el("td", { class: "mono" }, d.name),
            el("td", {}, el("div", {}, sys ? `syslog over ${d.transport || def.transport}` : "webhook"),
              el("div", { class: "sub" }, sys ? `${d.format || def.format}, ${d.facility || def.facility}, ${d.form || def.form} form` : `${d.body || def.body} body, ${d.form || def.form} form`)),
            el("td", { class: "mono" }, row.where),
            el("td", {}, el("div", {}, destFilters(d)), el("div", { class: "sub" }, per ? `at most ${nf.format(per)} ${per === 1 ? "alert" : "alerts"} a minute` : "no limit a minute")),
            el("td", {}, row.secrets.length ? row.secrets.map((s) => el("div", { class: "nowrap" }, `${s.label}: ${s.set ? (s.count > 1 ? s.count + " set" : "set") : "not set"}`)) : el("span", { class: "muted" }, "none needed")),
            el("td", { class: "state" }, destState(row, a.running)),
            a.admin ? el("td", {}, el("div", { class: "item-actions stacked" },
              el("button", { type: "button", class: "small", onclick: () => openForm(row) }, "Change"),
              el("button", { type: "button", class: "small", onclick: () => remove(d.name) }, "Remove"),
              el("button", { type: "button", class: "small", disabled: testing.has(d.name), onclick: () => test(d.name) }, testing.has(d.name) ? "Sending…" : "Send a test"))) : null);
        }))))
        : el("p", { class: "empty" }, "No destination yet: alerts stay on this machine, in the records and on this dashboard."));
    };

    // openSection is the form of the section's own settings.
    const openSection = (a) => {
      const url = el("input", { name: "dashboard-url", value: a.dashboard_url || "", placeholder: "https://ids.example.org:8443", autocomplete: "off" });
      const host = el("input", { name: "hostname", value: a.hostname || "", placeholder: `${a.host}, this machine's own name`, autocomplete: "off" });
      refill(form, el("div", { class: "stack alerts-form" },
        el("h3", {}, "Links and the machine's name"),
        el("div", { class: "form-grid" },
          formRow("Dashboard's address", url, "Where people reach this dashboard; events link to their alert there. Empty: no link."),
          formRow("This machine's name in events", host, "Empty: the machine's own name.")),
        el("div", { class: "form-actions" },
          el("button", { type: "button", class: "primary", onclick: async () => {
            if (await addChange("global", { kind: "alerts_section", alerts_section: { dashboard_url: url.value.trim(), hostname: host.value.trim() } }, notice)) refill(form);
          } }, "Add to the pending changes"),
          el("button", { type: "button", onclick: () => refill(form) }, "Cancel"))));
      url.focus();
    };

    // openForm is the form of a destination: a new one when row is null.
    const openForm = (row) => {
      const d = row ? row.destination : { kind: "syslog" };
      const has = (name) => row ? row.secrets.find((s) => s.name === name) : null;
      const field = (name, value, attrs) => el("input", Object.assign({ name, value: value === undefined || value === null ? "" : String(value), autocomplete: "off" }, attrs || {}));
      const choice = (name, options, value) => {
        const s = el("select", { name }, options.map(([v, t]) => el("option", { value: v }, t)));
        s.value = value;
        return s;
      };
      const name = field("name", d.name, { placeholder: "siem", maxlength: 64, disabled: !!row });
      const kind = choice("kind", [["syslog", "Syslog: a SIEM or log server"], ["webhook", "Webhook: a chat or an HTTPS address"]], d.kind);
      kind.disabled = !!row;
      // Syslog
      const address = field("address", d.address, { placeholder: "siem.example.org:6514" });
      const transport = choice("transport", [["tls", "TLS (RFC 5425)"], ["tcp", "TCP, without TLS"], ["udp", "UDP, without TLS, best effort"]], d.transport || "tls");
      const format = choice("format", [["json", "RFC 5424 with JSON"], ["cef", "CEF"]], d.format || "json");
      const facility = choice("facility", facilities.map((f) => [f, f]), d.facility || "local0");
      const caFile = field("ca-file", d.ca_file, { placeholder: "the system's CAs" });
      const certFile = field("cert-file", d.cert_file, { placeholder: "none" });
      // Webhook
      const body = choice("body", [["json", "JSON: the event as it is"], ["chat", "Chat: one message (Slack, Mattermost, Discord, Teams)"]], d.body || "json");
      // Both
      const formSel = choice("form", [["", "the default"], ["summary", "Summary: no matched values, query or cookies"], ["record", "Record: the alert's record, masked as kept"]], d.form || "");
      const maxBytes = field("max-bytes", d.max_bytes, { type: "number", min: 1024, max: 1048576, inputmode: "numeric" });
      const perMinute = field("per-minute", d.per_minute, { type: "number", min: 0, max: 100000, inputmode: "numeric" });
      const maxAge = field("max-age", d.max_age_minutes, { type: "number", min: 1, max: 10080, placeholder: "60, the default", inputmode: "numeric" });
      const beat = field("heartbeat", d.heartbeat_minutes, { type: "number", min: 0, max: 1440, placeholder: "none", inputmode: "numeric" });
      const insecure = el("input", { type: "checkbox", name: "insecure", checked: !!d.insecure });
      const only = d.only || {};
      const types = ["alert", "summary", "health"].map((t) => el("input", { type: "checkbox", name: "type-" + t, checked: !only.types || !only.types.length || only.types.includes(t), "aria-label": t }));
      const apps = field("applications", (only.applications || []).join(", "), { placeholder: "every application" });
      const scoreFrom = field("score-from", only.score_from || "", { type: "number", min: 0, placeholder: "any score", inputmode: "numeric" });
      // Secrets: password fields; a key is read from its file, never shown.
      const secrets = { remove: [] };
      const secretBox = el("div", { class: "stack" });
      const urlInput = el("input", { type: "password", name: "webhook-url", autocomplete: "off", placeholder: "https://chat.example.org/hooks/…" });
      let replaceURL = !has("url") || !has("url").set;
      let key = null, keyName = "";
      const keyFile = el("input", { type: "file", name: "client-key", accept: ".pem,.key" });
      keyFile.addEventListener("change", async () => {
        const f = keyFile.files[0];
        key = f ? await f.text() : null;
        keyName = f ? f.name : "";
        drawSecrets();
      });
      const drawSecrets = () => {
        const web = kind.value === "webhook";
        const signing = has("signing_secrets");
        const parts = [];
        if (web) {
          parts.push(replaceURL ? formRow("Address", urlInput, ["The whole address, which is a secret: it is kept in the secrets file, and shown only by its host.", "A chat's incoming webhook address lets anyone who has it post into the channel. After saving it shows as set, with Replace."])
            : el("div", { class: "inline-form" }, el("span", {}, "Address: set"), el("button", { type: "button", class: "small", onclick: () => { replaceURL = true; drawSecrets(); urlInput.focus(); } }, "Replace")));
          const now = signing && signing.set ? `Signing secrets: ${signing.count} set` : "Signing secret: not set; requests are not signed";
          parts.push(el("div", { class: "inline-form" }, el("span", {}, secrets.signing_secret ? "Signing secret: a new one, shown below" : secrets.remove.includes("signing_secrets") ? "Signing secrets: removed" : now),
            el("button", { type: "button", class: "small", onclick: async () => {
              try {
                const made = await send("/api/alerts-out/signing-secret", {});
                secrets.signing_secret = made.secret;
                secrets.remove = secrets.remove.filter((r) => r !== "signing_secrets");
                drawSecrets();
              } catch (err) {
                if (err.message !== "login required") refill(notice, banner("error", "No signing secret made.", err.message));
              }
            } }, signing && signing.set ? "Make a new signing secret" : "Make a signing secret"),
            signing && signing.set && !secrets.signing_secret ? el("button", { type: "button", class: "small", onclick: () => { secrets.remove = ["signing_secrets"]; drawSecrets(); } }, "Remove the signing secrets") : null,
            signing && signing.count > 1 && !secrets.signing_secret ? el("button", { type: "button", class: "small", onclick: () => { secrets.remove = ["old_signing_secret"]; drawSecrets(); } }, "Remove the old one") : null));
          if (secrets.signing_secret) {
            parts.push(banner("info", "Give this signing secret to the receiver now.", "It is shown only this once; after saving, the dashboard says only that it is set."),
              el("pre", { class: "block secret-once" }, secrets.signing_secret), copyButton(secrets.signing_secret, "the signing secret"));
            if (signing && signing.set) {
              const keep = el("input", { type: "checkbox", name: "keep-old", checked: secrets.keep_old !== false, onchange: (e) => { secrets.keep_old = e.target.checked; } });
              secrets.keep_old = keep.checked;
              parts.push(el("label", { class: "check-row" }, keep, " Keep signing with the old one too, while the receiver changes over (Standard Webhooks)"));
            }
          }
        } else {
          const k = has("client_key_pem");
          parts.push(formRow("Key of the client certificate", keyFile, [key ? `${keyName} is chosen; it is sent with the change and kept in the secrets file.` : k && k.set ? "Set. Choose a file to replace it." : "For mutual TLS, with the client certificate above; read from its file, never shown.", "The key is a secret: it goes into the secrets file, which only ids-alerts and the dashboard read."]));
          if (k && k.set && !key) parts.push(el("div", { class: "form-actions" }, el("button", { type: "button", class: "small", onclick: () => { secrets.remove = ["client_key_pem"]; drawSecrets(); } }, secrets.remove.includes("client_key_pem") ? "The key goes with the change" : "Remove the key")));
        }
        refill(secretBox, parts);
      };
      const syslogBox = el("div", { class: "form-grid" },
        formRow("Address", address, "host:port of the syslog server; 6514 is syslog over TLS."),
        formRow("Transport", transport, ["TLS unless the server is this machine.", "TCP and UDP carry the events in the clear: to another machine they need Allow without TLS below (AO11). UDP loses messages without anyone seeing it."]),
        formRow("Format", format, "JSON for Elastic, Splunk, Graylog, Loki; CEF for ArcSight, QRadar, Sentinel."),
        formRow("Facility", facility),
        formRow("CA file", caFile, "The CA of the server's certificate, as a full path in /etc/ids; empty for the system's CAs."),
        formRow("Client certificate", certFile, "For mutual TLS, a full path in /etc/ids; its key is a secret, below."));
      const webBox = el("div", { class: "form-grid" },
        formRow("Body", body, "Chat writes one short message, with nothing from the request able to notify anyone or become a link."),
        formRow("CA file", caFile.cloneNode(), "Only for a private CA; empty for the system's CAs."));
      const webCa = webBox.querySelector("input");
      webCa.value = caFile.value;
      const showKind = () => {
        const web = kind.value === "webhook";
        syslogBox.hidden = web;
        webBox.hidden = !web;
        const def = alertDefaults[kind.value];
        const size = web ? def.max_bytes : def.max_bytes[transport.value] || 8192;
        maxBytes.placeholder = `${nf.format(size)}, the default`;
        perMinute.placeholder = def.per_minute ? `${def.per_minute}, the default; 0 for no limit` : "no limit, the default";
        formSel.options[0].textContent = `the default: ${def.form}`;
        drawSecrets();
      };
      kind.addEventListener("change", showKind);
      transport.addEventListener("change", showKind);
      const num = (input) => (input.value === "" ? undefined : Number(input.value));
      const save = async () => {
        const web = kind.value === "webhook";
        const dest = { name: name.value.trim(), kind: kind.value };
        if (web) Object.assign(dest, { body: body.value, ca_file: webCa.value.trim() || undefined });
        else Object.assign(dest, { address: address.value.trim(), transport: transport.value, format: format.value, facility: facility.value, ca_file: caFile.value.trim() || undefined, cert_file: certFile.value.trim() || undefined });
        Object.assign(dest, { form: formSel.value || undefined, max_bytes: num(maxBytes), per_minute: num(perMinute), max_age_minutes: num(maxAge), heartbeat_minutes: num(beat), insecure: insecure.checked || undefined });
        const chosen = ["alert", "summary", "health"].filter((t, i) => types[i].checked);
        const f = {};
        if (chosen.length < 3) f.types = chosen;
        if (lines(apps.value).length) f.applications = lines(apps.value);
        if (num(scoreFrom)) f.score_from = num(scoreFrom);
        if (Object.keys(f).length) dest.only = f;
        const sec = {};
        if (web && replaceURL && urlInput.value.trim()) sec.url = urlInput.value.trim();
        if (web && secrets.signing_secret) { sec.signing_secret = secrets.signing_secret; sec.keep_old = !!secrets.keep_old; }
        if (!web && key) sec.client_key_pem = key;
        if (secrets.remove.length) sec.remove = secrets.remove;
        const change = { kind: "alerts_destination", destination: dest };
        if (row) change.name = d.name;
        if (Object.keys(sec).length) change.secrets = sec;
        if (await addChange("global", change, notice)) {
          urlInput.value = "";
          refill(form);
        }
      };
      refill(form, el("div", { class: "stack alerts-form" },
        el("h3", {}, row ? `Change the destination ${d.name}` : "Add a destination"),
        el("div", { class: "form-grid" },
          formRow("Name", name, row ? "A destination's name stays: its place in the records goes by it." : "Letters, digits, '-', '_' and '.'; it names the destination in events and on this page."),
          formRow("Kind", kind)),
        syslogBox, webBox,
        el("h4", {}, "Secrets"), secretBox,
        el("h4", {}, "What it gets"),
        el("div", { class: "form-grid" },
          formRow("Form", formSel, ["Summary leaves out matched values, the query and cookies.", "Record sends the alert's record, masked as the records keep it; full requests are never sent."]),
          el("div", { class: "form-row" }, el("span", { class: "field-label" }, "Types"), el("div", { class: "inline-form" }, types.map((b, i) => el("label", { class: "check-row" }, b, " " + ["Alerts", "Summaries of a minute past the limit", "Health events"][i])))),
          formRow("Applications", apps, "Comma-separated; none for requests of no application. Empty: every application."),
          formRow("From a score of", scoreFrom, "Alerts whose score, or response score, is at least this."),
          formRow("Alerts a minute", perMinute, "Past it, one summary for the rest of the minute."),
          formRow("Size limit, bytes", maxBytes, "A larger event is made smaller, step by step."),
          formRow("Oldest event sent, minutes", maxAge, "Older ones, after an outage, are counted as not sent."),
          formRow("Heartbeat, minutes", beat, "A heartbeat event this often, for a receiver to see that nothing broke."),
          el("label", { class: "check-row" }, insecure, " Allow without TLS to another machine (insecure): anyone on the way can read and change the events")),
        el("div", { class: "form-actions" },
          el("button", { type: "button", class: "primary", onclick: save }, row ? "Add the change to the pending changes" : "Add to the pending changes"),
          el("button", { type: "button", onclick: () => refill(form) }, "Cancel")),
        el("p", { class: "muted" }, "The change waits with the other pending changes at the top of the page; its preview shows a sample event and what the destination would have got in the last 24 hours. An admin applies it with their password.")));
      showKind();
      (row ? address : name).focus();
    };

    const load = async (force) => {
      const a = await api("/api/alerts-out");
      // The state's time changes every second; the rest seldom.
      const k = JSON.stringify(a, (k2, v) => (k2 === "written" ? undefined : v));
      if (!force && k === key) return;
      key = k;
      data = a;
      draw(a);
    };
    refill(box, el("section", { class: "card", id: "alerts-out" },
      el("div", { class: "title-row card-title" }, el("h2", {}, "Alerts sent out"),
        about("ids-alerts sends each alert of a live run, and the IDS's own health, to syslog servers and webhooks: a SIEM, a chat. A replay or a run of files is a test and is not sent. Each destination is read from the records on its own, so one that is down holds no other back.", "About the alerts sent out")),
      el("div", { class: "stack alerts-out-body" }, head, notice, table, form)));
    load(true).then(() => {
      // The Engine page links here; the card comes after the page.
      if (location.hash === "#alerts-out") document.getElementById("alerts-out").scrollIntoView();
    }).catch((err) => { if (err.message !== "login required") refill(head, banner("error", "The alerts sent out could not be loaded.", err.message)); });
    setInterval(() => { if (!live.paused) load(false).catch(() => {}); }, poll);
  }

  // alertsPreviewPart is what pending changes do to the alerts sent out
  // (section 11, item 4).
  function alertsPreviewPart(ao) {
    return el("div", { class: "stack" },
      el("h3", {}, "What they would do to the alerts sent out"),
      ao.lines.length ? el("ul", { class: "plain" }, ao.lines.map((l) => el("li", {}, l))) : el("p", { class: "muted" }, "Nothing that ids-alerts sees."),
      ao.destinations.map((d) => el("div", { class: "stack" },
        el("h4", {}, d.name),
        el("p", {}, `In the last 24 hours, from the alerts of live runs kept, it would have got ${nf.format(d.alerts)} ${d.alerts === 1 ? "alert" : "alerts"}`,
          d.summaries ? `, and ${nf.format(d.summaries)} ${d.summaries === 1 ? "summary" : "summaries"} for ${nf.format(d.over_limit)} more past its limit` : "",
          d.checked ? (d.checked < d.alerts ? `; of the newest ${nf.format(d.checked)}, ${nf.format(d.smaller)} would be made smaller to fit` : `; ${d.smaller ? nf.format(d.smaller) + " of them" : "none"} would be made smaller to fit`) : "",
          d.refused ? `, and ${nf.format(d.refused)} would not fit even then` : "", "."),
        d.warnings.map((w) => banner("warning", w)),
        el("details", { "data-key": "alerts-sample-" + d.name },
          el("summary", {}, `A sample event, made from ${d.sample_from}`),
          d.sample_error ? banner("error", "No sample.", d.sample_error)
            : [d.sample_shortened ? el("p", { class: "muted" }, `Made smaller to fit: ${d.sample_shortened}.`) : null, el("pre", { class: "block" }, d.sample)]))));
  }

  function settingsHistoryPage() {
    changesPanel("global", document.getElementById("changes"));
    historyPage("global");
  }

  // changeLines are the lines of a pending change in a list: what it does,
  // marked when proposed and when broad (MC4 of
  // docs/mcp/development-plan-mcp.md); who added it, and with which access
  // token; its reason, quoted apart when a program wrote it; and the alert
  // it came from.
  function changeLines(ch) {
    const by = `${ch.proposal ? "Proposed" : "Added"} by ${ch.user}` + (ch.via ? ` with the access token ${ch.via}` : "") + `, ${ago(ch.time)}`;
    return [
      el("div", { class: "what" }, ch.what,
        ch.proposal ? el("span", { class: "badge proposal", title: "An analyst proposed it; an admin applies it or turns it down" }, "Proposed") : null,
        ch.broad ? el("span", { class: "badge broad", title: "It reaches the whole application: a rule off, a setting, or an exception without paths" }, "Broad") : null),
      el("div", { class: "sub" }, by + (ch.reason && !ch.via ? ". Reason: " + ch.reason : "")),
      ch.reason && ch.via ? el("div", { class: "written" }, el("div", { class: "sub muted" }, "Written by the assistant; check it against the preview:"), el("q", {}, ch.reason)) : null,
      ch.from ? el("div", { class: "sub" }, "From the alert ", el("a", { href: "/alerts/" + encodeURIComponent(ch.from) }, ch.from.slice(0, 12))) : null,
    ];
  }

  // proposalsPage lists every object's pending changes for the admins (W9).
  function proposalsPage() {
    every(async () => {
      const p = await api("/api/proposals");
      if (same("/api/proposals", p)) return;
      const objects = Object.entries(p.objects).sort(([a], [b]) => (a === "global" ? -1 : b === "global" ? 1 : a.localeCompare(b)));
      const link = (object) => (object === "global" ? "/settings" : appLink(object.replace(/^app:/, "")));
      replace(el("div", { class: "stack" },
        !p.configured ? banner("warning", "Changes are off.", "The dashboard does not know the IDS's configuration; name it as ids_config in the dashboard's configuration file.") : null,
        objects.length ? objects.map(([object, items]) => card(null,
          el("div", { class: "card-head" }, el("h2", {}, `For ${reachName(object)}`), viewAll(link(object), "Look at the preview and apply")),
          el("ul", { class: "changes" }, items.map((ch) => el("li", {}, changeLines(ch)))))) :
          card(null, el("p", { class: "empty" }, "Nothing is pending."))));
    });
  }

  // upgradeReport shows what another version of the rule set would change
  // (Q6 of docs/engine/development-plan-config-format.md).
  function upgradeReport(r) {
    const ruleList = (title, list) => list.length ? el("details", {}, el("summary", {}, `${title}: ${nf.format(list.length)}`),
      el("ul", { class: "plain" }, list.map((x) => el("li", {}, el("span", { class: "mono" }, String(x.id)), " ", x.msg || "", el("span", { class: "muted" }, ` · ${x.file}${x.paranoia_level ? ", level " + x.paranoia_level : ""}`))))) : null;
    const findings = (title, list) => list.length ? el("div", {}, el("div", { class: "sub" }, title),
      el("ul", { class: "plain" }, list.map((f) => el("li", {}, `${f.where === "the policy" ? "Every application" : f.where}, ${f.what}: ${f.problem}`)))) : null;
    return el("div", { class: "stack" },
      el("h3", {}, `Upgrade report: ${r.name} ${r.from} to ${r.to}`),
      r.loads ? el("p", {}, `The policy as it is loads with ${r.to}, with its applications.`)
        : banner("error", `The policy as it is would not load with ${r.to}.`, el("span", {}, r.error.split("\n").map((line) => el("span", { class: "line" }, upperFirst(line))))),
      el("ul", { class: "plain effects" },
        el("li", {}, `Files: ${r.files_added.length ? r.files_added.join(", ") : "none"} added, ${r.files_removed.length ? r.files_removed.join(", ") : "none"} removed`),
        el("li", {}, el("strong", {}, nf.format(r.new_rules.length)), " new rules, ", el("strong", {}, nf.format(r.gone_rules.length)), " gone, ",
          el("strong", {}, nf.format(r.changed_rules.length)), " changed (the release in ver aside)")),
      ruleList("New rules", r.new_rules), ruleList("Rules gone", r.gone_rules), ruleList("Rules changed", r.changed_rules),
      r.cannot_run.length ? el("div", {}, el("div", { class: "sub" }, `What the engine can't run in ${r.to}`),
        el("ul", { class: "plain" }, r.cannot_run.map((e) => el("li", { class: "mono wrap" }, e)))) : null,
      findings("Exceptions to look at", r.exceptions), findings("Settings no rule reads", r.settings));
  }

  // ---- Changes: pending, previewed, applied, undone (W7–W11) ----

  const me = body.dataset.user || "";
  const adminRole = body.dataset.role === "admin";

  // reloadChanges loads the page's pending changes again, after one of its
  // controls added one.
  let reloadChanges = () => Promise.resolve();

  // addChange adds a change to an object's pending changes, or proposes it
  // for an analyst (W9), and says so in box.
  async function addChange(object, change, box) {
    try {
      const ch = await send("/api/changes", { action: "add", object, change });
      if (box) refill(box, banner("success", ch.proposal ? "Proposed." : "Added to the pending changes.",
        `${ch.what}. ` + (ch.proposal ? "An admin applies it or turns it down." : "It is applied with the others, after their preview, at the top of the page.")));
      await reloadChanges();
      return ch;
    } catch (err) {
      if (err.message !== "login required" && box) refill(box, banner("error", "Not added.", err.message));
      return null;
    }
  }

  // reachName says whom an object's changes concern (W5).
  const reachName = (object) => (object === "global" ? "every application" : object.replace(/^app:/, ""));

  // changesPanel shows an object's pending changes in box, with their
  // preview and, for an admin, the form that applies them. It returns a
  // function that loads them again, for a page that adds one.
  function changesPanel(object, box) {
    if (!box) return () => {};
    const who = reachName(object);
    const notice = el("div", { "aria-live": "polite" });
    const state = { reason: "", password: "", key: "" };
    const act = async (data, done) => {
      try {
        const answer = await send("/api/changes", Object.assign({ object }, data));
        if (done) done(answer);
        await load(true);
        if (live.run) live.run();
      } catch (err) {
        if (err.message !== "login required") refill(notice, banner("error", "Not done.", err.message));
      }
    };
    const effects = (pv) => {
      if (pv.error) return banner("error", "These changes can't be applied as they are.", pv.error);
      if (pv.only_alerts && pv.alerts_out) return el("div", { class: "preview stack" }, alertsPreviewPart(pv.alerts_out));
      const of = pv.records ? `the ${nf.format(pv.records)} records of ${who === "every application" ? "every application" : who} kept${pv.since ? " since " + fmtTime(pv.since) : ""}` : "";
      // A version of the rule set that does not load: the report alone.
      if (pv.upgrade && !pv.upgrade.loads) return el("div", { class: "preview stack" }, upgradeReport(pv.upgrade),
        el("p", { class: "muted" }, "What the change would do to the records is not worked out, as the rules don't load with it. It can't be applied as it is."));
      return el("div", { class: "preview stack" },
        el("h3", {}, "What they would do"),
        pv.records ? el("p", { class: "muted" }, `Worked out from ${of}: the records keep what each rule found and what it added to the score.`)
          : el("p", { class: "muted" }, "There are no records to try them on."),
        pv.real_attacks ? banner("warning", `${nf.format(pv.real_attacks)} ${pv.real_attacks === 1 ? "alert" : "alerts"} marked real attack would no longer be ${pv.real_attacks === 1 ? "an alert" : "alerts"}.`, "They are first in the list below; look at them before applying.") : null,
        pv.by_assistant && pv.by_assistant.real_attack ? banner("warning", `${nf.format(pv.by_assistant.real_attack)} ${pv.by_assistant.real_attack === 1 ? "alert" : "alerts"} the assistant marked real attack would no longer be ${pv.by_assistant.real_attack === 1 ? "an alert" : "alerts"}.`, "No person has confirmed these marks; look at them before applying.") : null,
        pv.records ? el("ul", { class: "plain effects" },
          el("li", {}, el("strong", {}, nf.format(pv.alerts_removed)), ` of ${nf.format(pv.alerts)} alerts would no longer be alerts`,
            pv.alerts_removed ? el("span", { class: "muted" }, ` · ${nf.format(pv.false_positives)} marked false positive, ${nf.format(pv.not_reviewed)} not reviewed`) : null,
            pv.by_assistant ? el("span", { class: "muted" }, ` · the assistant marked ${Object.entries(pv.by_assistant).map(([v, n]) => `${nf.format(n)} ${(verdictNames[v] || v).toLowerCase()}`).join(", ")}, not confirmed by a person`) : null),
          pv.alerts_removed_by_ml ? el("li", {}, el("strong", {}, nf.format(pv.alerts_removed_by_ml)), " of the alerts removed were made by the ML layer alone") : null,
          pv.records_removed ? el("li", {}, el("strong", {}, nf.format(pv.records_removed)), " records would no longer be recorded: no finding would be left") : null,
          pv.alerts_added ? el("li", {}, el("strong", {}, nf.format(pv.alerts_added)), " records would become alerts",
            pv.alerts_added_by_ml ? el("span", { class: "muted" }, ` · ${nf.format(pv.alerts_added_by_ml)} by the ML layer alone`) : null) : null) : null,
        pv.ml_threshold ? mlThresholdTable(pv.ml_threshold) : null,
        pv.by_rule.length ? el("div", {}, el("div", { class: "sub" }, "Alerts no longer alerts, by the rule that would stop finding them"),
          el("ul", { class: "plain" }, pv.by_rule.map((i) => el("li", {}, el("a", { href: "/rules/" + i.key }, i.key), " ", i.msg || "", el("span", { class: "muted" }, " · " + nf.format(i.count)))))) : null,
        pv.examples.length ? el("div", {}, el("div", { class: "sub" }, pv.alerts_removed > pv.examples.length ? `The first ${pv.examples.length} of them` : "They are"),
          listTable(pv.examples, { verdict: true, apps: object === "global" })) : null,
        pv.upgrade ? upgradeReport(pv.upgrade) : null,
        pv.alerts_out ? alertsPreviewPart(pv.alerts_out) : null,
        pv.untested.length ? el("div", {}, el("div", { class: "sub" }, "What the records can't tell"),
          el("ul", { class: "plain" }, pv.untested.map((t) => el("li", { class: "muted" }, t))),
          analyst ? el("p", { class: "inline-form" }, goLink("/test?" + query({ pending: object }), "Try a request with them in the sandbox"),
            goLink("/analyse?" + query({ try: object }), "Try them on request files in Analyse files")) : null) : null);
    };
    const draw = (c, pv) => {
      if (!c.configured || !c.items.length) {
        refill(box, notice.childNodes.length ? notice : null);
        return;
      }
      const n = c.items.length;
      const reason = el("input", { name: "reason", value: state.reason, maxlength: 1000, autocomplete: "off", placeholder: "Why? The change log and the version keep it", "aria-label": "Reason",
        oninput: (e) => { state.reason = e.target.value; } });
      const password = c.password ? el("input", { type: "password", name: "password", value: state.password, autocomplete: "current-password", placeholder: "Your password", "aria-label": "Your password",
        oninput: (e) => { state.password = e.target.value; } }) : null;
      const apply = el("button", { type: "button", class: "primary", disabled: !!pv.error || !!(pv.upgrade && !pv.upgrade.loads), onclick: () => {
        if (!state.reason.trim()) { refill(notice, banner("error", "Not applied.", "give a reason: the change log and the version keep it")); reason.focus(); return; }
        act({ action: "apply", reason: state.reason.trim(), password: state.password }, (a) => {
          state.reason = state.password = "";
          // Changes of the alerts sent out alone are for ids-alerts.
          const alertsOnly = a.version && (a.version.changes || []).every((c) => c.kind.startsWith("alerts_"));
          const said = a.unchanged ? "The files already were as these changes make them." : alertsOnly ? "" : "ids-live takes it within a few seconds, without stopping; the History tab shows when it runs it.";
          refill(notice, banner("success", a.unchanged ? "Applied; no file changed." : `Applied as version ${a.version.id}.`, [said, ...(a.notes || [])].filter(Boolean).join(" ")));
        });
      } }, `Apply ${n === 1 ? "this change" : "these " + n + " changes"} for ${who}`, icon("checkmark"));
      refill(box, notice, el("section", { class: "card pending" },
        el("div", { class: "card-head" }, el("h2", {}, `Pending changes for ${who}`), el("span", { class: "muted" }, `${n} ${n === 1 ? "change" : "changes"}, applied together as one version`)),
        el("ul", { class: "changes" }, c.items.map((ch) => el("li", {},
          changeLines(ch),
          c.apply || (ch.proposal && ch.user === me) ? el("div", { class: "item-actions" },
            el("button", { type: "button", class: "small", onclick: () => act({ action: "drop", id: ch.id }) }, ch.proposal && ch.user === me ? "Take back" : "Drop"),
            c.apply && ch.proposal ? el("button", { type: "button", class: "small", onclick: () => {
              const why = window.prompt("Why is this proposal turned down? The change log keeps it, for the analyst to read.");
              if (why && why.trim()) act({ action: "turn_down", id: ch.id, reason: why.trim() });
            } }, "Turn down") : null) : null))),
        effects(pv),
        c.apply ? el("div", { class: "apply-bar" }, reason, password, apply)
          : el("p", { class: "muted" }, c.propose ? "An admin applies these changes, or turns them down." : "An admin applies these changes.")));
    };
    const load = async (force) => {
      const [c, pv] = await Promise.all([api("/api/changes?" + query({ object })), api("/api/changes/preview?" + query({ object }))]);
      const key = JSON.stringify([c, pv]);
      if (!force && key === state.key) return;
      state.key = key;
      draw(c, pv);
    };
    load(true).catch((err) => { if (err.message !== "login required") refill(box, banner("error", "The pending changes could not be loaded.", err.message)); });
    // A poll leaves the panel alone while the user types in it.
    setInterval(() => { if (!live.paused && !box.contains(document.activeElement)) load(false).catch(() => {}); }, poll);
    reloadChanges = () => load(true);
    return reloadChanges;
  }

  // mlThresholdTable is the threshold preview of an application's new ML
  // threshold (section 6.4 of docs/ml/build-plan-ml-layer.md): for the
  // last hour, day and week, the requests over the threshold now and over
  // the new one, exact at or above the threshold in force, a range from
  // the histograms below it.
  function mlThresholdTable(t) {
    const periods = { "1h": "Last hour", "24h": "Last 24 hours", "7d": "Last 7 days" };
    const flagged = (p) => (p.low === p.high ? nf.format(p.low) : `${nf.format(p.low)} to ${nf.format(p.high)}`);
    return el("div", { class: "ml-threshold" },
      el("div", { class: "sub" }, `The ML threshold for ${appName(t.application)}: ${mlNum(t.from)} now, ${mlNum(t.to)} after the change`),
      el("div", { class: "table-wrap" }, el("table", {},
        el("thead", {}, el("tr", {}, el("th", {}, "Period"), el("th", { class: "num" }, "Requests scored"), el("th", { class: "num" }, "Over the threshold now"), el("th", { class: "num" }, "Over the new threshold"))),
        el("tbody", {}, t.periods.map((p) => el("tr", {},
          el("td", {}, periods[p.period] || p.period),
          el("td", { class: "num" }, nf.format(p.scored)),
          el("td", { class: "num" }, nf.format(p.now)),
          el("td", { class: "num" }, flagged(p))))))),
      el("p", { class: "muted" }, t.to >= t.from
        ? "Every request over the threshold in force has a record, so these counts are exact."
        : "Below the threshold in force, a request without another finding has no record: the counts come from the score histograms of every request, whose bins are 0.25 wide, so they are a range."));
  }

  // historyPage lists an object's versions, newest first, each with Undo
  // for an admin (W11).
  function historyPage(object) {
    const notice = el("div", { "aria-live": "polite" });
    const admin = body.dataset.role === "admin";
    const run = every(async () => {
      const url = "/api/versions?" + query({ object });
      const d = await api(url);
      if (same(url, d)) return;
      const undo = async (v) => {
        if (v.later && !window.confirm(`${v.later} later ${v.later === 1 ? "change" : "changes"} touched the same files; undoing version ${v.id} takes ${v.later === 1 ? "it" : "them"} back too. Add the undo to the pending changes?`)) return;
        try {
          await send("/api/changes", { action: "undo", version: v.id });
          refill(notice, banner("success", `The undo of version ${v.id} is pending.`, "Its preview is above; apply it there."));
          window.scrollTo(0, 0);
          location.reload();
        } catch (err) {
          if (err.message !== "login required") refill(notice, banner("error", "Not undone.", err.message));
        }
      };
      const stateOf = (v) => v.live ? `ids-live runs it since ${fmtTime(v.live)}` : v.current ? "on disk; ids-live has not run it yet" : "changed by a later change";
      replace(el("div", { class: "stack" }, notice,
        d.versions.length ? card(`Changes applied to ${reachName(object)}`, el("div", { class: "table-wrap" }, el("table", { class: "wide history" },
          el("thead", {}, el("tr", {}, el("th", {}, "Version"), el("th", {}, "Applied"), el("th", {}, "By"), el("th", {}, "What"), el("th", {}, "Reason"), el("th", {}, "State"), admin ? el("th", {}, "") : null)),
          el("tbody", {}, d.versions.map((v) => el("tr", {},
            el("td", { class: "mono nowrap" }, v.id),
            el("td", { class: "nowrap" }, fmtTime(v.time)),
            el("td", {}, v.user),
            el("td", { class: "wrap" }, v.undoes ? el("div", {}, `Undoes version ${v.undoes}`) : v.changes.map((c) => el("div", {}, c.what))),
            el("td", { class: "wrap" }, v.reason),
            el("td", { class: "wrap" }, stateOf(v)),
            admin ? el("td", {}, el("button", { type: "button", class: "small", onclick: () => undo(v) }, "Undo", icon("undo"))) : null))))))
          : card(null, el("p", { class: "empty" }, `No change has been applied to ${reachName(object)} from the dashboard yet.`))));
    });
    return run;
  }

  // ---- One rule (W6) ----

  // ruleBadge is a rule's status for one application.
  function ruleBadge(st) {
    switch (st.status) {
      case "excluded": return el("span", { class: "badge excluded" }, "Excluded for every application");
      case "off": return el("span", { class: "badge off" }, "Off");
      case "not_for": return el("span", { class: "badge off", title: "An own rule written for other applications only." }, "Not for it");
      case "above": return el("span", { class: "badge above", title: "Its paranoia level is above the level the rules run at, so the CRS gate rule skips it." }, `Above level ${st.level}`);
      case "tried": return el("span", { class: "badge tried", title: "It runs and its findings are recorded, marked; they add nothing to the score." }, "Tried out");
      default: return el("span", { class: "badge active" }, "Runs");
    }
  }

  const phases = { 1: "1, the request headers", 2: "2, the request body", 3: "3, the response headers", 4: "4, the response body", 5: "5, logging" };

  function rulePage() {
    const id = body.dataset.id;
    changesPanel("global", document.getElementById("changes"));
    const notice = el("div", { "aria-live": "polite" });
    // A detection rule goes into a mix of the sandbox (X6).
    const ruleAdd = analyst ? sandboxAdder(() => ({ add: [Number(id)] }), null) : null;
    const ruleAddButton = el("button", { type: "button", class: "small", onclick: () => ruleAdd.add("the rule") }, "Add to the sandbox", icon("add"));
    // An own rule's Edit and Remove, drawn once, as the rule on disk is.
    let ownShown = false;
    const showOwn = async () => {
      const box = document.getElementById("own");
      if (!box || !analyst) return;
      const editor = el("div", {});
      const said = el("div", { "aria-live": "polite" });
      try {
        const info = await api("/api/own-rules");
        const row = info.rules.find((r) => String(r.id) === String(id));
        refill(box, card("Change this own rule",
          row ? el("p", { class: "muted" }, "Edit it, or remove it, as a pending change for every application. " +
            (row.form ? "" : adminRole ? "The form can't show it, so Edit opens its text." : "The form can't show it; its text is an admin's to edit, and you can propose to remove it."))
            : el("p", { class: "muted" }, "It is no longer in the own rules on disk; a pending change or a later version took it out."),
          row ? ownControls(info, row, editor, said, null) : null, said, editor));
      } catch (err) {
        if (err.message !== "login required") refill(box, banner("error", "The own rules could not be loaded.", err.message));
      }
    };
    const run = every(async () => {
      const range = period.value;
      const url = "/api/rules/" + encodeURIComponent(id) + "?" + query({ range });
      const [p, set] = await Promise.all([api(url), adminRole ? api("/api/settings") : Promise.resolve(null)]);
      if (same(url, { p, set })) return;
      // Off for every application, or back on: an admin's change, pending
      // under Settings for every application.
      const excluded = set && set.excluded.find((ex) => String(ex.id) === String(id));
      // An own rule is changed or removed instead (stage 3).
      const protectedRule = /^REQUEST-9(01|49)-/.test(p.rule.file) || p.rule.own;
      if (p.rule.own && !ownShown) {
        ownShown = true;
        showOwn();
      }
      let everyApp = null;
      if (set && set.configured && !set.error && !protectedRule) {
        const reason = el("input", { name: "reason", placeholder: "Why? It is shown on this page", maxlength: 1000, autocomplete: "off" });
        everyApp = excluded
          ? el("div", { class: "inline-form" }, el("span", {}, `Off for every application: ${excluded.reason}`),
            el("button", { type: "button", class: "small", onclick: () => addChange("global", { kind: "include", rule: Number(id) }, notice) }, "Back on for every application"))
          : p.rule.active ? el("div", { class: "inline-form" }, formRow("Reason", reason),
            el("button", { type: "button", class: "small", onclick: () => addChange("global", { kind: "exclude", rule: Number(id), reason: reason.value.trim() }, notice) }, "Switch off for every application")) : null;
      }
      const r = p.rule;
      const alerts = (extra) => "/alerts?" + query({ range, kind: "all", rule: id, ...extra });
      const count = (n, href) => (n ? el("a", { href }, nf.format(n)) : "0");
      const pick = (from, to) => {
        const start = toDate(p.range.from);
        if (start && start > toDate(from)) from = start;
        location.assign("/alerts?" + query({ kind: "all", rule: id, from: toDate(from).toISOString(), to: to.toISOString() }));
      };
      replace(el("div", { class: "stack" },
        el("p", { class: "lead" }, r.msg || el("span", { class: "muted" }, "This rule has no description."), el("span", { class: "muted" }, " · " + p.group)),
        el("div", { class: "grid-2" },
          card("About this rule", kv([
            ["Attack group", p.group],
            ["File", el("code", {}, `${r.file}, line ${r.line}`)],
            ["Phase", phases[r.phase] || String(r.phase)],
            r.own ? ["Severity", p.severity ? `${p.severity}: adds ${severityPoints[p.severity]} points to the score, as CRS's ${p.severity} rules do` : "its text can't be read"]
              : ["Paranoia level", r.paranoia_level ? `${r.paranoia_level}: it runs for applications at level ${r.paranoia_level} or higher` : "none: a setup or scoring rule, which runs at every level"],
            r.own ? ["Paranoia level", "every level: own rules count at level 1, which every application runs"] : null,
            r.own ? ["For", forWhom(r.applications)] : null,
            r.own ? ["Rule set", "an own rule, written for this IDS"] : ["Rule set", p.crs],
            ["Status", r.active ? "loaded" : ["excluded for every application: ", reasonText(r.reason)]]].filter(Boolean))),
          card("What it found", kv([
            ["Records", count(p.fired, alerts({}))],
            ["Tried out in", p.tried ? `${nf.format(p.tried)} of them, where it added nothing to the score` : ""],
            ["Alerts among them", count(p.alerts, alerts({ kind: "alerts" }))],
            ["Marked false positive", count(p.false_positives, alerts({ review: "false_positive" }))],
            ["From the run", fmtTime(p.time)]]))),
        notice,
        aboutCard("Where it runs", "Its status for each application, at that application's paranoia level and with its exceptions. An application's own exception is changed on that application's Rules tab.",
          everyApp,
          el("div", { class: "table-wrap" }, el("table", { class: "wide" },
            el("thead", {}, el("tr", {}, [["Application", ""], ["Level", ""], ["Status", ""], ["Reason", ""], ["Records", "num"], ["False positives", "num"]].map(([h, c]) => el("th", { class: c }, h)), goHead())),
            el("tbody", {}, p.statuses.map((st) => {
              const none = st.application === "none";
              const page = none ? null : appLink(st.application, "rules") + "?" + query({ q: id });
              const cells = [
                el("td", {}, none ? "Requests of no application" : el("a", { class: "row-link", href: page }, st.application),
                  !st.running ? el("div", { class: "sub" }, "not in the running configuration") : null),
                el("td", {}, String(st.level)),
                el("td", { class: "wrap" }, ruleBadge(st), st.skips ? el("div", { class: "sub" }, "Skips " + st.skips.join(", ")) : null,
                  st.by ? el("div", { class: "sub" }, "By the exception of " + (st.by === "every application" ? "every application" : "its " + st.by)) : null,
                  (st.on_paths || []).map((n) => el("div", { class: "sub" }, `${n.change[0].toUpperCase() + n.change.slice(1)} on ${n.paths.join(", ")}${n.by ? " (" + n.by + ")" : ""}`))),
                el("td", { class: "wrap" }, st.reason || "–", st.no_effect ? el("div", { class: "sub" }, "No effect now: " + st.no_effect) : null),
                el("td", { class: "num" }, count(st.fired, alerts({ app: st.application }))),
                el("td", { class: "num" }, count(st.false_positives, alerts({ app: st.application, review: "false_positive" })))];
              // A row opens the application's Rules tab at this rule.
              return none ? el("tr", {}, cells, el("td", { class: "go" })) : linkedRow(page, null, cells);
            }))))),
        headedCard("Records over time", p.fired ? viewAll(alerts({}), "View all records") : null,
          el("div", { class: "legend" },
            el("span", { class: "key" }, el("span", { class: "swatch alerts" }), "Alerts"),
            el("span", { class: "key" }, el("span", { class: "swatch others" }), "Records below the threshold")),
          p.fired ? columns(p, pick, false) : el("p", { class: "empty" }, "This rule found nothing in this period.")),
        p.fired ? el("div", { class: "grid-2x2" },
          card("Where in the request", toplist(p.top_locations, (i) => i.key, (i) => alerts({ location: i.key }))),
          card("Paths", toplist(p.top_paths, (i) => el("span", { class: "mono" }, i.key))),
          card("Client IP addresses", toplist(p.top_ips, (i) => i.key, (i) => alerts({ ip: i.key })))) : null,
        card("The rule as written",
          p.text ? el("pre", { class: "block rule-text" }, p.text) : el("p", { class: "muted" }, "Its text can't be shown: " + p.text_error + "."),
          analyst && p.test_file ? el("p", {}, "CRS has tests for this rule. ", goLink("/test?" + query({ file: p.test_file }), "Try them in the sandbox")) : null,
          analyst && r.own ? el("p", {}, goLink("/test?" + query({ own: id }), "Try it in the sandbox")) : null,
          ruleAdd && r.active && r.paranoia_level > 0 ? [el("div", { class: "button-row" }, ruleAddButton,
            el("span", { class: "muted" }, "In a mix it runs whatever its level, beside the rules you choose.")), ruleAdd.notice] : null)));
    });
    period.onChange(() => {
      history.replaceState(null, "", location.pathname + "?" + query({ range: period.value }));
      view.classList.add("loading");
      run();
    });
  }

  // ---- Alerts ----

  function alertsPage() {
    const form = document.getElementById("filters");
    const fresh = document.getElementById("fresh");
    const activeBox = document.getElementById("active");
    for (const g of attackGroups) form.elements.group.append(el("option", { value: g }, g));
    const params = new URLSearchParams(location.search);
    // The application filter appears once the records have applications;
    // its choices come with each answer (F9).
    const appField = document.getElementById("app-field");
    let appChoices = null; // not "": the first call, with no names yet, must still add the chosen one
    const showApps = (names) => {
      if (names.join("\n") === appChoices) return;
      appChoices = names.join("\n");
      const chosen = form.elements.app.value || params.get("app") || "";
      refill(form.elements.app, el("option", { value: "" }, "Any"), names.map((n) => el("option", { value: n }, appName(n))));
      if (chosen && !names.includes(chosen)) form.elements.app.append(el("option", { value: chosen }, appName(chosen)));
      form.elements.app.value = chosen;
      appField.hidden = names.length === 0 && !chosen;
    };
    if (params.get("app")) showApps([]);
    const state = {
      range: period.value,
      from: params.get("from") || "",
      to: params.get("to") || "",
      kind: ["alerts", "all", "incomplete"].includes(params.get("kind")) ? params.get("kind") : "alerts",
      page: Number(params.get("page")) || 1,
    };
    if (!state.from || !state.to) state.from = state.to = "";
    const fields = ["rule", "group", "side", "found_by", "app", "ip", "location", "min_score", "review", "sort"];
    // The "Found by" filter shows once some record has an ML section.
    const foundField = document.getElementById("found-field");
    if (params.get("found_by")) foundField.hidden = false;
    for (const f of fields) if (params.has(f)) form.elements[f].value = params.get(f);
    if (!form.elements.sort.value) form.elements.sort.value = "time";

    const current = () => {
      const p = { kind: state.kind };
      if (state.from) Object.assign(p, { from: state.from, to: state.to });
      else p.range = state.range;
      for (const f of fields) p[f] = form.elements[f].value.trim();
      if (p.sort === "time") p.sort = "";
      return p;
    };
    const sync = () => history.replaceState(null, "", "/alerts?" + query({ ...current(), page: state.page > 1 ? state.page : "" }));

    // Marking (G2): the records chosen on this page, and the bar that
    // marks them or every record that matches the filters. Only analysts
    // and admins see it (G3).
    const picked = new Set();
    const markNotice = el("div", { "aria-live": "polite" });
    const markVerdict = el("select", { name: "mark-verdict", "aria-label": "Verdict" },
      verdictOrder.filter((v) => v !== "not_reviewed").concat("not_reviewed").map((v) => el("option", { value: v }, verdictNames[v])));
    const markNote = el("input", { name: "mark-note", placeholder: "Note (optional)", maxlength: 1000, autocomplete: "off" });
    const markPicked = el("button", { type: "button", class: "small primary" });
    const markAll = el("button", { type: "button", class: "small" });
    const bar = el("div", { class: "mark-bar" }, el("span", { class: "muted" }, "Mark as"), markVerdict, markNote, el("span", { class: "button-row" }, markPicked, markAll));
    // The assistant's marks (MA4): a person confirms them, the chosen
    // records' or every record the filter "marked by the assistant" lists.
    const byAssistant = new Set(); // records seen with an assistant's mark
    const confirmPicked = el("button", { type: "button", class: "small" });
    const confirmAll = el("button", { type: "button", class: "small" });
    const confirmBar = el("div", { class: "mark-bar" }, el("span", { class: "muted" }, "The assistant's marks"), el("span", { class: "button-row" }, confirmPicked, confirmAll));
    const showBar = () => {
      markPicked.textContent = `Mark ${nf.format(picked.size)} chosen`;
      markPicked.disabled = picked.size === 0;
      markAll.textContent = shown ? `Mark all ${nf.format(shown.total)} that match` : "Mark all that match";
      markAll.disabled = !shown || shown.total === 0;
      const theirs = [...picked].filter((id) => byAssistant.has(id)).length;
      const filtered = form.elements.review.value === "by_assistant";
      confirmPicked.textContent = `Confirm ${nf.format(theirs)} chosen`;
      confirmPicked.disabled = theirs === 0;
      confirmAll.textContent = shown ? `Confirm all ${nf.format(shown.total)} that match` : "Confirm all that match";
      confirmAll.hidden = !filtered;
      confirmAll.disabled = !shown || shown.total === 0;
      confirmBar.hidden = !(shown && (filtered && shown.total > 0 || shown.rows.some((r) => r.assistant_verdict)));
    };
    const mark = async (request, count) => {
      const verdict = markVerdict.value;
      try {
        const answer = await send("/api/marks", Object.assign({ verdict, note: markNote.value.trim() }, request));
        refill(markNotice, banner("success", `${nf.format(answer.marked)} ${answer.marked === 1 ? "record" : "records"} marked ${verdictNames[verdict].toLowerCase()}.`, "It is written to the log."));
        picked.clear();
        markNote.value = "";
        ownChange = true;
        view.classList.add("loading");
        run();
      } catch (err) {
        if (err.message !== "login required") refill(markNotice, banner("error", "Not marked.", err.message));
      }
      return count;
    };
    markPicked.addEventListener("click", () => mark({ ids: [...picked] }));
    const confirmMarks = async (request) => {
      try {
        const answer = await send("/api/marks", Object.assign({ confirm: true, note: markNote.value.trim() }, request));
        refill(markNotice, banner("success", `The assistant's marks of ${nf.format(answer.marked)} ${answer.marked === 1 ? "record" : "records"} confirmed.`, "They count as your review now. It is written to the log."));
        picked.clear();
        markNote.value = "";
        ownChange = true;
        view.classList.add("loading");
        run();
      } catch (err) {
        if (err.message !== "login required") refill(markNotice, banner("error", "Not confirmed.", err.message));
      }
    };
    confirmPicked.addEventListener("click", () => confirmMarks({ ids: [...picked].filter((id) => byAssistant.has(id)) }));
    confirmAll.addEventListener("click", () => {
      const n = shown ? shown.total : 0;
      if (window.confirm(`Confirm the assistant's marks of all ${nf.format(n)} ${what(n)} that match these filters? Each keeps the verdict the assistant gave it.`)) {
        const f = current();
        delete f.sort;
        confirmMarks({ filter: query(f) });
      }
    });
    markAll.addEventListener("click", () => {
      const n = shown ? shown.total : 0;
      if (window.confirm(`Mark all ${nf.format(n)} ${what(n)} that match these filters as ${verdictNames[markVerdict.value].toLowerCase()}?`)) {
        const f = current();
        delete f.sort;
        mark({ filter: query(f) });
      }
    });

    let shown = null;      // the list on screen
    let pending = null;    // a newer answer, waiting for "Show"
    let ownChange = true;  // the next answer follows the user's own change: draw it at once
    const names = { alerts: ["alert", "alerts"], all: ["record", "records"], incomplete: ["incomplete analysis", "incomplete analyses"] };
    const what = (n = 2) => names[state.kind][n === 1 ? 0 : 1];

    // A poll that brings a changed list does not move the rows under the
    // pointer (P25): a bar offers the new list instead.
    const offer = (l) => {
      pending = l;
      const added = l.total - shown.total;
      refill(fresh,
        added > 0 ? `${nf.format(added)} new ${what(added)}.` : "The list has changed.",
        el("button", { type: "button", class: "small", onclick: () => draw(pending) }, "Show"));
      fresh.hidden = false;
    };

    const pager = (l, where) => {
      const first = l.total ? (l.page - 1) * pageSize + 1 : 0, lastN = Math.min(l.total, l.page * pageSize);
      const order = form.elements.sort.value === "score" ? "highest score first" : "newest first";
      const go = (to) => {
        state.page = to;
        ownChange = true;
        sync();
        view.classList.add("loading");
        run();
        if (where === "bottom") window.scrollTo(0, 0);
      };
      return el("div", { class: "pager " + where },
        el("span", { class: "muted" }, l.total ? `${nf.format(first)}–${nf.format(lastN)} of ${nf.format(l.total)} ${what()} · ${order}` : ""),
        el("span", { class: "grow" }),
        l.pages > 1 ? [
          el("span", { class: "muted" }, `Page ${l.page} of ${l.pages}`),
          pageButtons(l.page, l.pages, go, "Newer page", "Older page")] : null);
    };

    const draw = (l) => {
      shown = l;
      pending = null;
      for (const r of l.rows) {
        if (r.assistant_verdict) byAssistant.add(r.id);
        else byAssistant.delete(r.id);
      }
      fresh.hidden = true;
      const ruleLink = (id) => "/alerts?" + query({ ...current(), rule: id });
      showBar();
      const exportQuery = (format) => "/api/export?" + query({ ...current(), format });
      replace(el("div", { class: "stack" }, markNotice, card(null,
        analyst && l.rows.length ? [bar, confirmBar] : null,
        l.rows.length ? el("div", { class: "export-bar" }, el("span", { class: "muted" }, `Export these ${nf.format(l.total)}:`),
          el("a", { class: "button small ghost", href: exportQuery("csv") }, "CSV", icon("download")), el("a", { class: "button small ghost", href: exportQuery("jsonl") }, "JSON Lines", icon("download"))) : null,
        l.rows.length ? [pager(l, "top"), listTable(l.rows, {
          status: state.kind === "all", rules: ruleLink, apps: l.applications.length > 1, verdict: true, found: l.ml,
          pick: analyst ? picked : null, onPick: showBar,
        }), l.pages > 1 ? pager(l, "bottom") : null]
          : el("p", { class: "empty" }, `No ${what()} match these filters.`))), false);
    };

    const load = async () => {
      const url = "/api/alerts?" + query({ ...current(), page: state.page });
      const l = await api(url);
      showApps(l.applications);
      if (l.ml) foundField.hidden = false;
      if (l.pages < state.page && state.page > 1) {
        state.page = l.pages;
        sync();
        return load();
      }
      if (same(url, l)) return;
      if (shown && !ownChange) {
        offer(l);
        return;
      }
      ownChange = false;
      draw(l);
    };

    // The active filters, each with a button that removes it (P22).
    const showActive = () => {
      const items = [];
      if (state.from) items.push([`Period ${fmtSpan(state.from, state.to)}`, () => { state.from = state.to = ""; period.show(); }]);
      const labels = { rule: "Rule", group: "Group", side: "Found in", found_by: "Found by", app: "Application", ip: "IP", location: "Location", min_score: "Score at least", review: "Review" };
      const foundNames = { rules: "the rules only", ml: "the ML layer only", both: "the rules and the ML layer" };
      for (const [f, label] of Object.entries(labels)) {
        const v = form.elements[f].value.trim();
        const text = f === "app" ? appName(v) : f === "review" ? (v === "by_assistant" ? "marked by the assistant" : (verdictNames[v] || v).toLowerCase()) : f === "side" ? "the " + v : f === "found_by" ? foundNames[v] || v : v;
        if (v) items.push([`${label} ${text}`, () => { form.elements[f].value = ""; }]);
      }
      activeBox.hidden = items.length === 0;
      refill(activeBox,
        items.map(([text, clear]) => el("button", { type: "button", class: "filter-chip", "aria-label": "Remove the filter " + text, onclick: () => { clear(); apply(); } }, text, el("span", { "aria-hidden": "true" }, " ×"))),
        items.length ? el("button", { type: "button", class: "link", onclick: () => { for (const [, clear] of items) clear(); apply(); } }, "Clear filters") : null);
    };

    const apply = () => {
      state.page = 1;
      picked.clear();
      ownChange = true;
      sync();
      showActive();
      view.classList.add("loading");
      run();
    };

    segmented(document.getElementById("kind"), state.kind, (v) => { state.kind = v; apply(); });
    period.onChange((v) => { state.range = v; state.from = state.to = ""; apply(); });
    period.show(state.from !== "");
    let typing = null;
    form.addEventListener("submit", (e) => { e.preventDefault(); clearTimeout(typing); apply(); });
    form.addEventListener("input", (e) => {
      if (e.target.tagName !== "INPUT") return;
      clearTimeout(typing);
      typing = setTimeout(apply, 400);
    });
    form.addEventListener("change", (e) => { if (e.target.tagName === "SELECT") apply(); });
    showActive();
    const run = every(load);
  }

  // ---- One alert ----

  async function alertPage() {
    const id = body.dataset.id;
    const back = document.getElementById("back");

    // The list this record was opened from: the back link returns to it,
    // with its filters, and the steps go through it (P26, P30).
    let list = null;
    try { list = JSON.parse(stored("sessionStorage", "ids.list") || "null"); } catch (e) { list = null; }
    if (list && Array.isArray(list.ids) && typeof list.url === "string" && list.url.startsWith("/") && !list.url.startsWith("//") && list.ids.includes(id)) {
      // The breadcrumb names the page the list is on.
      back.href = list.url;
      const from = list.url.split("?")[0].split("/").map((x) => { try { return decodeURIComponent(x); } catch (e) { return x; } });
      back.textContent = from[1] === "alerts" ? "Alerts" : from[1] === "" ? "Overview" : from[1] === "rules" && from[2] ? "Rule " + from[2]
        : (from[1] === "clients" || from[1] === "applications") && from[2] ? from[2] : "Back";
      const i = list.ids.indexOf(id);
      const step = (a, other) => {
        if (!other) return;
        a.href = "/alerts/" + encodeURIComponent(other);
        a.hidden = false;
      };
      step(document.getElementById("newer"), list.ids[i - 1]);
      step(document.getElementById("older"), list.ids[i + 1]);
    }

    let r;
    try {
      r = await api("/api/records/" + encodeURIComponent(id));
    } catch (err) {
      if (err.message === "login required") return;
      if (err.status === 404) {
        replace(card(null, el("h1", {}, "Record not found"),
          el("p", {}, "This record is no longer kept, or the address is wrong. Record files rotate: when the newest file is full, the oldest is removed.")));
      } else {
        failed(err);
      }
      return;
    }
    const req = r.request || {}, a = r.analysis || {}, s = r.score || {}, e = r.engine || {};
    const findings = r.findings || [];
    // A finding of a rule tried out added nothing to the score: it is
    // shown apart (Q5 of docs/engine/development-plan-config-format.md).
    const attack = findings.filter((f) => !scoring(f.rule_id) && !f.try_out && f.side !== "response");
    // Findings of response rules are shown apart (B7 of
    // docs/engine/development-plan-response-rules.md).
    const responseFindings = findings.filter((f) => !scoring(f.rule_id) && !f.try_out && f.side === "response");
    const triedFindings = findings.filter((f) => f.try_out);
    const out = r.outbound_score;
    const scores = findings.filter((f) => scoring(f.rule_id));
    const hitGroups = [...new Set(attack.concat(responseFindings).map((f) => groupOf(f.rule_id)))];
    const ip = r.client && r.client.ip;
    const line = `${req.method} ${req.path}${req.query ? "?" + req.query : ""} ${req.version || ""}`.trim();
    document.title = `${r.alert ? "Alert" : "Record"} ${fmtTime(r.time)} · IDS dashboard`;
    // The request, as near as the record keeps it, can go into a mix of the
    // sandbox (X8 of docs/dashboard/development-plan-rule-sandbox.md).
    const written = recordRequest(r);
    const toMix = analyst ? mixRequestAdder(() => ({
      name: cutName(`${r.alert ? "Alert" : "Record"} ${fmtTime(r.time)}: ${req.method} ${req.path}`), text: written.text, client: written.client,
      body_crlf: false, expect: "", expect_ids: [], no_expect_ids: [] }),
    `Written from the record${written.lacks.length ? ", without " + written.lacks.join(" and ") : ""}; secret values stay masked, so the request is near the one received, not the same.` +
      (r.full ? "" : " With full_requests on, alerts keep every header and the body.")) : null;

    // One entry per rule, in the order the rules matched; the places it
    // matched open below it (P29). The score rule is not a finding of its
    // own: the score is in the title.
    const byRuleOf = (list) => {
      const m = new Map();
      for (const f of list) {
        if (!m.has(f.rule_id)) m.set(f.rule_id, []);
        m.get(f.rule_id).push(f);
      }
      return m;
    };
    const byRule = byRuleOf(attack), triedByRule = byRuleOf(triedFindings), responseByRule = byRuleOf(responseFindings);
    const openAll = attack.length <= 8;
    const entriesOf = (m, open) => [...m].map(([rule, places]) => {
      const f = places[0];
      return el("details", { class: "finding", "data-key": "rule-" + rule, open },
        el("summary", {},
          el("a", { href: "/alerts?" + query({ kind: "all", rule, range: "all" }), title: "Every record of this rule" }, String(rule)),
          severity(f.severity),
          el("span", { class: "msg" }, f.message || "–"),
          el("span", { class: "muted" }, groupOf(rule)),
          el("span", { class: "muted nowrap" }, places.length === 1 ? "1 place" : `${places.length} places`),
          f.matched ? el("span", { class: "first" }, f.location + ": ", el("code", {}, short(f.matched, 120))) : null),
        el("div", { class: "table-wrap" }, el("table", {},
          el("thead", {}, el("tr", {}, el("th", {}, "Where"), el("th", {}, "Matched"), el("th", {}, "Rule data"))),
          el("tbody", {}, places.map((p) => el("tr", {},
            el("td", { class: "mono loc" }, p.location || "–"),
            el("td", { class: "wrap" }, p.matched ? el("code", {}, p.matched) : "–", p.message !== f.message ? el("div", { class: "sub" }, p.message) : null),
            el("td", { class: "wrap sub" }, p.data || "–")))))));
    });
    const ruleEntries = entriesOf(byRule, openAll), triedEntries = entriesOf(triedByRule, false), responseEntries = entriesOf(responseByRule, responseFindings.length <= 8);

    const categoryList = Object.entries(s.categories || {});
    // Some rules add to the total only, so the categories can sum to less:
    // in CRS 4.30.0 the rules of files 911, 913 and 922, and all of 920 but
    // one.
    const uncategorised = (s.total || 0) - categoryList.reduce((n, [, v]) => n + v, 0);
    const json = JSON.stringify(r, null, 2);
    const clientCount = el("span", { class: "muted" }, "…");
    // The review (G1, G5): the verdict, a form for analysts and admins,
    // and the record's marks, filled in below.
    const reviewBox = el("section", { class: "card review" }, el("h2", {}, "Review"), el("p", { class: "muted" }, "…"));

    // What the live input knows besides the request (T5, T10, C6): the
    // proxy's own ID and time, the connection, TLS and the response.
    const proxy = r.proxy, conn = r.connection, tls = r.tls, resp = r.response;
    const addr = (a) => (a ? hostPort(a.ip, a.port) : "");
    const responseNotes = {
      "type not copied": "the body was not copied: the copier copies only some types (text/plain, text/html, text/xml and application/json by default)",
      "not finished": "the copy was sent while the response was still running (max_wait)",
      "upgraded": "the connection became another protocol, such as a WebSocket",
      "handler error": "the application returned an error and the proxy wrote the response itself; only the status is known",
    };
    const proxyCard = proxy ? card("Proxy", kv([
      ["Proxy request ID", [el("code", {}, proxy.request_id), copyButton(proxy.request_id, "the proxy's request ID")]],
      ["Received by the proxy", fmtTime(proxy.received)],
      ["Analysed", fmtTime(r.time)],
      ["Connection from", conn ? addr(conn) + (ip && conn.ip !== ip ? " (a proxy in front of it; the client is " + ip + ")" : "") : ""],
      ["TLS", tls ? `${tls.version}, ${tls.cipher}` : "no (plain HTTP)"],
      ["Server name (SNI)", tls && tls.server_name],
      ["Protocol (ALPN)", tls && tls.alpn]])) : null;
    // How far the response rules read the body (B8): "inspected" and the
    // others, with the reason.
    const responseRead = resp && resp.analysis ? (resp.analysis === "inspected" ? "yes, all of it"
      : resp.analysis === "empty" ? "no body" : resp.analysis + (resp.reason ? " — " + resp.reason : "")) : "";
    const responseCard = proxy || resp ? card("Response", resp ? kv([
      ["Status", String(resp.status)],
      ["Content type", resp.content_type],
      ["Encoding", resp.encoding ? resp.encoding + (resp.decoded ? " (unzipped by the IDS)" : "") : ""],
      ["Body length", bytes(resp.body_length)],
      ["Copied", proxy ? (resp.body_copied < resp.body_length ? `${bytes(resp.body_copied)} of it` : resp.body_length ? "all of it" : "") : ""],
      ["Note", resp.note ? responseNotes[resp.note] || resp.note : ""],
      ["Read by the rules", responseRead]])
      : el("p", { class: "muted" }, "No response was written when the copy was made: the client went away, or the application had not answered yet.")) : null;

    // The application and its profile's findings (F9), apart from the
    // rule findings and the score (M10).
    const app = r.application, prof = r.profile;
    const modes = { alert: "alert: a profile finding makes the request an alert", monitor: "monitor: profile findings are recorded, not alerts" };
    const profileCard = app ? card("Application and profile", kv([
      ["Application", app.name === "none" ? "No application: only the rules checked this request"
        : el("a", { href: "/alerts?" + query({ kind: "all", app: app.name, range: "all" }), title: "Every record of this application" }, app.name)],
      ["Profile mode", modes[app.mode] || app.mode],
      ["Paranoia level", app.paranoia_level !== e.paranoia_level ? `${app.paranoia_level} (the application's; the configuration's is ${e.paranoia_level})` : String(app.paranoia_level)],
      ["Body checked", prof && !prof.body_checked ? "no — the body was not read to its end, so its parameters were not checked" : ""]]),
    prof ? (prof.findings.length
      ? el("div", { class: "table-wrap" }, el("table", {},
        el("thead", {}, el("tr", {}, el("th", {}, "Finding"), el("th", {}, "Where"), el("th", {}, "What"))),
        el("tbody", {}, prof.findings.map((f) => el("tr", {},
          el("td", { class: "nowrap" }, f.kind), el("td", { class: "mono loc" }, f.location), el("td", { class: "wrap" }, f.message))))))
      : el("p", { class: "muted" }, "The request is what the profile allows.")) : null,
    prof && prof.omitted ? el("p", { class: "muted" }, `${nf.format(prof.omitted)} more findings are not kept in the record.`) : null) : null;
    replace(el("div", { class: "stack" },
      el("div", { class: "detail-head" },
        el("h1", { class: "request-title" }, el("span", { class: "method" }, (req.method || "?") + " "), short(`${req.path || ""}${req.query ? "?" + req.query : ""}`, 200)),
        el("p", { class: "summary" },
          badge({ alert: r.alert, alert_by: r.alert_by, incomplete: !a.complete }),
          r.alert_by ? el("span", {}, alertBy(r.alert_by)) : null,
          // "Alert by the profile" already says it.
          prof && prof.findings.length && !(r.alert_by || []).includes("profile") ? profileBadge([...new Set(prof.findings.map((f) => f.kind))]) : null,
          el("span", {}, fmtTime(r.time)),
          el("span", {}, "from ", ip || "an unknown address"),
          hitGroups.length ? el("span", {}, hitGroups.join(", ")) : null,
          el("span", {}, `score ${s.total} / ${s.threshold}`),
          out ? el("span", {}, `response score ${out.total} / ${out.threshold}`) : null,
          r.ml && typeof r.ml.score === "number" ? el("span", {}, `ML score ${mlNum(r.ml.score)} / ${mlNum(r.ml.threshold)}`) : null)),
      reviewBox,
      el("div", { class: "grid-2" },
        card("Decision", kv([
          ["Score", `${s.total} (threshold ${s.threshold})`],
          ["Response score", out ? `${out.total} (threshold ${out.threshold})` : ""],
          ["By category", categoryList.length || uncategorised > 0 ? el("ul", { class: "plain" },
            categoryList.map(([k, v]) =>
              el("li", {}, categories[k] || k, " ", el("strong", {}, String(v)), " ", el("span", { class: "muted" }, `(${k})`))),
            uncategorised > 0 ? el("li", { title: "These rules add to the total score only, such as most protocol rules (CRS files 911, 913, 920 and 922)." },
              "No category ", el("strong", {}, String(uncategorised)), " ", el("span", { class: "muted" }, "(rules that add to the total only)")) : null) : ""],
          ["Alert by", r.alert_by ? r.alert_by.join(", ") : ""],
          ["Found by", r.found_by ? r.found_by.join(", ") : ""],
          ["Decided by", r.decided_by],
          ["Record", [el("code", {}, r.id), copyButton(r.id, "the record ID")]],
          ["Run", el("code", {}, r.run)]])),
        card("Who and where", kv([
          ["Client IP", ip ? [el("a", { href: "/alerts?" + query({ kind: "all", ip, range: "all" }) }, ip), copyButton(ip, "the IP address")] : "not known"],
          ["Client from", proxy ? "the proxy: the connection, or a trusted proxy's header" : ""],
          ["Last 24 hours", ip ? clientCount : ""],
          ["Client port", r.client && r.client.port],
          ["Host", r.server && r.server.host],
          ["Server address", r.server ? hostPort(r.server.ip, r.server.port) : ""]]))),
      card("Request", kv([
        ["Request line", [el("code", { class: "wrap" }, line), copyButton(line, "the request line")]],
        ["User-Agent", req.user_agent],
        ["Referer", req.referer],
        ["Content type", req.content_type],
        ["Body length", req.body_length !== undefined ? bytes(req.body_length) : ""],
        ["Header names", req.header_names && req.header_names.length ? chips(req.header_names) : ""],
        ["Cookies", req.cookies && req.cookies.length ? chips(req.cookies.map((c) => `${c.name} #${c.hash}`)) : ""]]),
        el("p", { class: "muted" }, "Secret values (passwords, tokens, cookies, Authorization) are masked before a record is written."),
        toMix ? [el("div", { class: "button-row" }, toMix.button), toMix.box] : null),
      proxyCard || responseCard ? el("div", { class: "grid-2" }, proxyCard, responseCard) : null,
      card("Analysis", kv([
        ["Complete", a.complete ? "yes" : "no — a clean result does not cover the parts that were not inspected"],
        ["Body", `${a.body}${a.body_format ? " as " + a.body_format : ""}${a.body_reason ? " (" + a.body_reason + ")" : ""}`],
        ["Notes", (a.issues || []).map((i) => `${i.part}: ${i.message}`).join("; ")]])),
      profileCard,
      mlCard(r.ml),
      el("section", { class: "card" },
        el("h2", {}, `Rule findings: ${byRule.size} ${byRule.size === 1 ? "rule" : "rules"}, ${attack.length} ${attack.length === 1 ? "place" : "places"}`),
        ruleEntries.length ? el("div", { class: "findings" }, ruleEntries)
          : el("p", { class: "muted" }, responseFindings.length ? "No rule matched the request; response rules matched its response, below."
            : prof && prof.findings.length ? "No rule matched; the record was written for the profile's findings."
              : (r.found_by || []).includes("ml") ? "No rule matched; the record was written for the ML layer's finding, above."
                : "No rule matched; the record was written because the analysis is incomplete."),
        scores.map((f) => el("p", { class: "muted" }, `Score rule ${f.rule_id}: ${f.message}`))),
      responseEntries.length ? el("section", { class: "card" },
        el("h2", {}, `Response findings: ${responseByRule.size} ${responseByRule.size === 1 ? "rule" : "rules"}, ${responseFindings.length} ${responseFindings.length === 1 ? "place" : "places"}`),
        brief("The application's answer showed what these rules look for.", "CRS's response rules find leaks in what the application sent back: database errors, stack traces, directory listings, web shells. They count on the response's own score. The record keeps only the part of the body that matched."),
        el("div", { class: "findings" }, responseEntries)) : null,
      triedEntries.length ? el("section", { class: "card" },
        el("h2", {}, `Tried out, not counted: ${triedByRule.size} ${triedByRule.size === 1 ? "rule" : "rules"}`),
        brief("These rules are tried out: they found this, and added nothing to the score.", "A rule is tried out by an exception, for every application or for one, perhaps on some paths only. When its findings look right, the exception is taken back and the rule counts again; the preview of that change shows the alerts it would make."),
        el("div", { class: "findings" }, triedEntries)) : null,
      r.full ? card("Full request (full_requests is on)",
        el("div", { class: "table-wrap" }, el("table", {}, el("tbody", {}, r.full.headers.map(([n, v]) => el("tr", {}, el("th", {}, n), el("td", { class: "mono wrap" }, v)))))),
        r.full.body ? el("pre", { class: "block" }, r.full.body) : null) : null,
      el("details", { class: "card", "data-key": "raw" }, el("summary", {}, "The record as JSON"),
        el("div", { class: "raw-tools" }, copyButton(json, "the record as JSON")),
        el("pre", { class: "block" }, json)),
      el("details", { class: "card", "data-key": "engine" }, el("summary", {}, "Engine"), kv([
        ["Version", `${e.version}${e.revision ? " (" + e.revision.slice(0, 12) + ")" : ""}`],
        ["Rules", e.crs],
        ["Paranoia level", app ? `${app.paranoia_level} for this request; the configuration's is ${e.paranoia_level}` : e.paranoia_level],
        ["Configuration", el("code", { class: "wrap" }, e.config)]]))));

    async function loadReview() {
      let m;
      try {
        m = await api("/api/marks/" + encodeURIComponent(id));
      } catch (err) {
        if (err.message !== "login required") refill(reviewBox, el("h2", {}, "Review"), banner("error", "The marks could not be loaded.", err.message));
        return;
      }
      // The person's newest mark is the review; the assistant's newest mark,
      // when no person has confirmed or replaced it, is shown apart (MA4).
      const people = m.history.filter((h) => !h.token);
      const last = people.length ? people[people.length - 1] : null;
      const theirs = m.assistant_verdict ? m.history[m.history.length - 1] : null;
      const earlier = m.history.filter((h) => h !== last && h !== theirs);
      const byWhom = (h) => h.via ? `the assistant, with the access token ${h.via} of ${h.user}` : h.user;
      const notice = el("div", { "aria-live": "polite" });
      let form = null;
      if (analyst) {
        const verdict = el("select", { name: "verdict", "aria-label": "Verdict" },
          verdictOrder.map((v) => el("option", { value: v, selected: v === m.verdict }, verdictNames[v])));
        const note = el("input", { name: "note", placeholder: "Note (optional)", maxlength: 1000, autocomplete: "off", value: last && last.note ? last.note : "" });
        const help = el("span", { class: "muted" }, verdictHelp[m.verdict]);
        verdict.addEventListener("change", () => { help.textContent = verdictHelp[verdict.value]; });
        form = el("form", { class: "mark-bar" }, verdict, note, el("button", { type: "submit", class: "small primary" }, "Save"), help);
        form.addEventListener("submit", async (e) => {
          e.preventDefault();
          try {
            await send("/api/marks", { verdict: verdict.value, note: note.value.trim(), ids: [id] });
            await loadReview();
          } catch (err) {
            if (err.message !== "login required") refill(notice, banner("error", "Not marked.", err.message));
          }
        });
      }
      const confirm = async () => {
        try {
          await send("/api/marks", { confirm: true, note: "", ids: [id] });
          await loadReview();
        } catch (err) {
          if (err.message !== "login required") refill(notice, banner("error", "Not confirmed.", err.message));
        }
      };
      refill(reviewBox,
        el("div", { class: "card-head" }, el("h2", {}, "Review"), verdictBadge(m.verdict)),
        last ? el("p", {}, `${verdictNames[last.verdict]}, by ${last.user}, ${fmtTime(last.time)}.`, last.note ? [" ", el("span", { class: "muted" }, "Note: "), last.note] : null)
          : el("p", { class: "muted" }, "No person has marked this record yet."),
        theirs ? el("div", { class: "assistant-review" },
          el("p", {}, "The assistant marked it ", verdictBadge(theirs.verdict), ` with the access token ${theirs.via} of ${theirs.user}, ${fmtTime(theirs.time)}. No person has confirmed it, so it doesn't count as a review.`,
            theirs.note ? [" ", el("span", { class: "muted" }, "Note: "), theirs.note] : null),
          analyst ? el("p", {}, el("button", { type: "button", class: "small", onclick: confirm }, `Confirm: ${verdictNames[theirs.verdict].toLowerCase()}`),
            el("span", { class: "muted" }, " or choose another verdict below")) : null) : null,
        form, notice,
        earlier.length ? el("details", { class: "table-view", "data-key": "marks" }, el("summary", {}, `Earlier marks: ${earlier.length}`),
          el("div", { class: "table-wrap" }, el("table", {},
            el("thead", {}, el("tr", {}, el("th", {}, "Time"), el("th", {}, "By"), el("th", {}, "Verdict"), el("th", {}, "Note"))),
            el("tbody", {}, earlier.slice().reverse().map((h) => el("tr", {},
              el("td", { class: "nowrap" }, fmtTime(h.time)), el("td", {}, byWhom(h)), el("td", {}, verdictBadge(h.verdict)), el("td", { class: "wrap" }, h.note || "–"))))))) : null);
    }
    loadReview();

    // How often this client appears: records and alerts of the last day.
    if (ip) {
      try {
        const [all, alerts] = await Promise.all([
          api("/api/alerts?" + query({ kind: "all", ip, range: "24h" })),
          api("/api/alerts?" + query({ kind: "alerts", ip, range: "24h" }))]);
        clientCount.className = "";
        clientCount.replaceChildren(el("a", { href: "/alerts?" + query({ kind: "all", ip, range: "24h" }) },
          `${nf.format(all.total)} ${all.total === 1 ? "record" : "records"}, ${nf.format(alerts.total)} ${alerts.total === 1 ? "alert" : "alerts"}`));
      } catch (err) {
        clientCount.textContent = "could not be counted";
      }
    }
  }

  // ---- Own rules (stage 3 of docs/engine/development-plan-own-rules.md) ----

  // ownEditor is the New rule form (N1): conditions that must all match, a
  // message, a severity, and the requests the rule is for. It shows the
  // rule as the dashboard writes it; an admin may edit that text instead,
  // which the IDS checks as it checks every own rule (N4). start is
  // { rule, form, text }: rule 0 for a new rule, form null for a rule only
  // its text can show. close takes the editor away.
  //
  // With mode, it writes a draft rule of a mix of the sandbox (X2 of
  // docs/dashboard/development-plan-rule-sandbox.md): mode.url answers as the
  // own-rules draft does, mode.save(answer) keeps the rule in the mix, and
  // close gets the answer. A draft is never applied, so an analyst may
  // write it as text too.
  function ownEditor(info, start, close, mode) {
    const editing = !!start.rule;
    const canText = adminRole || !!mode;
    const notice = el("div", { "aria-live": "polite" });
    const f = start.form ? JSON.parse(JSON.stringify(start.form)) :
      { msg: "", severity: "CRITICAL", applications: [], conditions: [{ place: "REQUEST_FILENAME", test: "beginsWith", value: "" }] };
    f.applications = f.applications || [];
    const placeOf = (name) => info.places.find((x) => x.name === name) || info.places[0];
    const state = { text: editing && !start.form, draft: start.text || "" };
    const box = el("div", { class: "stack own-editor" });

    const condBox = el("div", { class: "stack" });
    const drawConds = () => refill(condBox, f.conditions.map((c, i) => {
      const p = placeOf(c.place);
      const n = `Condition ${i + 1}`;
      return el("div", { class: "own-condition" },
        el("span", { class: "own-word" }, i === 0 ? "If" : "and"),
        el("select", { "aria-label": n + ": place", onchange: (e) => {
          c.place = e.target.value;
          if (!placeOf(c.place).key) c.key = "";
          if (c.test === "ipMatch" && c.place !== "REMOTE_ADDR") c.test = "contains";
          drawConds();
        } }, info.places.map((x) => el("option", { value: x.name, selected: x.name === c.place }, x.label))),
        p.key ? el("input", { class: "own-key", value: c.key || "", maxlength: 100, autocomplete: "off", spellcheck: "false", "aria-label": n + ": name",
          placeholder: p.key === "required" ? "Its name" : "Its name, or empty for every one", oninput: (e) => { c.key = e.target.value; } }) : null,
        el("label", { class: "check-row" }, el("input", { type: "checkbox", checked: !!c.not, onchange: (e) => { c.not = e.target.checked; } }), "not"),
        el("select", { "aria-label": n + ": test", onchange: (e) => { c.test = e.target.value; if (c.test === "ipMatch") c.ignore_case = false; drawConds(); } },
          info.tests.filter((t) => t.name !== "ipMatch" || c.place === "REMOTE_ADDR").map((t) => el("option", { value: t.name, selected: t.name === c.test }, t.label))),
        el("input", { class: "own-value", value: c.value || "", maxlength: 2000, autocomplete: "off", spellcheck: "false", "aria-label": n + ": value",
          placeholder: c.test === "ipMatch" ? "10.0.0.0/8, 192.0.2.7" : "Value", oninput: (e) => { c.value = e.target.value; } }),
        c.test !== "ipMatch" ? el("label", { class: "check-row" }, el("input", { type: "checkbox", checked: !!c.ignore_case, onchange: (e) => { c.ignore_case = e.target.checked; } }), "ignore case") : null,
        f.conditions.length > 1 ? el("button", { type: "button", class: "small", onclick: () => { f.conditions.splice(i, 1); drawConds(); } }, "Remove") : null);
    }), f.conditions.length < 10 ? el("div", {}, el("button", { type: "button", class: "small", onclick: () => {
      f.conditions.push({ place: "REQUEST_FILENAME", test: "contains", value: "" });
      drawConds();
    } }, "Add a condition", icon("add"))) : null);

    // Every request, or the chosen applications and requests of no
    // application (N5).
    const targets = info.applications.concat("none");
    const every1 = el("input", { type: "radio", name: "own-for", value: "every", checked: !f.applications.length });
    const chosen1 = el("input", { type: "radio", name: "own-for", value: "chosen", checked: !!f.applications.length });
    const appBoxes = targets.map((a) => el("label", { class: "check-row" }, el("input", { type: "checkbox", value: a, checked: f.applications.includes(a),
      onchange: () => { chosen1.checked = true; } }), a === "none" ? "Requests of no application" : a));
    const forWho = () => chosen1.checked ? appBoxes.map((l) => l.firstChild).filter((b) => b.checked).map((b) => b.value) : [];

    const msg = el("input", { name: "msg", value: f.msg, maxlength: 200, autocomplete: "off", placeholder: "What it found, as each match shows it", oninput: (e) => { f.msg = e.target.value; } });
    const severity = el("select", { name: "severity", onchange: (e) => { f.severity = e.target.value; } },
      info.severities.map((sv) => el("option", { value: sv.name, selected: sv.name === (f.severity || "").toUpperCase() },
        `${sv.name}: ${sv.points} points${sv.points >= 5 ? ", an alert by itself" : ", an alert only with other points"}`)));

    const textArea = el("textarea", { class: "editor own-text", rows: 14, spellcheck: "false", autocomplete: "off", autocapitalize: "off", wrap: "off",
      "aria-label": "The rule as SecLang text", oninput: (e) => { state.draft = e.target.value; } });
    const shown = el("div", { class: "when-filled" });
    const formNow = () => Object.assign({}, f, { applications: forWho() });
    const label = mode ? "Save the draft" : analyst && !adminRole ? "Propose" : "Add to the pending changes";

    // The draft: the rule's number and text, or why it can't be added.
    const draft = async (body) => {
      try {
        const d = await send(mode ? mode.url : "/api/own-rules/draft", Object.assign({ rule: start.rule || 0 }, body));
        if (d.error) refill(notice, banner("error", "Not ready.", d.error));
        else refill(notice);
        return d;
      } catch (err) {
        if (err.message !== "login required") refill(notice, banner("error", "Not ready.", err.message));
        return null;
      }
    };
    const add = async (change) => {
      if (mode) {
        const d = await draft(change);
        if (d && !d.error && await mode.save(d)) close(d);
        return;
      }
      const kind = editing ? "own_rule_edit" : "own_rule_add";
      const ch = await addChange("global", Object.assign({ kind, rule: start.rule || 0 }, change), notice);
      if (ch) { close(ch); window.scrollTo({ top: 0, behavior: "smooth" }); }
    };
    const cancel = el("button", { type: "button", class: "small", onclick: () => close(null) }, "Cancel");

    const draw = () => {
      if (state.text) {
        textArea.value = state.draft;
        refill(box, el("h3", {}, mode ? (editing ? `Draft rule ${start.rule} as text` : "The new draft rule as text") : editing ? `Rule ${start.rule} as text` : "The new rule as text"),
          el("p", { class: "muted" }, "SecLang, as in CRS's files. The IDS checks it: SecRule only, " +
            (mode ? `a number of its own from ${nf.format(1000)} to ${nf.format(99999)}` : "its number kept") + ", a msg and a severity, and only its severity's score added; no ctl, skipAfter or @pmFromFile."),
          canText ? textArea : el("pre", { class: "block rule-text" }, state.draft),
          notice,
          el("div", { class: "button-row" },
            canText ? el("button", { type: "button", class: "small", onclick: async () => {
              const d = await draft({ text: state.draft });
              if (d && !d.error) refill(notice, banner("success", mode ? "The text can be saved." : "The text can be added.", d.what + "."));
            } }, "Check the text") : null,
            canText ? el("button", { type: "button", class: "small primary", onclick: () => add({ text: state.draft }) }, mode ? "Save the draft" : "Add to the pending changes") : null,
            start.form || !editing ? el("button", { type: "button", class: "small", onclick: () => { state.text = false; draw(); } }, "Back to the form") : null,
            cancel),
          !canText ? el("p", { class: "muted" }, "This rule is written as text, which an admin edits; you can propose to remove it.") : null);
        return;
      }
      drawConds();
      refill(box, el("h3", {}, mode ? (editing ? `Change draft rule ${start.rule}` : "New draft rule") : editing ? `Change rule ${start.rule}` : "New rule"),
        el("p", { class: "muted" }, (mode ? "A draft runs in this mix only, never in the IDS. " : "") +
          "When every condition matches, the rule adds its severity's points to the request's score; 5 makes an alert. It only detects: switching other rules off is what exceptions do."),
        condBox,
        el("div", { class: "form-grid own-fields" },
          formRow("Message", msg, "Shown with every match, on the alert and in the records"),
          formRow("Severity", severity)),
        el("fieldset", { class: "own-for" }, el("legend", { class: "field-label" }, "For"),
          el("label", { class: "check-row" }, every1, "Every request"),
          el("label", { class: "check-row" }, chosen1, "Only:"), el("div", { class: "own-apps" }, appBoxes)),
        shown, notice,
        el("div", { class: "button-row" },
          el("button", { type: "button", class: "small", onclick: async () => {
            const d = await draft({ own: formNow() });
            if (d && d.text) refill(shown, el("div", { class: "sub" }, mode ? `Draft rule ${d.rule}, as the IDS reads it` : `Rule ${d.rule}, as the IDS will read it`), el("pre", { class: "block rule-text" }, d.text));
          } }, "Show the rule"),
          el("button", { type: "button", class: "small primary", onclick: () => add({ own: formNow() }) }, label),
          canText ? el("button", { type: "button", class: "small", onclick: async () => {
            const d = await draft({ own: formNow() });
            if (d && d.text) { state.draft = d.text; state.text = true; draw(); }
          } }, "Edit as text") : null,
          cancel));
    };
    draw();
    return box;
  }

  // added says that a change was added or proposed.
  const added = (ch) => banner("success", ch.proposal ? "Proposed." : "Added to the pending changes.",
    `${ch.what}. ` + (ch.proposal ? "An admin applies it or turns it down." : "It is applied with the others, after their preview, at the top of the page."));

  // ownControls are an own rule's Edit and Remove, for an analyst or an
  // admin; the editor opens in box, and notice says what was done.
  function ownControls(info, row, box, notice, done) {
    if (!analyst) return null;
    return el("span", { class: "own-controls" },
      el("button", { type: "button", class: "small", onclick: () => {
        refill(notice);
        refill(box, ownEditor(info, { rule: row.id, form: row.form, text: row.text }, (ch) => {
          refill(box);
          if (ch) { refill(notice, added(ch)); if (done) done(); }
        }));
        box.scrollIntoView({ behavior: "smooth", block: "nearest" });
      } }, row.form || adminRole ? "Edit" : "Show the text"),
      el("button", { type: "button", class: "small", onclick: async () => {
        refill(box);
        if (await addChange("global", { kind: "own_rule_remove", rule: row.id }, notice) && done) done();
      } }, adminRole ? "Remove" : "Propose to remove"));
  }

  // ownRulesCard is the Rules page's card of own rules: those of the
  // configuration on disk, which may be newer than the run the list below
  // is from, and the New rule button.
  function ownRulesCard(box) {
    if (!box) return;
    const editorBox = el("div", {});
    const notice = el("div", { "aria-live": "polite" });
    let key = "";
    const load = async (force) => {
      const info = await api("/api/own-rules");
      const k = JSON.stringify(info);
      if (!force && k === key) return;
      key = k;
      const reload = () => load(true).catch(() => {});
      const rows = info.rules.map((r) => el("tr", {},
        el("td", {}, el("a", { href: "/rules/" + r.id }, String(r.id))),
        el("td", { class: "wrap" }, r.msg, el("div", { class: "sub" }, "For " + forWhom(r.applications) + (r.form ? "" : "; written as text"))),
        el("td", {}, r.severity),
        el("td", { class: "nowrap" }, ownControls(info, r, editorBox, notice, reload))));
      const newRule = analyst && info.configured && !info.error ? el("button", { type: "button", class: "small primary", onclick: () => {
        refill(notice);
        refill(editorBox, ownEditor(info, { rule: 0, form: null, text: "" }, (ch) => {
          refill(editorBox);
          if (ch) { refill(notice, added(ch)); reload(); }
        }));
      } }, "New rule", icon("add")) : null;
      refill(box, headedCard("Own rules", newRule,
        brief("Rules written for this IDS's own sites; each one only detects.", "When all its conditions match, a rule adds its severity's points to the score. Analysts propose own rules; an admin applies them with the other pending changes for every application, and can undo them."),
        !info.configured ? el("p", { class: "muted" }, "The dashboard does not know the IDS's configuration; name it as ids_config in the dashboard's configuration file to write own rules.") : null,
        info.error ? banner("error", "The own rules can't be shown.", info.error) : null,
        info.configured && !info.error ? (rows.length
          ? el("div", { class: "table-wrap" }, el("table", { class: "wide own-rules" },
            el("thead", {}, el("tr", {}, el("th", {}, "Rule"), el("th", {}, "Description"), el("th", {}, "Severity"), el("th", {}, ""))),
            el("tbody", {}, rows)))
          : el("p", { class: "empty" }, "No own rule yet.")) : null,
        info.file ? el("p", { class: "sub" }, `In ${info.file}, as on disk now; the list below is the rules ids-live ran last.`) : null,
        notice, editorBox));
    };
    load(true).catch((err) => { if (err.message !== "login required") refill(box, banner("error", "The own rules could not be loaded.", err.message)); });
    // A poll leaves the card alone while an editor is open.
    setInterval(() => { if (!live.paused && !editorBox.childNodes.length) load(false).catch(() => {}); }, poll);
  }

  // ---- Rules ----

  // ---- Adding rules to the sandbox (X6 of docs/dashboard/development-plan-rule-sandbox.md) ----

  // showNavMix names the open mix in the navigation after a change.
  function showNavMix(m) {
    const a = document.getElementById("side-mix");
    if (!a || !m) return;
    a.hidden = false;
    a.href = "/sandbox?" + query({ mix: m.id });
    a.title = "The open mix of the sandbox: the Rules tab adds to it";
    a.textContent = `${m.name} · ${m.rules.length} ${m.rules.length === 1 ? "rule" : "rules"}`;
  }

  // sandboxAdder is the part of a page that adds rules to a mix (X6): to
  // the only one; with several it asks which, the open one chosen; with
  // none it makes one, of the IDS's configuration. what() gives the rules
  // to add, as the server takes them: {add: [numbers]} or {file: "942"};
  // done(answer) is called after. The list of mixes is read at each add,
  // so a mix made in another tab is offered too.
  function sandboxAdder(what, done) {
    const notice = el("div", { "aria-live": "polite" });
    const said = (label, a) => {
      showNavMix(a.mix);
      refill(notice, el("div", { class: "stack" }, banner("success",
        a.added ? `${count(a.added, "rule")} added to ${a.mix.name}.` : `Nothing added: ${label} ${label.endsWith("s") ? "were" : "was"} in ${a.mix.name} already.`,
        `The mix has ${count(a.mix.rules.length, "rule")} now; it is the open mix.`),
        el("div", { class: "button-row" }, goLink("/sandbox?" + query({ mix: a.mix.id }), "Open the mix in the sandbox"),
          el("button", { type: "button", class: "small", onclick: () => notice.replaceChildren() }, "Close"))));
      if (done) done(a);
    };
    const addTo = async (id, label) => {
      const body = what();
      if (!body) return;
      try {
        if (!id) id = (await send("/api/sandbox", { name: "From the Rules tab", from: "empty" })).id;
        said(label, await send("/api/sandbox/" + encodeURIComponent(id) + "/rules", body));
      } catch (err) {
        if (err.message !== "login required") refill(notice, banner("error", "Not added to the sandbox.", err.message));
      }
    };
    async function add(label) {
      if (!what()) return;
      let list;
      try {
        list = await api("/api/sandbox");
      } catch (err) {
        if (err.message !== "login required") refill(notice, banner("error", "Your mixes could not be listed.", err.message));
        return;
      }
      if (list.mixes.length < 2) {
        addTo(list.mixes.length ? list.mixes[0].id : "", label);
        return;
      }
      const sel = el("select", { name: "to-mix", "aria-label": "The mix to add to" },
        list.mixes.map((m) => el("option", { value: m.id }, `${m.name} (${count(m.rules, "rule")})`)));
      sel.value = list.mixes.some((m) => m.id === list.open) ? list.open : list.mixes[0].id;
      refill(notice, el("div", { class: "mix-choice" }, el("span", { class: "muted" }, `Add ${label} to`), sel,
        el("span", { class: "button-row" },
          el("button", { type: "button", class: "small primary", onclick: () => addTo(sel.value, label) }, "Add", icon("add")),
          el("button", { type: "button", class: "small", onclick: () => notice.replaceChildren() }, "Cancel"))));
      sel.focus();
    }
    return { notice, add };
  }

  function rulesPage() {
    const form = document.getElementById("filters");
    // On an application's Rules tab the application is fixed (W3).
    const fixed = body.dataset.app || "";
    if (!fixed) {
      changesPanel("global", document.getElementById("changes"));
      ownRulesCard(document.getElementById("own"));
    }
    const appValue = () => fixed || (form.elements.app ? form.elements.app.value : "");
    let data = null;

    // Rules chosen to go into the sandbox (X6): detection rules only, those
    // with a paranoia level; the bar adds them to a mix.
    const mixable = (r) => r.active && (r.paranoia_level || 0) > 0;
    const picked = new Set();
    const addPicked = el("button", { type: "button", class: "small primary" });
    const clearPicked = el("button", { type: "button", class: "small" }, "Clear the choice");
    const adder = analyst ? sandboxAdder(() => (picked.size ? { add: [...picked] } : null), () => { picked.clear(); showPicked(); draw(); }) : null;
    const pickBar = analyst ? el("div", { class: "mark-bar sandbox-bar", hidden: true },
      el("span", { class: "muted", id: "picked-count" }), el("span", { class: "button-row" }, addPicked, clearPicked)) : null;
    // The bar, the question which mix and what was added stay under the
    // header while the page scrolls, as the rules are chosen far below.
    const dock = analyst ? el("div", { class: "sandbox-dock" }, pickBar, adder.notice) : null;
    function showPicked() {
      if (!pickBar) return;
      pickBar.hidden = picked.size === 0;
      pickBar.querySelector("#picked-count").textContent = `${nf.format(picked.size)} ${picked.size === 1 ? "rule" : "rules"} chosen`;
      addPicked.textContent = `Add ${nf.format(picked.size)} ${picked.size === 1 ? "rule" : "rules"} to the sandbox`;
    }
    if (analyst) {
      addPicked.addEventListener("click", () => adder.add(picked.size === 1 ? "the rule" : "the rules"));
      clearPicked.addEventListener("click", () => { picked.clear(); chose(); draw(); });
    }
    // chose follows a change of the choice: what was said of the last one
    // goes.
    function chose() {
      adder.notice.replaceChildren();
      showPicked();
    }
    const fileAdders = new Map(); // a CRS file's number -> its adder
    const fileNumber = (file) => { const m = /^(?:REQUEST|RESPONSE)-(\d{3})-/.exec(file); return m ? m[1] : null; };
    const pickCell = (r) => el("td", { class: "pick" }, mixable(r) ? el("input", {
      type: "checkbox", checked: picked.has(r.id), "aria-label": `Choose rule ${r.id} for the sandbox`,
      onchange: (e) => { if (e.target.checked) picked.add(r.id); else picked.delete(r.id); chose(); },
    }) : null);
    const sectionBox = (rules) => {
      const can = rules.filter(mixable);
      if (!can.length) return null;
      const box = el("input", { type: "checkbox", "aria-label": "Choose every rule shown of this file for the sandbox",
        onchange: (e) => { for (const r of can) { if (e.target.checked) picked.add(r.id); else picked.delete(r.id); } chose(); draw(); } });
      box.checked = can.every((r) => picked.has(r.id));
      return box;
    };
    let own = true; // the user changed the filters: sections open as the filters say
    const status = (r, level) => (!r.active ? "excluded" : r.not_for ? "not_for" : r.off ? "off" : (r.paranoia_level || 0) > level ? "above" : r.tried_out ? "tried" : "runs");

    // An application's exception of the rule, below its status (F9).
    const exceptionNote = (r) => [
      r.by ? el("div", { class: "sub" }, "By the exception of its " + r.by) : null,
      r.skips ? el("div", { class: "sub" }, "Skips " + r.skips.join(", ") + ": " + r.exception_reason) : null,
      (r.on_paths || []).map((n) => el("div", { class: "sub" }, `${n.change[0].toUpperCase() + n.change.slice(1)} on ${n.paths.join(", ")}${n.by ? " (" + n.by + ")" : ""}: ${n.reason}`)),
      r.no_effect ? el("div", { class: "sub" }, r.no_effect) : null];

    // On an application's Rules tab, an analyst or admin changes a rule
    // for that application only (W6): off, skipping places, or back on.
    const notice = fixed ? el("div", { "aria-live": "polite" }) : null;
    const editRule = (r, tr) => {
      const next = tr.nextElementSibling;
      if (next && next.classList.contains("editor")) { next.remove(); return; }
      const box = el("div", { "aria-live": "polite" });
      // The rule's own exception for every path; a group's or a tag's
      // is taken back on the Settings tab.
      const excepted = !r.by && (r.off || (r.skips && r.skips.length) || r.tried_out);
      const choice = el("select", { name: "what" },
        !r.off ? el("option", { value: "off" }, `Off for ${fixed}`) : null,
        el("option", { value: "skip" }, `Skip places for ${fixed}`),
        el("option", { value: "try_out" }, `Try out for ${fixed}: it finds, and is not counted`),
        excepted ? el("option", { value: "on" }, `Back on for ${fixed}, without exception`) : null);
      const places = el("input", { name: "places", placeholder: "ARGS:search, REQUEST_COOKIES:session", autocomplete: "off", spellcheck: "false" });
      const paths = el("input", { name: "paths", placeholder: "every path; or /search, /api/*", autocomplete: "off", spellcheck: "false" });
      const reason = el("input", { name: "reason", placeholder: "Why? It is shown with the exception", maxlength: 1000, autocomplete: "off" });
      const placesRow = formRow("Places to skip", places), pathsRow = formRow("Only on paths", paths), reasonRow = formRow("Reason", reason);
      const show = () => { placesRow.hidden = choice.value !== "skip"; pathsRow.hidden = reasonRow.hidden = choice.value === "on"; };
      choice.addEventListener("change", show);
      const row = el("tr", { class: "editor" }, el("td", { colspan: 8 },
        el("div", { class: "inline-form" }, formRow(`Rule ${r.id}`, choice), placesRow, pathsRow, reasonRow, el("div", { class: "button-row" },
          el("button", { type: "button", class: "small primary", onclick: async () => {
            const onPaths = choice.value !== "on" ? lines(paths.value) : [];
            let change = { kind: { off: "rule_off", skip: "rule_skip", on: "rule_on" }[choice.value], rule: r.id };
            if (choice.value === "skip") change.targets = lines(places.value);
            if (choice.value === "try_out" || onPaths.length) {
              // Try-out and paths are kinds of exception the rule's own
              // changes don't write.
              const ex = { rule: r.id };
              if (choice.value === "skip") ex.skip = lines(places.value); else ex[choice.value] = true;
              if (onPaths.length) ex.paths = onPaths;
              change = { kind: "exception", exception: ex };
            }
            if (choice.value !== "on") change.reason = reason.value.trim();
            if (await addChange("app:" + fixed, change, box)) { row.remove(); refill(notice, box.firstChild); window.scrollTo({ top: 0, behavior: "smooth" }); }
          } }, adminRole ? "Add to the pending changes" : "Propose"),
          el("button", { type: "button", class: "small", onclick: () => row.remove() }, "Cancel"))), box));
      tr.after(row);
      show();
      choice.focus();
    };
    const changeButton = (r) => fixed && analyst && r.active && !r.not_for ? el("button", { type: "button", class: "link", onclick: (e) => editRule(r, e.currentTarget.closest("tr")) }, "Change…") : null;

    const statusCell = (r, level, app) => {
      switch (status(r, level)) {
        case "excluded":
          return [el("span", { class: "badge excluded" }, "Excluded"), el("div", { class: "sub" }, reasonText(r.reason)), exceptionNote(r)];
        case "off":
          return [el("span", { class: "badge off" }, "Off for " + app), el("div", { class: "sub" }, r.exception_reason), exceptionNote(r)];
        case "not_for":
          return [el("span", { class: "badge off" }, "Not for " + app), el("div", { class: "sub" }, "An own rule for " + forWhom(r.applications))];
        case "above":
          return [el("span", { class: "badge above", title: `Its paranoia level ${r.paranoia_level} is above the level the rules run at (${level}), so the CRS gate rule skips it.` }, `Above level ${level}`), exceptionNote(r)];
        case "tried":
          return [el("span", { class: "badge tried", title: "It runs and its findings are recorded, marked; they add nothing to the score." }, "Tried out"),
            el("div", { class: "sub" }, r.try_out && !r.exception_reason ? "For every application: " + (r.try_out_reason || "") : r.exception_reason), exceptionNote(r)];
        default:
          return [el("span", { class: "badge active" }, "Runs"), exceptionNote(r)];
      }
    };

    // The application selector appears when the run has applications. A
    // choice shows that application's level and exceptions (F11).
    const appField = document.getElementById("app-field");
    let appChoices = "";
    const showApps = (d) => {
      if (fixed || !appField) return;
      const names = (d.applications || []).map((a) => `${a.name}\t${a.paranoia_level}`).concat(d.applications && d.applications.length ? [`none\t${d.engine.paranoia_level}`] : []);
      if (names.join("\n") === appChoices) return;
      appChoices = names.join("\n");
      const chosen = form.elements.app.value;
      refill(form.elements.app, el("option", { value: "" }, `All applications (default level ${d.engine.paranoia_level})`),
        names.map((n) => { const [name, level] = n.split("\t"); return el("option", { value: name }, `${appName(name)} (level ${level})`); }));
      form.elements.app.value = chosen;
      appField.hidden = names.length === 0;
    };

    const are = (n) => `${nf.format(n)} ${n === 1 ? "is" : "are"}`;

    // fileTools adds a whole attack file's detection rules to the sandbox,
    // every level of it, as the mix's configuration has them.
    function fileTools(sec) {
      const n = fileNumber(sec.file) || (sec.rules[0].own ? "own" : null);
      if (!n || !sec.rules.some(mixable)) return null;
      if (!fileAdders.has(n)) fileAdders.set(n, sandboxAdder(() => ({ file: n }), null));
      const a = fileAdders.get(n);
      const k = sec.rules.filter(mixable).length;
      const label = n === "own" ? (k === 1 ? "the own rule" : "the own rules") : k === 1 ? "the file's detection rule" : "the file's detection rules";
      return el("div", { class: "file-tools" },
        el("p", {}, el("button", { type: "button", class: "link", onclick: () => a.add(label) }, icon("add"),
          n === "own" ? (k === 1 ? "Add the own rule to the sandbox" : `Add the ${k} own rules to the sandbox`)
            : k === 1 ? `Add the detection rule of file ${n} to the sandbox` : `Add the ${k} detection rules of file ${n} to the sandbox, at every level`)),
        a.notice);
    }

    // exceptionText says what an exception changes.

    const draw = () => {
      if (!data) return;
      if (!data.run) {
        replace(card(null, el("p", { class: "empty" }, "No start record has been read yet.")));
        return;
      }
      const f = Object.fromEntries(new FormData(form));
      const q = (f.q || "").trim().toLowerCase();
      const level = data.level;
      const chosen = (data.applications || []).find((a) => a.name === data.app);
      // "Off for the application" only means something for an application.
      form.elements.status.querySelector('option[value="off"]').hidden = !chosen;
      form.elements.status.querySelector('option[value="not_for"]').hidden = !data.app;
      const appLabel = data.app ? appName(data.app) : "";
      const counts = { runs: 0, above: 0, excluded: 0, off: 0, not_for: 0 };
      for (const r of data.rules) counts[status(r, level)]++;
      const match = (r) =>
        (f.status === "" || f.status === status(r, level) || (f.status === "fired" && r.fired > 0) || (f.status === "own" && r.own)) &&
        (f.level === "" || String(r.paranoia_level || 0) === f.level) &&
        (q === "" || String(r.id).includes(q) || r.file.toLowerCase().includes(q) || r.group.toLowerCase().includes(q) || (r.msg || "").toLowerCase().includes(q));

      // One section per rule file, in load order (U2, P32).
      const files = new Map();
      for (const r of data.rules) {
        if (!files.has(r.file)) files.set(r.file, []);
        files.get(r.file).push(r);
      }
      let sections = [...files].map(([file, rules]) => ({
        file, rules, shown: rules.filter(match),
        fired: rules.filter((r) => r.fired > 0).length,
        times: rules.reduce((n, r) => n + r.fired, 0),
      })).filter((sec) => sec.shown.length > 0);
      if (f.sort === "fired") {
        sections.sort((a, b) => b.times - a.times);
        for (const sec of sections) sec.shown.sort((a, b) => b.fired - a.fired || a.id - b.id);
      }
      const filtering = q !== "" || f.status !== "" || f.level !== "";
      const shownCount = sections.reduce((n, sec) => n + sec.shown.length, 0);

      // Sections start closed, so the page is a list of the files with what
      // fired in each; a filter opens the sections with matching rules.
      const section = (sec) => el("details", { class: "card section", "data-key": "file-" + sec.file, open: filtering },
        el("summary", {},
          el("span", { class: "file mono" }, sec.file),
          el("span", { class: "muted" }, sec.rules[0].group),
          el("span", { class: "counts muted" }, `${sec.rules.length} ${sec.rules.length === 1 ? "rule" : "rules"} · ${sec.fired} fired` +
            (sec.shown.length < sec.rules.length ? ` · ${sec.shown.length} shown` : ""))),
        analyst ? fileTools(sec) : null,
        // The same column widths in every section (app.css, table.rules).
        el("div", { class: "table-wrap" }, el("table", { class: "wide rules" + (analyst ? " picking" : "") },
          el("colgroup", {}, (analyst ? ["pick"] : []).concat(["id", "msg", "line", "phase", "level", "status", "fired", "fp", "go"]).map((c) => el("col", { class: c }))),
          el("thead", {}, el("tr", {}, analyst ? el("th", { class: "pick" }, sectionBox(sec.shown)) : null,
            ["Rule", "Description", "Line", "Phase", "Level", "Status", "Fired", "False positive"].map((h, i) => el("th", { class: i >= 6 ? "num" : "", title: i === 7 ? "Records of this rule in the period that someone marked false positive, also records that are no longer kept" : null }, h)), goHead())),
          el("tbody", {}, sec.shown.map((r) => linkedRow("/rules/" + r.id + "?" + query({ range: f.range }), null,
            analyst ? pickCell(r) : null,
            el("td", {}, el("a", { class: "row-link", href: "/rules/" + r.id + "?" + query({ range: f.range }), title: "This rule's page: where it runs, and what it found" }, String(r.id))),
            el("td", { class: "wrap" }, r.msg || el("span", { class: "muted" }, "–"),
              r.own ? el("div", { class: "sub" }, "Own rule, for " + forWhom(r.applications)) : null),
            el("td", {}, String(r.line)),
            el("td", {}, String(r.phase)),
            el("td", {}, r.paranoia_level ? String(r.paranoia_level) : "–"),
            el("td", { class: "wrap" }, statusCell(r, level, appLabel), changeButton(r)),
            el("td", { class: "num" }, r.fired ? el("a", { href: "/alerts?" + query({ kind: "all", rule: r.id, range: f.range, app: data.app }) }, nf.format(r.fired)) : "0",
              r.tried ? el("div", { class: "sub nowrap", title: "Records where it found something while tried out: not counted" }, `+${nf.format(r.tried)} tried`) : null),
            el("td", { class: "num" }, r.false_positives ? el("a", { href: "/alerts?" + query({ kind: "all", rule: r.id, range: f.range, app: data.app, review: "false_positive" }) }, nf.format(r.false_positives)) : "–")))))));

      replace(el("div", { class: "stack" },
        notice,
        dock,
        brief([`${nf.format(data.rules.length)} rules`, ` · ${nf.format(counts.runs)} run`, ` · ${nf.format(counts.above)} above level ${level}`, ` · ${nf.format(counts.excluded)} excluded`,
          counts.off ? ` · ${nf.format(counts.off)} off` : "", counts.not_for ? ` · ${nf.format(counts.not_for)} own rules for other requests` : "",
          shownCount !== data.rules.length ? ` · showing ${nf.format(shownCount)}` : ""].join(""),
          `Rules of ${data.engine.crs} at paranoia level ${level}` +
          (data.app ? ` for ${data.app === "none" ? "requests of no application" : "the application " + data.app}` : "") + ". " +
          `Rules above the level are skipped by CRS's level gate; excluded rules are left out by the configuration` +
          (counts.off ? `; rules off are switched off for the application` : "") + ". " +
          `Fired counts ${data.app ? "this application's records only" : "every record"}, from the run that started ${fmtTime(data.time)}.`),
        chosen && !fixed ? el("p", {}, goLink(appLink(chosen.name, "rules"), `${chosen.name}'s own page`)) : null,
        chosen ? card(`Exceptions of ${chosen.name}`,
          chosen.exceptions.length ? el("ul", { class: "plain" }, chosen.exceptions.map((ex) => el("li", {},
            el("strong", {}, upperFirst(exceptionText(ex))), ": ", reasonText(ex.reason),
            ex.note ? el("div", { class: "sub" }, ex.note) : null,
            ex.no_effect ? el("div", { class: "sub" }, "No effect now: " + ex.no_effect) : null)))
            : el("p", { class: "muted" }, "This application's profile has no exceptions."),
          el("p", { class: "muted" }, `Profile ${chosen.profile}, mode ${chosen.mode}, paranoia level ${chosen.paranoia_level}. ` +
            `Hosts ${chosen.hosts.join(", ")}${chosen.paths ? ", paths " + chosen.paths.join(", ") : ""}.`)) : null,
        sections.length ? partsOf(sections.map(section), sections, f.sort === "fired") : card(null, el("p", { class: "empty" }, "No rule matches these filters."))), !own);
      own = false;
    };

    // partsOf puts the response files' sections under a heading of their
    // own, "Responses", and the others under "Requests" (choice 13 of
    // docs/engine/development-plan-response-rules.md), unless the sections
    // are sorted by how often they fired.
    const partsOf = (drawn, secs, byFired) => {
      const first = byFired ? -1 : secs.findIndex((sec) => isResponseRule(sec.rules[0].id));
      if (first < 0) return drawn;
      const head = (title, text) => el("div", { class: "part-head" }, el("h2", {}, title), el("p", { class: "muted" }, text));
      const out = drawn.slice();
      out.splice(first, 0, head("Responses", "CRS's response rules read the application's answer: database errors, stack traces, directory listings, web shells. They add to the response's own score, which file 959 adds up."));
      if (first > 0) out.unshift(head("Requests", "The rules that read the request."));
      return out;
    };

    // The period buttons are outside the form; FormData reads it from here.
    const rangeField = el("input", { type: "hidden", name: "range", value: period.value });
    form.append(rangeField);
    // The filters are kept in the address, as on the alerts page, so that
    // a link or the back button shows the same rules.
    const params = new URLSearchParams(location.search);
    const fields = (fixed ? [] : ["app"]).concat(["status", "level", "q", "sort"]);
    if (!fixed && params.get("app")) form.elements.app.append(el("option", { value: params.get("app") }, appName(params.get("app"))));
    for (const f of fields) if (params.has(f)) form.elements[f].value = params.get(f);
    const sync = () => {
      const p = { range: period.value };
      for (const f of fields) p[f] = form.elements[f].value.trim();
      if (p.sort === "id") p.sort = "";
      history.replaceState(null, "", (fixed ? location.pathname : "/rules") + "?" + query(p));
    };
    const run = every(async () => {
      const url = "/api/rules?" + query({ range: period.value, app: appValue() });
      const d = await api(url);
      showApps(d);
      if (same(url, d)) return;
      data = d;
      draw();
    });
    period.onChange((v) => {
      rangeField.value = v;
      sync();
      view.classList.add("loading");
      run();
    });
    form.addEventListener("submit", (e) => e.preventDefault());
    form.addEventListener("input", (e) => {
      own = true;
      sync();
      if (e.target.name !== "app") {
        draw();
        return;
      }
      view.classList.add("loading");
      run();
    });
    const openAll = (open) => () => { for (const d of view.querySelectorAll("details.section")) d.open = open; };
    document.getElementById("open-all").addEventListener("click", openAll(true));
    document.getElementById("close-all").addEventListener("click", openAll(false));
  }

  // ---- Engine ----

  // ---- The ML model (ML11 of docs/ml/development-plan-ml-layer.md) ----

  // scoreHistogram draws the scores of a period: a column for each bin,
  // on a log scale, as normal traffic outnumbers attacks by far; the bins
  // over the threshold in the alerts' colour; the threshold as a dashed
  // line. Hover or the arrow keys give a bin's numbers; a table view has
  // them all.
  function scoreHistogram(h) {
    const bins = h.bins, n = bins.length;
    const lo = (i) => h.from + i * h.width, hi = (i) => lo(i + 1);
    const over = (i) => lo(i) >= h.threshold;
    const wrap = el("div", { class: "chart", tabindex: 0, role: "group", "aria-label": "The model's scores. The arrow keys move between bins." });
    const W = Math.max(300, Math.round(view.clientWidth - 34)), H = 220, top = 20, left = 48, bottom = 24;
    const plotW = W - left - 8, plotH = H - top - bottom;
    const maxV = Math.max(1, ...bins);
    const decades = Math.max(1, Math.ceil(Math.log10(maxV + 1)));
    const y = (v) => top + plotH - (Math.log10(1 + v) / decades) * plotH;
    const band = plotW / n;
    const barW = Math.max(2, Math.min(24, band - 2));
    const x = (score) => left + ((score - h.from) / (n * h.width)) * plotW;
    const chart = svg("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": `Scores of ${nf.format(h.scored)} requests, by bins ${h.width} wide; threshold ${mlNum(h.threshold)}` });
    for (let d = 0; d <= decades; d++) {
      const v = d === 0 ? 0 : 10 ** d - 1;
      chart.append(svg("line", { class: d === 0 ? "baseline" : "gridline", x1: left, x2: W - 8, y1: y(v), y2: y(v) }));
      const t = svg("text", { class: "tick", x: left - 6, y: y(v) + 4, "text-anchor": "end" });
      t.textContent = d === 0 ? "0" : compact(10 ** d);
      chart.append(t);
    }
    const tip = el("div", { class: "tooltip", hidden: true, "aria-live": "polite" });
    const hits = [];
    let active = -1;
    const show = (i) => {
      if (active >= 0) hits[active].classList.remove("active");
      active = i;
      hits[i].classList.add("active");
      refill(tip,
        el("div", { class: "when" }, `Score ${mlNum(lo(i))} to ${mlNum(hi(i))}`),
        el("div", { class: "line" }, el("span", { class: "key " + (over(i) ? "alerts" : "others") }), el("strong", {}, nf.format(bins[i])), bins[i] === 1 ? "request" : "requests"),
        lo(i) < h.threshold && hi(i) > h.threshold ? el("div", { class: "hint" }, `The threshold ${mlNum(h.threshold)} is in this bin`) : null);
      tip.hidden = false;
      const box = wrap.getBoundingClientRect();
      const px = ((left + (i + 0.5) * band) / W) * box.width;
      tip.style.left = Math.min(Math.max(0, px - 100), box.width - tip.offsetWidth) + "px";
      tip.style.top = "0px";
    };
    const hide = () => {
      tip.hidden = true;
      if (active >= 0) hits[active].classList.remove("active");
    };
    bins.forEach((v, i) => {
      if (v > 0) {
        const bx = left + i * band + (band - barW) / 2;
        chart.append(svg("path", { class: over(i) ? "alerts" : "others", d: barPath(bx, y(v), barW, y(0) - y(v), true) }));
      }
      const hit = svg("rect", { class: "hit", x: left + i * band, y: top, width: band, height: plotH });
      hit.addEventListener("pointerenter", () => show(i));
      hit.addEventListener("pointerleave", hide);
      hits.push(hit);
      chart.append(hit);
    });
    // The threshold, over the bars, with its name and number.
    if (h.threshold >= h.from && h.threshold <= h.from + n * h.width) {
      const tx = x(h.threshold);
      chart.append(svg("line", { class: "threshold", x1: tx, x2: tx, y1: top - 4, y2: top + plotH }));
      const label = svg("text", { class: "threshold-label", x: tx + 4, y: top - 8, "text-anchor": tx > W - 140 ? "end" : "start" });
      label.textContent = `threshold ${mlNum(h.threshold)}`;
      chart.append(label);
    }
    // Score labels on whole numbers, at least 40 px apart.
    const every = Math.max(1, Math.ceil(40 / (band / h.width)));
    for (let v = Math.ceil(h.from); v <= h.from + n * h.width; v += every) {
      const t = svg("text", { class: "tick", x: x(v), y: H - 6, "text-anchor": "middle" });
      t.textContent = String(v);
      chart.append(t);
    }
    wrap.addEventListener("keydown", (e) => {
      const moves = { ArrowLeft: -1, ArrowRight: 1 };
      if (e.key in moves || e.key === "Home" || e.key === "End") {
        e.preventDefault();
        const from = active < 0 ? 0 : active;
        show(e.key === "Home" ? 0 : e.key === "End" ? n - 1 : Math.min(n - 1, Math.max(0, from + (active < 0 ? 0 : moves[e.key]))));
      } else if (e.key === "Escape") {
        hide();
      }
    });
    wrap.addEventListener("blur", hide);
    wrap.append(chart, tip);
    const rows = bins.map((v, i) => [i, v]).filter(([, v]) => v > 0);
    const table = el("details", { class: "table-view", "data-key": "table" }, el("summary", {}, "Show as a table"),
      el("div", { class: "table-wrap" }, el("table", {},
        el("thead", {}, el("tr", {}, el("th", {}, "Score"), el("th", { class: "num" }, "Requests"), el("th", {}, ""))),
        el("tbody", {},
          h.under ? el("tr", {}, el("td", {}, `under ${mlNum(h.from)}`), el("td", { class: "num" }, nf.format(h.under)), el("td", {}, "")) : null,
          rows.map(([i, v]) => el("tr", {}, el("td", {}, `${mlNum(lo(i))} to ${mlNum(hi(i))}`), el("td", { class: "num" }, nf.format(v)),
            el("td", { class: "muted" }, over(i) ? "over the threshold" : lo(i) < h.threshold && hi(i) > h.threshold ? "the threshold is in this bin" : ""))),
          h.over ? el("tr", {}, el("td", {}, `${mlNum(h.from + n * h.width)} and over`), el("td", { class: "num" }, nf.format(h.over)), el("td", { class: "muted" }, "over the threshold")) : null))));
    return [
      el("div", { class: "legend" },
        el("span", { class: "key" }, el("span", { class: "swatch others" }), "At or below the threshold"),
        el("span", { class: "key" }, el("span", { class: "swatch alerts" }), "Over the threshold")),
      wrap, table];
  }

  function modelPage() {
    const form = document.getElementById("filters");
    let app = new URLSearchParams(location.search).get("app") || "";
    const address = () => "/model?" + query({ range: period.value, app });
    const showApps = appFilter(form, app, (v) => {
      app = v;
      history.replaceState(null, "", address());
      view.classList.add("loading");
      run();
    });
    const load = async () => {
      const range = period.value;
      const url = "/api/model?" + query({ range, app });
      const m = await api(url);
      showApps(m.applications.map((a) => a.name));
      if (same(url, m)) return;
      const link = (extra) => "/alerts?" + query({ range, app, kind: "all", ...extra });
      const facts = (f, title) => card(title, f.error ? banner("warning", "The package can't be read.", f.error) : null,
        kv([
          ["Model", `${f.name} ${f.version}`],
          ["Engine", f.engine],
          ["Threshold", mlNum(f.threshold) + " (the model's own; an application may have another)"],
          ["Side rules", (f.rules || []).map((r) => mlRuleNames[r] || r).join(", ")],
          ["Trained on", f.data],
          ...Object.entries(f.results || {}).map(([k, v]) => [{ validation: "Validation", injected_test: "Test on unseen sites" }[k] || k, v]),
          ["Source", f.source ? [f.source.project, f.source.model, f.source.lorica_commit ? "commit " + String(f.source.lorica_commit).slice(0, 12) : ""].filter(Boolean).join(", ") : ""]]),
        (f.licences || []).length ? el("details", {}, el("summary", {}, "The training data's sources and licences"),
          el("div", { class: "table-wrap" }, el("table", {},
            el("thead", {}, el("tr", {}, el("th", {}, "Source"), el("th", {}, "Licence"))),
            el("tbody", {}, f.licences.map(([src, lic]) => el("tr", {}, el("td", { class: "wrap" }, src), el("td", {}, lic))))))) : null);
      const fb = m.found_by;
      const t = m.try_counts;
      replace(el("div", { class: "stack" },
        m.error ? banner("warning", "The configuration can't be read.", m.error) : null,
        !m.model ? card(null, el("p", { class: "empty" }, "The policy has no ML layer."),
          el("p", { class: "muted" }, "A model is chosen under ", el("a", { href: "/settings" }, "Settings for every application"), ". Records of earlier runs with one are counted below.")) : null,
        el("div", { class: "tiles" },
          tile("Found by the ML layer alone", fb.ml_only, "the rules found nothing", true),
          tile("Found by both", fb.both, "the rules and the ML layer"),
          tile("Found by the rules alone", fb.rules_only, "the ML layer found nothing"),
          tile("Alerts the ML layer made", fb.ml_alerts, "in alert mode")),
        el("p", { class: "inline-form" },
          goLink(link({ found_by: "ml" }), "The records the ML layer alone found"),
          goLink(link({ found_by: "both" }), "Those both found"),
          goLink(link({ found_by: "rules" }), "Those the rules alone found")),
        card("This site's scores",
          m.scores ? [
            el("p", { class: "muted" }, `${nf.format(m.scores.scored)} requests the model ${m.scores.model} scored in this period, recorded or not, from the IDS's counts.` +
              (m.scores.unscored ? ` ${nf.format(m.scores.unscored)} more had no field long enough to score.` : "") +
              ` The bars are on a log scale.`),
            scoreHistogram(m.scores)]
            : el("p", { class: "empty" }, "No scores in this period: the IDS has not run with this model, or ran before the period.")),
        m.try ? card(`Try model ${m.try.name} ${m.try.version}`,
          el("p", { class: "muted" }, "It runs beside the model on every request and never makes an alert. On the records that have both:"),
          t ? kv([
            ["Records with both", nf.format(t.records)],
            ["Found by both", nf.format(t.both)],
            ["Found by the model alone", nf.format(t.main_only)],
            ["Found by the try model alone", nf.format(t.try_only)]])
            : el("p", { class: "empty" }, "No record of this period has the try model's result yet."),
          el("p", { class: "muted" }, "A record is written only when something was found, so a request neither model found is not in these counts.")) : null,
        m.model ? facts(m.model, "The model") : null,
        m.try ? facts(m.try, "The try model's package") : null,
        m.applications.length ? card("Applications",
          el("div", { class: "table-wrap" }, el("table", { class: "wide" },
            el("thead", {}, el("tr", {}, el("th", {}, "Application"), el("th", {}, "ML mode"), el("th", { class: "num" }, "Threshold"), el("th", { class: "num" }, "ML exceptions"))),
            el("tbody", {}, m.applications.map((a) => el("tr", {},
              el("td", {}, el("a", { href: appLink(a.name, "settings") }, a.name)),
              el("td", {}, a.mode),
              el("td", { class: "num" }, mlNum(a.threshold), a.own_threshold ? el("span", { class: "muted" }, " its own") : null),
              el("td", { class: "num" }, nf.format(a.exceptions)))))))) : null));
    };
    const run = every(load);
    period.onChange(() => {
      history.replaceState(null, "", address());
      view.classList.add("loading");
      run();
    });
  }

  function enginePage() {
    every(async () => {
      const [p, ctl] = await Promise.all([api("/api/engine"), api("/api/control")]);
      if (same("/api/engine", { p, ctl })) return;
      const l = p.latest;
      // A replay started when it was replayed; its records carry the
      // requests' own times.
      const startedAt = (r) => (r.input && r.input.kind === "replay" && r.input.replayed ? r.input.replayed : r.time);
      const runs = p.runs.map((r, i) => {
        const older = p.runs[i + 1];
        const changed = older && older.engine.config !== r.engine.config;
        return el("tr", {},
          el("td", { class: "nowrap" }, fmtTime(startedAt(r))),
          el("td", { class: "nowrap" }, el("code", { title: r.run }, r.run.slice(0, 8)), copyButton(r.run, "the run ID")),
          el("td", { title: r.input && r.input.kind === "replay" ? "Request files replayed on " + fmtTime(r.input.replayed) + "; the records carry the requests' own times" : null },
            r.input && r.input.kind === "live" ? "live" : r.input && r.input.kind === "replay" ? "replay" : "files"),
          el("td", { class: "nowrap", title: r.engine.crs }, r.engine.crs.replace(/^OWASP_CRS\//, "CRS ")),
          el("td", {}, String(r.engine.paranoia_level)),
          el("td", { class: "num" }, nf.format(r.analysed)),
          el("td", { class: "num" }, nf.format(r.records)),
          el("td", { class: "num" }, nf.format(r.alerts)),
          el("td", { class: "nowrap" }, el("code", { title: r.engine.config }, short(r.engine.config, 15)), copyButton(r.engine.config, "the fingerprint"),
            changed ? el("div", {}, el("span", { class: "chip changed", title: "The configuration is not the one of the run before" }, "changed")) : null));
      });
      const level = l ? l.engine.paranoia_level : 0;
      const out = p.alerts_out;
      replace(el("div", { class: "stack" },
        liveInputCard(p, ctl),
        out ? card("Alerts sent out", out.ok ? el("p", {}, out.line) : banner("warning", out.line),
          el("p", {}, goLink("/settings#alerts-out", "The destinations, on the Settings page"))) : null,
        l ? card("Running configuration", kv([
          ["Started", fmtTime(startedAt(l))],
          ["Run", el("code", {}, l.run)],
          ["Engine", `${l.engine.version}${l.engine.revision ? " (" + l.engine.revision.slice(0, 12) + ")" : ""}`],
          ["Rules", l.engine.crs],
          ["Input", inputText(l.input)],
          ["Paranoia level", p.applications.length ? `${l.engine.paranoia_level} by default; an application may have its own` : l.engine.paranoia_level],
          ["Rule status", el("a", { href: "/rules" }, `${nf.format(p.active_rules - p.above_level_rules)} run, ` +
            `${nf.format(p.above_level_rules)} above level ${level}, ${nf.format(p.excluded_rules)} excluded`)],
          ["ML layer", l.ml ? [el("a", { href: "/model" }, l.ml.model), ` (${l.ml.engine}), threshold ${mlNum(l.ml.threshold)}, mode ${l.ml.mode} by default, at most ${nf.format(l.ml.max_chars)} characters per request`,
            l.ml.try ? el("div", { class: "sub" }, `Try model ${l.ml.try.model}, threshold ${mlNum(l.ml.try.threshold)}: never makes an alert`) : null] : "none"],
          ["Configuration", [el("code", { class: "wrap" }, l.engine.config), copyButton(l.engine.config, "the fingerprint")]]]))
          : card("Running configuration", el("p", { class: "empty" }, "No start record has been read yet.")),
        p.applications.length ? aboutCard("Applications", "Each application's requests are checked against its profile and run with its own level and rule exceptions. " +
            (p.require_profile ? "A request of another host gets a no_profile finding (require_profile)." : "A request of another host gets the rules only, at the configuration's level."),
          el("div", { class: "table-wrap" }, el("table", { class: "wide" },
            el("thead", {}, el("tr", {}, [["Application", ""], ["Hosts", ""], ["Paths", ""], ["Profile", ""], ["Mode", ""], ["Level", ""], ["Exceptions", "num"], ["Notes", ""]].map(([h, c]) => el("th", { class: c }, h)))),
            el("tbody", {}, p.applications.map((a) => el("tr", {},
              el("td", {}, el("a", { href: "/alerts?" + query({ kind: "all", app: a.name }), title: "The records of this application" }, a.name)),
              el("td", { class: "mono nowrap" }, a.hosts.map((h) => el("div", {}, h))),
              el("td", { class: "mono nowrap" }, a.paths ? a.paths.map((x) => el("div", {}, x)) : "every path"),
              el("td", { class: "mono nowrap" }, a.profile),
              el("td", {}, a.mode, a.ml && a.ml.mode ? el("div", { class: "sub" }, "ML " + a.ml.mode) : null),
              el("td", {}, String(a.paranoia_level)),
              el("td", { class: "num" }, el("a", { href: "/rules?" + query({ app: a.name }), title: "The rules and exceptions of this application" }, nf.format(a.exceptions.length))),
              el("td", { class: "wrap sub" }, a.notes && a.notes.length ? a.notes.map((n) => el("div", {}, n)) : "–"))))))) : null,
        aboutCard("Runs", "Each start of the IDS, newest first. A new configuration fingerprint means the rules or settings changed. Records and alerts count what is still kept.",
          el("div", { class: "table-wrap" }, el("table", { class: "wide" },
            el("thead", {}, el("tr", {}, [["Started", ""], ["Run", ""], ["Input", ""], ["Rules", ""], ["Level", ""], ["Analysed", "num"], ["Records", "num"], ["Alerts", "num"], ["Configuration", ""]].map(([h, c]) => el("th", { class: c }, h)))),
            el("tbody", {}, runs)))),
        card("Record files", kv([
          ["Records kept", nf.format(p.records)],
          ["Oldest", fmtTime(p.oldest_record)],
          ["Newest", fmtTime(p.newest_record)],
          ["Unreadable lines", p.unreadable_lines ? nf.format(p.unreadable_lines) : "none"],
          ["Other record types", p.skipped_lines ? `${nf.format(p.skipped_lines)} lines skipped: written by a newer version of the IDS` : ""],
          ["Marked records", `${nf.format(p.marks)}, kept also after their record is gone; each keeps the alert's time, rules, path and client address`],
          ["Unreadable mark lines", p.marks_unreadable ? nf.format(p.marks_unreadable) : ""]]),
          el("div", { class: "table-wrap" }, el("table", {},
            el("thead", {}, el("tr", {}, el("th", {}, "File"), el("th", { class: "num" }, "Size"), el("th", {}, "Last written"))),
            el("tbody", {}, p.files.map((f) => el("tr", {}, el("td", { class: "mono" }, f.name), el("td", { class: "num" }, bytes(f.size)), el("td", {}, fmtTime(f.modified))))))))));
    });
  }

  // liveInputCard is the state of ids-live (W17): whether it runs, what it
  // runs, whether a copier is connected, and what it could not analyse.
  function liveInputCard(p, ctl) {
    const l = p.latest, live = p.live;
    const start = brief(["Started and stopped with ", el("code", {}, "systemctl"), " or ", el("code", {}, "scripts/ids-live-ctl"), "."], "Where the IDS is installed: systemctl start, stop and status ids-live. Elsewhere: scripts/ids-live-ctl start and stop. Changes made in the dashboard need no restart: ids-live reads its configuration again every few seconds.");
    const disk = ctl && ctl.configured ? kv([
      ["Configuration", el("code", {}, ctl.file)],
      ["On disk", ctl.error ? el("span", { class: "error" }, "does not load: " + ctl.error) : el("code", { title: ctl.on_disk }, short(ctl.on_disk, 23))],
      ["ids-live runs it", ctl.taken ? `yes, since ${fmtTime(ctl.since)}` : ctl.running ? "not yet: it runs an older configuration and takes this one within a few seconds while it runs" : "no live run has been seen"]]) : null;
    if (!live) {
      return card("Live input", l
        ? brief("The newest run read request files, not live traffic.", `It read ${l.input && l.input.kind === "replay" ? "replayed request files" : "request files"} (ids-offline), so the dashboard can't tell whether ids-live runs. When it runs, its state shows here.`)
        : el("p", { class: "muted" }, "No run has been read yet. When ids-live runs, its state shows here."), disk, start);
    }
    const since = live.last_counts || live.start;
    return card("Live input",
      live.stale ? banner("error", "ids-live is not running.", `It has written nothing since ${fmtTime(since)} (${ago(since)}); it writes counts every minute while it runs. Start it again on the server: systemctl start ids-live where it is installed, scripts/ids-live-ctl start otherwise.`)
        : live.copiers === 0 ? banner("warning", "Running, but no copier is connected.", "No proxy sent copies in the last minute. Check that Caddy runs with ids_copy.") : null,
      kv([
        ["State", live.stale ? "not running" : `running since ${fmtTime(live.start)}`],
        ["Last counts", live.last_counts ? `${fmtTime(live.last_counts)} (${ago(live.last_counts)})` : "none yet: the first come a minute after the start"],
        ["Copiers connected", live.copiers === undefined || live.copiers === null ? "not known yet" : nf.format(live.copiers)],
        ["Socket", live.socket ? el("code", {}, live.socket) : ""],
        ["Run", el("code", {}, l.run)],
        ["Not analysed in the last hour", p.not_analysed_last_hour ? p.not_analysed_by.map((m) => el("div", {}, `${nf.format(m.missed)}: ${gapReason(m)}`)) : "none"],
        ["Responses in the last hour", responseCounts(live.responses)]]),
      disk, start);
  }

  // responseCounts lists how far the response rules read the responses of
  // a period (choice 10 of docs/engine/development-plan-response-rules.md).
  function responseCounts(rc) {
    if (!rc) return "none";
    const lines = [];
    if (rc.inspected) lines.push(`${nf.format(rc.inspected)} read whole`);
    if (rc.empty) lines.push(`${nf.format(rc.empty)} without a body`);
    for (const [cause, n] of Object.entries(rc.partly_inspected || {})) lines.push(`${nf.format(n)} read in part: ${cause}`);
    for (const [cause, n] of Object.entries(rc.not_inspected || {})) lines.push(`${nf.format(n)} not read: ${cause}`);
    return lines.length ? lines.map((t) => el("div", {}, t)) : "none";
  }

  // ---- Login ----

  function loginPage() {
    const form = document.getElementById("login");
    if (!form) return;
    const button = form.querySelector("button[type=submit]");
    // The password check takes a moment on purpose (PBKDF2); show it (P10).
    form.addEventListener("submit", () => {
      button.disabled = true;
      button.textContent = "Logging in…";
    });
    // Coming back with the browser's back button shows the form ready again.
    window.addEventListener("pageshow", () => {
      button.disabled = false;
      button.textContent = "Log in";
    });
    const password = form.elements.password, caps = document.getElementById("caps");
    const check = (e) => { if (e.getModifierState) caps.hidden = !e.getModifierState("CapsLock"); };
    password.addEventListener("keydown", check);
    password.addEventListener("keyup", check);
    password.addEventListener("blur", () => { caps.hidden = true; });
  }

  // ---- Every page ----

  const zone = document.getElementById("zone");
  if (zone) {
    const minutes = -new Date().getTimezoneOffset(), m = Math.abs(minutes);
    const utc = `UTC${minutes < 0 ? "−" : "+"}${String(Math.floor(m / 60)).padStart(2, "0")}:${String(m % 60).padStart(2, "0")}`;
    let name = "";
    try { name = Intl.DateTimeFormat().resolvedOptions().timeZone || ""; } catch (e) { name = ""; }
    zone.textContent = ` · times are in ${name ? `${name} (${utc})` : utc}`;
  }

  // ---- Test a request (docs/dashboard/development-plan-test-tab.md, S1–S4) ----

  // The user writes a request as raw HTTP text; the dashboard analyses it
  // with the IDS's own rules and profiles and keeps nothing of it (C1).
  // The text is not stored in the browser either; only the choices are.
  async function testPage() {
    let info;
    try {
      info = await api("/api/test");
    } catch (err) {
      if (err.message !== "login required") failed(err);
      return;
    }
    if (!info.enabled) {
      replace(testOffCard());
      return;
    }
    const remember = (k, v) => store("localStorage", "ids.test." + k, v);
    const recall = (k) => stored("localStorage", "ids.test." + k);
    const encoder = new TextEncoder();
    const configs = info.configs;

    // What was loaded last: an example, perhaps with the rules a CRS test
    // expects, and its text, to tell when the user changed it.
    let loaded = null;

    const text = el("textarea", {
      id: "test-text", class: "editor", rows: 16, spellcheck: "false", autocomplete: "off",
      autocapitalize: "off", wrap: "off", "aria-label": "The request as raw HTTP text",
    });
    // The application's answer, for the response rules (B10 of
    // docs/engine/development-plan-response-rules.md); empty for none.
    const responseText = el("textarea", {
      id: "test-response", class: "editor", rows: 6, spellcheck: "false", autocomplete: "off",
      autocapitalize: "off", wrap: "off", "aria-label": "The response as raw HTTP text",
      placeholder: "HTTP/1.1 500 Internal Server Error\nContent-Type: text/html\n\n<p>ORA-00933: SQL command not properly ended</p>",
    });
    const responseBox = el("details", { class: "response-box" },
      el("summary", {}, "Response"),
      el("p", { class: "help" }, "Optional: what the application answered, as raw HTTP text. The response rules read it; a compressed body can't be written here."),
      responseText);
    const size = el("span", { class: "muted" });
    const lengthNote = el("div", { class: "length-note", hidden: true });
    const runButton = el("button", { type: "button", class: "primary" }, "Analyse", icon("play"));
    const result = el("div", { class: "stack", id: "result", "aria-live": "polite" });

    const field = (label, control, extra) => el("label", { class: extra || null }, label, control);
    const option = (value, label, attrs) => el("option", Object.assign({ value }, attrs || {}), label);

    // Examples: the built-in list, and the picker of example files.
    const exampleSel = el("select", { name: "example" }, option("", "Choose an example…"),
      info.examples.map((ex, i) => option(String(i), ex.name)));
    const fileSel = el("select", { name: "file" }, option("", "Choose a rule…"),
      info.files.map((f) => option(f.name, `${f.name} (${f.tests} ${f.tests === 1 ? "test" : "tests"})`)));
    const caseSel = el("select", { name: "case", disabled: true }, option("", "Choose a test…"));
    let cases = [];
    // All the tests of a CRS rule, or of every rule, run on Analyse files
    // (S5 of docs/dashboard/development-plan-test-tab.md), with this tab's
    // configuration, level and application; the tab runs one request.
    const runAll = el("p", {});
    function runAllLink() {
      const rule = info.files.find((f) => f.name === fileSel.value);
      const tests = rule ? rule.tests : info.files.reduce((sum, f) => sum + f.tests, 0);
      const href = "/analyse?" + query({ file: rule ? rule.name : "*", config: current().name,
        level: levelSel.value === "0" ? "" : levelSel.value, application: appSel.value, try: pendingSel.value });
      refill(runAll, goLink(href, rule ? `Run all ${nf.format(tests)} tests of ${rule.name} in Analyse files`
        : `Run all ${nf.format(tests)} tests of the ${nf.format(info.files.length)} rules in Analyse files`),
        pendingSel.value ? el("span", { class: "muted" }, " It runs them as on disk; its Try then adds the pending changes.") : null);
    }
    // Own rules (N9 of docs/engine/development-plan-own-rules.md): choosing one
    // writes a request from its conditions, which the rule matches, and
    // expects the rule, as a CRS test expects its rules.
    const own = info.own || [];
    const ownSel = el("select", { name: "own" }, option("", "Choose an own rule…"),
      own.map((r) => option(String(r.id), `${r.id}: ${r.msg}`)));
    const ownNote = el("p", { class: "muted", hidden: true });

    // The settings of a test.
    const configSel = el("select", { name: "config" }, configs.map((c) =>
      option(String(c.index), (c.error ? `${c.name} · can't be loaded` : `${c.name} · level ${c.paranoia_level}${c.newest ? " · the IDS's rules" : ""}`) + (c.ids ? " · the IDS's own" : ""))));
    // The pending changes a test with the IDS's configuration may run with
    // (N8 of docs/engine/development-plan-own-rules.md), one object at a time, as
    // they are applied.
    const pendingSel = el("select", { name: "pending" }, option("", "As on disk"),
      info.pending.map((o) => option(o.object, `With the pending changes ${o.object === "global" ? "for every application" : "of " + o.reach} (${o.count})`)));
    const pendingField = el("label", {}, "Changes", pendingSel);
    const levelSel = el("select", { name: "level" });
    const appSel = el("select", { name: "application" });
    const client = el("input", { name: "client", placeholder: "none", autocomplete: "off", spellcheck: "false", inputmode: "text" });
    const crlfSel = el("select", { name: "crlf" },
      option("0", "\\n, as typed"), option("1", "\\r\\n, as multipart needs"));
    const configNote = el("p", { class: "muted config-note" });

    // The configuration is remembered by its name, as the IDS's own comes
    // first when the dashboard knows it.
    const saved = configs.find((c) => c.name === recall("config"));
    if (saved) configSel.value = String(saved.index);
    // The preview of pending changes links here with them.
    const askedPending = new URLSearchParams(location.search).get("pending");
    const idsConfig = configs.find((c) => c.ids);
    if (askedPending && idsConfig && info.pending.some((o) => o.object === askedPending)) {
      configSel.value = String(idsConfig.index);
      pendingSel.value = askedPending;
    }

    function current() {
      return configs[Number(configSel.value)] || configs[0];
    }

    function fillChoices() {
      const c = current();
      const level = levelSel.value;
      refill(levelSel, option("0", `As configured${c.paranoia_level ? " (" + c.paranoia_level + ")" : ""}`),
        [1, 2, 3, 4].map((n) => option(String(n), "Level " + n)));
      levelSel.value = ["1", "2", "3", "4"].includes(level) ? level : "0";
      const app = appSel.value;
      refill(appSel, option("", "By Host and path"), c.applications.map((a) => option(a, a)));
      appSel.value = c.applications.includes(app) ? app : "";
      appSel.disabled = c.applications.length === 0;
      pendingField.hidden = !c.ids || !info.pending.length;
      if (pendingField.hidden) pendingSel.value = "";
      runAllLink();
      const withPending = info.pending.find((o) => o.object === pendingSel.value);
      refill(configNote,
        c.error ? el("span", { class: "error" }, "This configuration can't be loaded: " + c.error)
          : withPending ? `The IDS's configuration with the pending changes ${withPending.object === "global" ? "for every application" : "of " + withPending.reach}, built as they would be applied; nothing is written.`
          : [c.newest ? "The rules of the IDS's newest run." : "Not the rules of the IDS's newest run.",
            " ", more((c.newest ? "" : "Its configuration, a rule file, a profile or the level differs. ") + "Fingerprint " + c.fingerprint + ".")]);
      crsHint();
    }

    // crsHint suggests the configuration CRS's tests are written for, when
    // a CRS test is loaded with another one.
    const hint = el("p", { class: "muted", hidden: true });
    function crsHint() {
      const fit = configs.find((c) => c.name === "crs-tests.json");
      const show = !!(loaded && loaded.expect && !loaded.own && fit && current() !== fit);
      hint.hidden = !show;
      if (show) {
        refill(hint, "CRS wrote its tests for its own test setup at paranoia level 4; with another configuration some expected rules don't match. ",
          el("button", { type: "button", class: "link", onclick: () => { configSel.value = String(fit.index); levelSel.value = "0"; changed(); } }, "Use crs-tests.json"));
      }
    }

    function changed() {
      remember("config", current().name);
      fillChoices();
    }

    function load(ex, expect) {
      if (!ex.writable) return;
      text.value = ex.text;
      responseText.value = ex.response || "";
      responseBox.open = !!ex.response;
      crlfSel.value = ex.body_crlf ? "1" : "0";
      client.value = ex.client || "";
      loaded = { name: ex.name, text: ex.text, expect: expect ? { ids: ex.expect_ids || [], not: ex.no_expect_ids || [] } : null };
      lengthNote.hidden = true;
      measure();
      crsHint();
      text.focus();
    }

    function measure() {
      const n = encoder.encode(text.value).length + encoder.encode(responseText.value).length;
      const over = n > info.max_text;
      refill(size, `${bytes(n)} of ${bytes(info.max_text)}`);
      size.classList.toggle("error", over);
      runButton.disabled = over || !text.value.trim();
    }

    exampleSel.addEventListener("change", () => {
      const ex = info.examples[Number(exampleSel.value)];
      if (exampleSel.value !== "" && ex) load(ex, false);
      fileSel.value = "";
      ownSel.value = "";
      ownNote.hidden = true;
      refill(caseSel, option("", "Choose a test…"));
      caseSel.disabled = true;
      runAllLink();
    });
    // Choosing a CRS rule lists its tests and loads none (S5): the text
    // changes only when a test is chosen.
    fileSel.addEventListener("change", async () => {
      refill(caseSel, option("", "Choose a test…"));
      caseSel.disabled = true;
      runAllLink();
      if (!fileSel.value) return;
      try {
        const data = await api("/api/test/files/" + encodeURIComponent(fileSel.value));
        cases = data.examples;
      } catch (err) {
        if (err.message !== "login required") showError("The tests of this rule could not be loaded", err.message);
        return;
      }
      refill(caseSel, option("", `Choose one of ${cases.length} tests…`), cases.map((ex, i) =>
        option(String(i), ex.writable ? ex.name : ex.name + " (can't be written as text)", { disabled: !ex.writable })));
      caseSel.disabled = false;
    });
    caseSel.addEventListener("change", () => {
      const ex = caseSel.value === "" ? null : cases[Number(caseSel.value)];
      if (!ex) return;
      exampleSel.value = "";
      ownSel.value = "";
      ownNote.hidden = true;
      load(ex, true);
    });
    ownSel.addEventListener("change", async () => {
      exampleSel.value = "";
      fileSel.value = "";
      refill(caseSel, option("", "Choose a test…"));
      caseSel.disabled = true;
      ownNote.hidden = true;
      if (!ownSel.value) {
        loaded = null;
        return;
      }
      let o;
      try {
        o = await api("/api/test/own/" + encodeURIComponent(ownSel.value));
      } catch (err) {
        if (err.message !== "login required") showError("The own rule could not be loaded", err.message);
        return;
      }
      // An own rule is the IDS's: it runs with its configuration as on
      // disk, and the request's host chooses the application.
      if (idsConfig) {
        configSel.value = String(idsConfig.index);
        pendingSel.value = "";
        changed();
      }
      appSel.value = "";
      runAllLink();
      if (o.example) {
        load(o.example, true);
        loaded.own = true;
      } else {
        loaded = { name: `Own rule ${o.rule}: ${o.msg}`, text: null, expect: { ids: [o.rule], not: [] }, own: true };
        refill(ownNote, `No request is written for rule ${o.rule}: ${o.why}. Write one it should match; the answer says whether it did. `,
          goLink("/rules/" + o.rule, `Rule ${o.rule}'s page`));
        ownNote.hidden = false;
        text.focus();
      }
      crsHint();
    });
    configSel.addEventListener("change", changed);
    pendingSel.addEventListener("change", fillChoices);
    levelSel.addEventListener("change", runAllLink);
    appSel.addEventListener("change", runAllLink);
    text.addEventListener("input", () => { measure(); lengthNote.hidden = true; });
    responseText.addEventListener("input", measure);
    for (const box of [text, responseText]) {
      box.addEventListener("keydown", (e) => {
        if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) {
          e.preventDefault();
          if (!runButton.disabled) run();
        }
      });
    }
    runButton.addEventListener("click", run);

    // The request can go into a mix of the sandbox (X8 of
    // docs/dashboard/development-plan-rule-sandbox.md), with what a CRS test or an
    // own rule expects of it while its text is unchanged.
    const toMix = mixRequestAdder(() => {
      const same = loaded && loaded.text === text.value;
      const exp = same && loaded.expect ? loaded.expect : null;
      return { name: same ? cutName(loaded.name) : "", text: text.value, client: client.value.trim(), body_crlf: crlfSel.value === "1",
        response: responseText.value.trim() ? responseText.value : "",
        expect_ids: exp ? exp.ids : [], no_expect_ids: exp ? exp.not : [] };
    });

    function showError(title, message) {
      refill(result, banner("error", title + ".", message));
    }

    async function run() {
      runButton.disabled = true;
      result.classList.add("loading");
      const q = query({
        config: configSel.value, level: levelSel.value === "0" ? "" : levelSel.value,
        application: appSel.value, client: client.value.trim(), crlf: crlfSel.value === "1" ? "1" : "",
        pending: pendingField.hidden ? "" : pendingSel.value,
        // The response, if any, ends the body: its length in bytes.
        response: responseText.value.trim() ? String(encoder.encode(responseText.value).length) : "",
      });
      const forced = appSel.value;
      let res, data;
      try {
        res = await fetch("/api/test?" + q, {
          method: "POST", credentials: "same-origin", body: text.value + (responseText.value.trim() ? responseText.value : ""),
          headers: { "Content-Type": "text/plain; charset=utf-8", Accept: "application/json" },
        });
        if (res.status === 401) {
          location.assign("/login?" + query({ next: location.pathname }));
          return;
        }
        data = await res.json();
      } catch (err) {
        showError("The request could not be analysed", err.message);
        return;
      } finally {
        result.classList.remove("loading");
        measure();
      }
      if (!res.ok) {
        showError(res.status === 400 ? "The request can't be read" : "The request could not be analysed", data.error || res.statusText);
        return;
      }
      showLength(data.content_length);
      showAnswer(data, forced);
    }

    // showLength says when Content-Length does not give the body's length,
    // and offers to correct it; the IDS itself never does (C6).
    function showLength(cl) {
      lengthNote.hidden = !cl;
      if (!cl) return;
      refill(lengthNote, banner("warning", "Content-Length differs from the body.",
        `It says ${cl.declared}; the body has ${nf.format(cl.body)} bytes. The IDS analyses the body as written, as it would analyse what a client sends.`),
      el("button", { type: "button", class: "small", onclick: () => setLength(cl.body) }, `Set Content-Length to ${cl.body}`));
    }

    function setLength(n) {
      const value = text.value;
      const end = value.indexOf("\n\n");
      const head = end < 0 ? value : value.slice(0, end);
      const rest = end < 0 ? "" : value.slice(end);
      const lines = head.split("\n");
      const i = lines.findIndex((l, k) => k > 0 && /^content-length\s*:/i.test(l));
      if (i < 0) return;
      lines[i] = lines[i].slice(0, lines[i].indexOf(":")) + ": " + n;
      text.value = lines.join("\n") + rest;
      lengthNote.hidden = true;
      measure();
    }

    // showAnswer shows what a test found; forced is the application chosen
    // on the page, or "".
    function showAnswer(a, forced) {
      const r = a.result, s = r.score || {}, an = r.analysis || {}, rd = a.read || {};
      const findings = r.findings || [];
      // A response rule's findings are shown apart, with the response's
      // own score (B6, B10 of docs/engine/development-plan-response-rules.md).
      const attack = findings.filter((f) => !scoring(f.rule_id) && f.side !== "response");
      const responseFindings = findings.filter((f) => !scoring(f.rule_id) && f.side === "response");
      const out = r.outbound_score, resp = r.response;
      const scores = findings.filter((f) => scoring(f.rule_id));
      const matched = new Set(findings.map((f) => f.rule_id));
      const ruleCount = new Set(attack.map((f) => f.rule_id)).size;
      const hitGroups = [...new Set(attack.concat(responseFindings).map((f) => groupOf(f.rule_id)))];
      const alert = !!s.exceeded || !!(out && out.exceeded) || (r.alert_by || []).length > 0;
      const app = r.application, prof = r.profile;
      const line = `${rd.method} ${rd.target}${rd.version ? " " + rd.version : ""}`;
      const findingsTable = (list) => el("div", { class: "table-wrap" }, el("table", { class: "findings-table" },
        el("thead", {}, el("tr", {}, el("th", {}, "Rule"), el("th", {}, "Severity"), el("th", {}, "Message"), el("th", {}, "Where"), el("th", {}, "Matched"), el("th", {}, "Rule data"))),
        el("tbody", {}, list.map((f) => el("tr", {},
          el("td", { class: "nowrap", title: groupOf(f.rule_id) }, String(f.rule_id)),
          el("td", { class: "nowrap" }, severity(f.severity)),
          el("td", { class: "wrap" }, f.message || "–", f.try_out ? el("div", { class: "sub" }, el("span", { class: "badge tried" }, "Tried out"), " not counted") : null),
          el("td", { class: "mono loc" }, f.location || "–"),
          el("td", { class: "wrap" }, f.value ? el("code", {}, f.value) : "–"),
          el("td", { class: "wrap sub" }, f.data || "–"))))));

      // The rules a CRS test expects, while its text is unchanged.
      let expectCard = null;
      if (loaded && loaded.expect && (loaded.expect.ids.length || loaded.expect.not.length)) {
        const same = text.value === loaded.text;
        const missing = loaded.expect.ids.filter((id) => !matched.has(id));
        const unwanted = loaded.expect.not.filter((id) => matched.has(id));
        const met = missing.length === 0 && unwanted.length === 0;
        expectCard = card(loaded.own ? loaded.name : "CRS test: " + loaded.name, kv([
          ["Expected to match", loaded.expect.ids.length ? el("ul", { class: "plain" }, loaded.expect.ids.map((id) =>
            el("li", {}, matched.has(id) ? el("span", { class: "badge active" }, `${id} matched`) : el("span", { class: "badge alert" }, `${id} did not match`)))) : ""],
          ["Must not match", loaded.expect.not.length ? el("ul", { class: "plain" }, loaded.expect.not.map((id) =>
            el("li", {}, matched.has(id) ? el("span", { class: "badge alert" }, `${id} matched`) : el("span", { class: "badge active" }, `${id} did not match`)))) : ""],
          ["Result", loaded.own ? (met ? "The rule matched, as expected." : "The rule did not match.")
            : met ? "The test's expectation is met." : "The test's expectation is not met."]]),
        loaded.text !== null && !same ? el("p", { class: "muted" }, "The text was changed after the test was loaded, so the expectation may no longer apply.") : null);
      }

      const byCategory = Object.entries(s.categories || {});
      const uncategorised = (s.total || 0) - byCategory.reduce((n, [, v]) => n + v, 0);
      const modes = { alert: "alert: a profile finding makes the request an alert", monitor: "monitor: profile findings are recorded, not alerts" };
      const json = JSON.stringify(a, null, 2);
      // One table of what the engine read: parameters of the query and the
      // body, cookies, and files of a multipart body.
      const read = [...rd.params,
        ...rd.cookies.map((c) => ({ origin: "cookie", name: c.name, value: c.value })),
        ...rd.files.map((f) => ({ origin: "file, field " + f.origin, name: f.name, value: f.value }))];
      const pairs = (list, first) => el("div", { class: "table-wrap" }, el("table", {},
        el("thead", {}, el("tr", {}, el("th", {}, first), el("th", {}, "Name"), el("th", {}, "Value"))),
        el("tbody", {}, list.map((p) => el("tr", {},
          el("td", { class: "nowrap" }, p.origin || "–"), el("td", { class: "mono wrap" }, p.name), el("td", { class: "mono wrap" }, p.value))))));

      refill(result,
        el("section", { class: "card verdict" },
          el("h2", { class: alert ? "is-alert" : "no-alert" }, icon(alert ? "error--filled" : "checkmark--filled"), alert ? "Alert" : "No alert"),
          el("p", { class: "summary" },
            !an.complete ? el("span", { class: "badge incomplete" }, "Incomplete") : null,
            r.alert_by && r.alert_by.length ? el("span", {}, alertBy(r.alert_by)) : null,
            el("span", {}, `score ${s.total} / ${s.threshold}`),
            out ? el("span", {}, `response score ${out.total} / ${out.threshold}`) : null,
            hitGroups.length ? el("span", {}, hitGroups.join(", ")) : el("span", {}, "no rule matched"),
            prof && prof.findings.length ? profileBadge([...new Set(prof.findings.map((f) => f.kind))]) : null,
            r.ml && typeof r.ml.score === "number" ? el("span", {}, `ML score ${mlNum(r.ml.score)} / ${mlNum(r.ml.threshold)}`) : null,
            el("span", {}, `${a.config.name}, level ${a.paranoia_level}`),
            a.pending ? el("span", {}, `with ${a.pending.changes.length} pending ${a.pending.changes.length === 1 ? "change" : "changes"}`) : null,
            app ? el("span", {}, "application " + appName(app.name)) : null,
            el("span", { title: r.ml ? "How long the rules, the profile and the ML layer took" : "How long the rules and the profile took" }, `${a.ms.toFixed(2)} ms`))),
        expectCard,
        a.pending ? card(`With the pending changes ${a.pending.object === "global" ? "for every application" : "of " + a.pending.reach}`,
          el("p", { class: "muted" }, "Not applied yet: the IDS does not run them. The configuration was built with them for this test only."),
          el("ul", { class: "plain" }, a.pending.changes.map((w) => el("li", {}, w)))) : null,
        el("section", { class: "card" },
          el("h2", {}, `Rule findings: ${ruleCount} ${ruleCount === 1 ? "rule" : "rules"}, ${attack.length} ${attack.length === 1 ? "place" : "places"}`),
          attack.length ? findingsTable(attack)
            : el("p", { class: "muted" }, responseFindings.length ? "No rule matched the request; response rules matched its response, below."
              : an.complete ? "No rule matched." : "No rule matched in what could be inspected; see the analysis below."),
          scores.map((f) => el("p", { class: "muted" }, `Score rule ${f.rule_id}: ${f.message}`))),
        responseFindings.length ? el("section", { class: "card" },
          el("h2", {}, `Response findings: ${new Set(responseFindings.map((f) => f.rule_id)).size} ${new Set(responseFindings.map((f) => f.rule_id)).size === 1 ? "rule" : "rules"}`),
          brief("The response showed what these rules look for.", "CRS's response rules find leaks in what the application sent back: database errors, stack traces, directory listings, web shells. They count on the response's own score. A record keeps only the part of the body that matched."),
          findingsTable(responseFindings)) : null,
        el("div", { class: "grid-2" },
          card("Decision", kv([
            ["Score", `${s.total} (threshold ${s.threshold})`],
            ["Response score", out ? `${out.total} (threshold ${out.threshold})` : ""],
            ["Response", resp ? `status ${resp.status}; ` + (resp.body === "inspected" ? "body read whole" : resp.body === "empty" ? "no body"
              : resp.body + (resp.reason ? ": " + resp.reason : "")) + (resp.decoded ? `, unzipped (${resp.decoded.join(", ")})` : "") : ""],
            ["By category", byCategory.length || uncategorised > 0 ? el("ul", { class: "plain" },
              byCategory.map(([k, v]) => el("li", {}, categories[k] || k, " ", el("strong", {}, String(v)), " ", el("span", { class: "muted" }, `(${k})`))),
              uncategorised > 0 ? el("li", {}, "No category ", el("strong", {}, String(uncategorised)), " ", el("span", { class: "muted" }, "(rules that add to the total only)")) : null) : ""],
            ["Alert by", r.alert_by && r.alert_by.length ? r.alert_by.join(", ") : ""],
            ["Found by", r.found_by && r.found_by.length ? r.found_by.join(", ") : ""]])),
          card("Analysis", kv([
            ["Complete", an.complete ? "yes" : "no — a clean result does not cover the parts that were not inspected"],
            ["Body", `${an.body}${an.body_format ? " as " + an.body_format : ""}${an.body_reason ? " (" + an.body_reason + ")" : ""}`],
            ["Notes", (an.issues || []).map((i) => `${i.part}: ${i.message}`).join("; ")]]))),
        app ? card("Application and profile", kv([
          ["Application", app.name === "none" ? "No application: only the rules checked this request" : app.name],
          ["Chosen", forced ? "on this page" : "by Host and path"],
          ["Profile mode", modes[app.mode] || app.mode],
          ["Paranoia level", app.name !== "none" && app.paranoia_level !== a.paranoia_level
            ? `${app.paranoia_level}: the application's own, which it keeps whatever the level above (F11)` : String(app.paranoia_level)],
          ["Body checked", prof && !prof.body_checked ? "no — the body was not read to its end, so its parameters were not checked" : ""]]),
        prof ? (prof.findings.length ? el("div", { class: "table-wrap" }, el("table", {},
          el("thead", {}, el("tr", {}, el("th", {}, "Finding"), el("th", {}, "Where"), el("th", {}, "What"))),
          el("tbody", {}, prof.findings.map((f) => el("tr", {},
            el("td", { class: "nowrap" }, f.kind), el("td", { class: "mono loc" }, f.location), el("td", { class: "wrap" }, f.message))))))
          : el("p", { class: "muted" }, "The request is what the profile allows.")) : null) : null,
        mlCard(r.ml),
        card("What the engine read", kv([
          ["Request line", el("code", { class: "wrap" }, line)],
          ["Path, decoded", el("code", { class: "wrap" }, rd.path || "–")],
          ["Client", rd.client || "none given"],
          ["Headers", nf.format(rd.headers)],
          ["Body", bytes(rd.body_length)]]),
        read.length ? pairs(read, "From") : el("p", { class: "muted" }, "No parameters, cookies or files."),
        rd.not_shown ? el("p", { class: "muted" }, `${nf.format(rd.not_shown)} more are not listed.`) : null),
        el("details", { class: "card", "data-key": "test-json" }, el("summary", {}, "The answer as JSON"),
          el("div", { class: "raw-tools" }, copyButton(json, "the answer as JSON")),
          el("pre", { class: "block" }, json)));
      fitChips(result);
    }

    replace(el("div", { class: "stack" },
      el("section", { class: "card" },
        el("div", { class: "test-bar" },
          field("Example", exampleSel, "wide"),
          info.files.length ? [field("CRS rule", fileSel), field("CRS test", caseSel, "wide")] : null,
          own.length ? field("Own rule", ownSel, "wide") : null),
        info.files.length ? runAll : null,
        info.files_error ? banner("error", "The example files can't be listed.", info.files_error) : null,
        info.own_error ? banner("error", "The own rules can't be listed.", info.own_error) : null,
        hint,
        ownNote,
        text,
        responseBox,
        el("div", { class: "test-bar settings" },
          field("Configuration", configSel, "wide"),
          pendingField,
          field("Paranoia level", levelSel),
          field("Application", appSel),
          field("Client address", client),
          field("Body line ends", crlfSel)),
        configNote,
        el("div", { class: "test-run" }, runButton, el("span", { class: "muted" }, "or Ctrl+Enter"), size, toMix.button),
        toMix.box,
        lengthNote),
      result), false);

    fillChoices();
    if (info.examples.length) load(info.examples[0], false);
    measure();
    // A rule's page links here with its CRS test file (W6).
    const asked = new URLSearchParams(location.search).get("file");
    if (asked && [...fileSel.options].some((o) => o.value === asked)) {
      fileSel.value = asked;
      fileSel.dispatchEvent(new Event("change"));
    }
    // An own rule's page links here with the rule (N9).
    const askedOwn = new URLSearchParams(location.search).get("own");
    if (askedOwn && [...ownSel.options].some((o) => o.value === askedOwn)) {
      ownSel.value = askedOwn;
      ownSel.dispatchEvent(new Event("change"));
    }
  }

  // ---- The sandbox's mixes (docs/dashboard/development-plan-rule-sandbox.md) ----

  // testOffCard says how to turn the sandbox on: it needs configurations
  // to run requests with.
  function testOffCard() {
    return card("The sandbox is off",
      el("p", {}, "Name the IDS's configuration as ids_config, or list the product configurations it may analyse with under test_configs, in the dashboard's configuration file, and start the dashboard again. For example, in configs/dashboard.json:"),
      el("pre", { class: "block" }, '"test_configs": ["crs-first-engine.json", "csic-shop.json", "../testdata/crs-tests.json"],\n"test_requests_dir": "../testdata/requests/crs"'),
      el("p", { class: "muted" }, "Paths start at the folder of the dashboard's configuration file."));
  }

  const count = (n, one, many) => `${nf.format(n)} ${n === 1 ? one : many || one + "s"}`;
  // ruleList reads rule numbers typed with commas or spaces.
  function ruleList(text) {
    const parts = String(text || "").split(/[\s,]+/).filter(Boolean);
    const bad = parts.find((p) => !/^\d{1,9}$/.test(p));
    if (bad) throw new Error(`"${bad}" is not a rule number`);
    return [...new Set(parts.map(Number))];
  }
  // expectText says what a request of a mix should give.
  function expectText(q) {
    const parts = [];
    if (q.expect) parts.push(q.expect);
    if ((q.expect_ids || []).length) parts.push("matches " + q.expect_ids.join(", "));
    if ((q.no_expect_ids || []).length) parts.push("not " + q.no_expect_ids.join(", "));
    return parts.join("; ");
  }
  const cutName = (name, n = 80) => [...String(name)].slice(0, n).join("");
  // The CRS files a mix can start from: those with detection rules.
  const attackFiles = Object.entries(groups).filter(([n]) => !notAttacks.includes(Number(n)));
  const isGate = (id) => id % 1000 >= 11 && id % 1000 <= 18;

  // mixRequestAdder is "Add to a mix" for a request a page holds. make()
  // gives the request as a mix keeps it, its name the one to offer; it is
  // asked again when the request is added, so a change made meanwhile goes
  // with it. note says what the request lacks, if anything.
  function mixRequestAdder(make, note) {
    const box = el("div", { class: "mix-add", hidden: true });
    const button = el("button", { type: "button", class: "small" }, "Add to a mix", icon("add"));
    button.addEventListener("click", async () => {
      let list;
      box.hidden = false;
      try {
        list = await api("/api/sandbox");
      } catch (err) {
        if (err.message !== "login required") refill(box, banner("error", "Your mixes could not be listed.", err.message));
        return;
      }
      if (!list.mixes.length) {
        refill(box, el("p", {}, "You have no mixes yet. ", goLink("/sandbox", "Make one on the Mixes tab"), ", then add this request to it."));
        return;
      }
      const sel = el("select", { name: "to-mix" }, list.mixes.map((m) => el("option", { value: m.id }, `${m.name} · ${m.requests} of ${list.max_requests} requests`)));
      sel.value = list.mixes.some((m) => m.id === list.open) ? list.open : list.mixes[0].id;
      const name = el("input", { name: "mix-request-name", value: make().name, placeholder: "Request name", maxlength: 80, autocomplete: "off" });
      const add = async () => {
        let m;
        try {
          m = await api("/api/sandbox/" + encodeURIComponent(sel.value));
          const q = make();
          q.name = name.value.trim() || `Request ${m.requests.length + 1}`;
          m.requests.push(q);
          m = await send("/api/sandbox/" + encodeURIComponent(m.id), m, "PUT");
        } catch (err) {
          if (err.message !== "login required") refill(box, banner("error", "The request was not added.", err.message));
          return;
        }
        refill(box, el("div", { class: "button-row" }, banner("success", `Added to ${m.name}.`, `It has ${count(m.requests.length, "request")} now.`),
          goLink("/sandbox?" + query({ mix: m.id }), "Open the mix")));
      };
      const label = (text, control) => el("label", { class: "wide" }, text, control);
      refill(box, el("div", { class: "test-bar" }, label("Mix", sel), label("Name", name),
        el("div", { class: "button-row" }, el("button", { type: "button", class: "small primary", onclick: add }, "Add", icon("add")),
          el("button", { type: "button", class: "small", onclick: () => { box.hidden = true; } }, "Cancel"))),
        note ? el("p", { class: "muted" }, note) : null);
      name.focus();
    });
    return { button, box };
  }

  // recordRequest writes a record's request as raw text for a mix: with
  // full_requests its headers and body as recorded; otherwise the request
  // line, Host and the headers a record keeps. Secret values stay masked
  // and cookies are left out, so it is the request only approximately.
  function recordRequest(r) {
    const req = r.request || {};
    const line = `${req.method} ${req.path}${req.query ? "?" + req.query : ""} ${req.version || "HTTP/1.1"}`;
    let headers = [], body = "";
    if (r.full) {
      headers = r.full.headers;
      body = r.full.body || "";
    } else {
      if (r.server && r.server.host) headers.push(["Host", r.server.host]);
      if (req.user_agent) headers.push(["User-Agent", req.user_agent]);
      if (req.referer) headers.push(["Referer", req.referer]);
      if (req.content_type) headers.push(["Content-Type", req.content_type]);
    }
    const text = [line, ...headers.map(([n, v]) => `${n}: ${v}`)].join("\n") + "\n" + (body ? "\n" + body : "");
    const lacks = [];
    if (!r.full) {
      const kept = ["host", "user-agent", "referer", "content-type"];
      const others = (req.header_names || []).filter((n) => !kept.includes(n.toLowerCase()));
      if (others.length) lacks.push(`the other headers (${others.join(", ")})`);
      if (req.body_length) lacks.push(`the body (${bytes(req.body_length)})`);
    }
    return { text, client: (r.client && r.client.ip) || "", lacks };
  }

  async function sandboxPage() {
    let info, tests;
    try {
      [info, tests] = await Promise.all([api("/api/sandbox"), api("/api/test")]);
    } catch (err) {
      if (err.message !== "login required") failed(err);
      return;
    }
    if (!tests.enabled) {
      replace(testOffCard());
      return;
    }
    const notice = el("div", { "aria-live": "polite" });
    const box = el("div", { class: "stack" });
    const option = (value, label, attrs) => el("option", Object.assign({ value }, attrs || {}), label);
    const field = (label, control, extra) => el("label", { class: extra || null }, label, control);
    const button = (label, onclick, cls, iconName) => el("button", { type: "button", class: cls || "small", onclick }, label, iconName ? icon(iconName) : null);
    const say = (kind, title, text, ...more) => shown(notice, kind, title, text, ...more);
    const fail = (title) => (err) => { if (err.message !== "login required") say("error", title + ".", err.message); };
    const configOf = (name) => info.configs.find((c) => c.name === name);

    // The open mix, the rules of its configuration, the last run and the
    // request traced; what the page is doing (a form open).
    let mix = null, cat = null, answer = null, stale = false, traced = null;
    let making = !info.mixes.length, renaming = false, deleting = false, editing = null;
    // draftEditor is the open form of a draft rule: { rule, box }.
    let draftEditor = null;
    // proposing is the open list of changes the mix gives (X12): { to,
    // pr, chosen, reason, busy }.
    let proposing = null;
    const maxDrafts = info.max_drafts;
    // A draft rule has no page of its own; ruleLink names it instead.
    const isDraft = (id) => !!mix && (mix.drafts || []).some((d) => d.id === id);
    const ruleLink = (id, cls) => isDraft(id) ? el("span", { class: cls || null, title: "A draft rule of this mix" }, `${id} draft`)
      : el("a", { class: cls || null, href: "/rules/" + id, title: cls ? groupOf(id) : null }, String(id));

    async function reloadList() {
      try {
        info = Object.assign(info, await api("/api/sandbox"));
      } catch (err) {
        fail("Your mixes could not be listed")(err);
      }
    }

    async function open(id, remember = true) {
      let m;
      try {
        m = await api("/api/sandbox/" + encodeURIComponent(id));
      } catch (err) {
        fail("The mix could not be opened")(err);
        return;
      }
      mix = m;
      await loadCatalogue();
      answer = null;
      traced = null;
      stale = false;
      editing = draftEditor = proposing = null;
      renaming = deleting = making = false;
      if (remember && info.open !== id) {
        try {
          await send("/api/sandbox/open", { id });
          info.open = id;
        } catch (err) { /* the mix still shows; the Rules tab adds to the one open before */ }
      }
      history.replaceState(null, "", "/sandbox?" + query({ mix: id }));
      draw();
    }

    async function loadCatalogue() {
      try {
        cat = await api("/api/sandbox/" + encodeURIComponent(mix.id) + "/catalogue");
      } catch (err) {
        if (err.message === "login required") return;
        cat = { error: err.message, rules: [], level: 0, notes: [] };
      }
    }

    // Changes go to the server one after another, each made to the mix as
    // the one before left it, so two quick changes don't meet the check
    // for a mix changed elsewhere.
    let queue = Promise.resolve();
    function inTurn(work) {
      const run = queue.then(work);
      queue = run.catch(() => false);
      return run;
    }

    // save sends the mix as change leaves it; the page shows the answer.
    // On an error nothing changes on the page but the notice.
    const save = (change, after) => inTurn(() => saveNow(change, after));
    async function saveNow(change, after) {
      const next = structuredClone(mix);
      change(next);
      try {
        mix = await send("/api/sandbox/" + encodeURIComponent(mix.id), next, "PUT");
      } catch (err) {
        fail("The mix was not saved")(err);
        return false;
      }
      refill(notice);
      stale = !!answer;
      if (after) after();
      await reloadList();
      draw();
      return true;
    }

    // changeRules adds or removes rules through the server, which knows
    // which rules may be in a mix.
    const changeRules = (body, what) => inTurn(() => changeRulesNow(body, what));
    async function changeRulesNow(body, what) {
      let a;
      try {
        a = await send("/api/sandbox/" + encodeURIComponent(mix.id) + "/rules", body);
      } catch (err) {
        fail(what + " failed")(err);
        return false;
      }
      mix = a.mix;
      stale = !!answer;
      refill(notice);
      await reloadList();
      draw();
      return a;
    }

    function draw() {
      refill(box, mixBar(), making ? newMixCard() : null,
        mix ? [rulesCard(), draftsCard(), requestsCard(), settingsCard(), runCard(), answer ? resultCards() : null, traced ? traceCard() : null, proposeCard()] : null);
      fitChips(box);
    }

    // ---- The mix: choose, make, copy, rename, delete ----

    function mixBar() {
      if (!info.mixes.length) return null;
      const sel = el("select", { name: "mix", "aria-label": "The mix" }, info.mixes.map((m) =>
        option(m.id, `${m.name} · ${count(m.rules, "rule")} · ${count(m.requests, "request")}${m.via || m.changed_via ? " · by the assistant" : ""}`)));
      if (mix) sel.value = mix.id;
      sel.addEventListener("change", () => open(sel.value));
      const c = mix && configOf(mix.config);
      let line = null;
      if (mix) {
        line = el("p", { class: "muted config-note" }, `${mix.config}${mix.pending ? ", with the pending changes for every application" : ""}`,
          cat && cat.level ? `, at level ${cat.level} for the IDS` : "", ` · changed ${ago(mix.updated)}`,
          // The assistant's work (MA5): made or last changed with an access token.
          mix.changed_via ? ` by the assistant, with the access token ${mix.changed_via}` : "",
          mix.via ? ` · made by the assistant, with the access token ${mix.via}` : "",
          mix.id === info.open ? " · the open mix: the Rules tab adds to it" : null);
      }
      let tools;
      if (renaming) {
        const name = el("input", { name: "mix-name", value: mix.name, maxlength: 80, autocomplete: "off", "aria-label": "The mix's new name" });
        const rename = () => save((m) => { m.name = name.value.trim(); }, () => { renaming = false; });
        name.addEventListener("keydown", (e) => { if (e.key === "Enter") rename(); });
        tools = [field("New name", name, "wide"), el("div", { class: "button-row" }, button("Save the name", rename, "small primary"), button("Cancel", () => { renaming = false; draw(); }))];
        setTimeout(() => name.focus(), 0);
      } else if (deleting) {
        tools = [el("span", { class: "bar-text" }, `Delete ${mix.name}, with its ${count(mix.requests.length, "request")}? This can't be undone.`),
          el("div", { class: "button-row" }, button("Delete the mix", deleteMix, "small danger", "trash-can"), button("Cancel", () => { deleting = false; draw(); }))];
      } else {
        tools = el("div", { class: "button-row" }, button("New mix", () => { making = true; draw(); }, "small", "add"),
          mix ? button("Duplicate", copyMix, "small", "copy") : null,
          mix ? button("Rename", () => { renaming = true; draw(); }, "small", "edit") : null,
          mix ? button("Delete", () => { deleting = true; draw(); }, "small danger", "trash-can") : null);
      }
      return el("section", { class: "card" },
        el("div", { class: "test-bar" }, field("Mix", sel, "wide"), tools),
        line, c && c.error ? banner("error", "The configuration can't be loaded.", c.error) : null);
    }

    function newMixCard() {
      const ids = info.configs.find((c) => c.ids) || info.configs[0];
      const name = el("input", { name: "name", autocomplete: "off", maxlength: 80, placeholder: `Mix ${info.mixes.length + 1}` });
      const configSel = el("select", { name: "config" }, info.configs.map((c) =>
        option(c.name, `${c.name}${c.error ? " · can't be loaded" : " · level " + c.paranoia_level}${c.ids ? " · the IDS's own" : ""}`)));
      if (ids) configSel.value = ids.name;
      const from = el("select", { name: "from" }, option("ids", "The rules it runs at its level"),
        option("file", "One attack file, every level"), option("empty", "No rules"));
      const fileSel = el("select", { name: "group" }, attackFiles.map(([n, g]) => option("file:" + n, `${n} ${g}`)));
      fileSel.value = "file:942";
      const fileField = field("Attack file", fileSel);
      fileField.hidden = true;
      from.addEventListener("change", () => { fileField.hidden = from.value !== "file"; });
      const full = info.mixes.length >= info.max_mixes;
      async function make() {
        let m;
        try {
          m = await send("/api/sandbox", { name: name.value.trim() || name.placeholder, config: configSel.value, from: from.value === "file" ? fileSel.value : from.value });
        } catch (err) {
          fail("The mix was not made")(err);
          return;
        }
        await reloadList();
        await open(m.id, false);
        say("success", `${m.name} is made.`, `It has ${count(m.rules.length, "rule")}. Add requests to it, then run it.`);
      }
      return el("section", { class: "card" }, el("h2", {}, info.mixes.length ? "New mix" : "Make your first mix"),
        info.mixes.length ? null : brief("A mix is a set of rules, tried on requests you choose.", "Every rule of a mix runs, whatever its level, and every other detection rule is off; each request also runs as the IDS runs it, for the comparison. Start from the rules a configuration runs, one attack file, or nothing, and add rules from the list here or from the Rules tab.", "lead"),
        full ? banner("warning", `You have ${info.max_mixes} mixes.`, "That is the most there can be; delete one first.") : null,
        el("div", { class: "test-bar" }, field("Name", name, "wide"), field("Configuration", configSel, "wide"), field("Start from", from), fileField),
        el("div", { class: "button-row" }, button("Make the mix", make, "primary", "add"),
          info.mixes.length ? button("Cancel", () => { making = false; draw(); }, "") : null));
    }

    async function copyMix() {
      let m;
      try {
        m = await send("/api/sandbox", { from: "copy:" + mix.id, name: "" });
      } catch (err) {
        fail("The mix was not copied")(err);
        return;
      }
      await reloadList();
      await open(m.id, false);
      say("success", `${m.name} is made.`, "It is a copy, with the rules, requests and settings of the other.");
    }

    async function deleteMix() {
      const name = mix.name;
      try {
        await send("/api/sandbox/" + encodeURIComponent(mix.id), null, "DELETE");
      } catch (err) {
        fail("The mix was not deleted")(err);
        return;
      }
      mix = cat = answer = traced = null;
      deleting = false;
      await reloadList();
      making = !info.mixes.length;
      if (info.mixes.length) await open(info.mixes[0].id);
      else {
        history.replaceState(null, "", "/sandbox");
        draw();
      }
      say("success", `${name} is deleted.`, "");
    }

    // ---- Rules ----

    function rulesCard() {
      if (cat.error) return card("Rules", banner("error", "The configuration's rules can't be listed.", cat.error));
      const byID = new Map(cat.rules.map((r) => [r.id, r]));
      const inMix = mix.rules.map((id) => byID.get(id) || { id, missing: true, group: String(Math.floor(id / 1000)) });
      const fileName = (g) => g === "own" ? ownGroup : `${g} ${groups[Number(g)] || "Other"}`;
      // The mixable rules of each file, and how many of them are in the mix.
      const files = new Map();
      for (const r of cat.rules) {
        if (r.kind !== "mixable" || r.pending || r.draft) continue;
        const f = files.get(r.group) || { all: 0, in: [] };
        f.all++;
        files.set(r.group, f);
      }
      for (const r of inMix) {
        const f = files.get(r.group) || { all: 0, in: [] };
        f.in.push(r);
        files.set(r.group, f);
      }
      const shownFiles = [...files.entries()].filter(([, f]) => f.in.length).sort(([a], [b]) => (a === "own") - (b === "own") || a.localeCompare(b));

      const numbers = el("input", { name: "rules", autocomplete: "off", spellcheck: "false", placeholder: "942100, 942190" });
      const addNumbers = async () => {
        let list;
        try {
          list = ruleList(numbers.value);
        } catch (err) {
          say("error", "The rules were not added.", err.message);
          return;
        }
        if (!list.length) return;
        const a = await changeRules({ add: list }, "Adding the rules");
        if (a) say("success", a.added ? `${count(a.added, "rule")} added.` : "Nothing added.", a.added < list.length ? "The others were in the mix already." : "");
      };
      numbers.addEventListener("keydown", (e) => { if (e.key === "Enter") addNumbers(); });
      const fileSel = el("select", { name: "file" }, [...files.entries()].filter(([g, f]) => g !== "own" && f.all > f.in.length)
        .sort(([a], [b]) => a.localeCompare(b)).map(([g, f]) => option(g, `${fileName(g)} (${f.all - f.in.length} more)`)));
      const addFile = async () => {
        if (!fileSel.value) return;
        const a = await changeRules({ file: fileSel.value }, "Adding the file");
        if (a) say("success", `${count(a.added, "rule")} of ${fileName(fileSel.value)} added.`, "");
      };
      const ownToAdd = cat.rules.filter((r) => r.own && !r.draft && r.kind === "mixable" && !mix.rules.includes(r.id));
      const ownSel = el("select", { name: "own" }, ownToAdd.map((r) => option(String(r.id), `${r.id}: ${r.msg}${r.pending ? " (pending)" : ""}`)));
      const addOwn = () => changeRules({ add: [Number(ownSel.value)] }, "Adding the own rule");

      const c = configOf(mix.config);
      const pending = el("input", { type: "checkbox", name: "pending", checked: mix.pending });
      pending.addEventListener("change", () => save((m) => { m.pending = pending.checked; }, () => {}).then(async (ok) => {
        if (!ok) return;
        await loadCatalogue();
        draw();
      }));

      const always = cat.rules.filter((r) => r.kind === "always");
      const of = (g) => always.filter((r) => r.group === g && !isGate(r.id)).length;
      const gates = always.filter((r) => !["901", "905", "other", "own"].includes(r.group) && isGate(r.id));
      const helpers = always.filter((r) => !["901", "905", "949", "other", "own"].includes(r.group) && !isGate(r.id));
      const above = inMix.filter((r) => r.level > cat.level).length;

      const note = (r) => {
        if (r.missing) return el("span", { class: "badge alert" }, "not in this configuration");
        const notes = [];
        if (r.level > cat.level) notes.push(el("span", { class: "badge above" }, `level ${r.level}: the IDS runs up to ${cat.level}`));
        if (r.pending) notes.push(el("span", { class: "badge incomplete" }, "pending: not applied"));
        if (r.own && (r.applications || []).length) notes.push(el("span", { class: "sub" }, `The IDS runs it for ${forWhom(r.applications)}; here for every request.`));
        return notes.length ? el("span", { class: "badges" }, notes) : "";
      };
      const fileBlock = ([g, f]) => el("details", { class: "mix-file", "data-key": "mix-file-" + g },
        el("summary", {}, `${fileName(g)}: ${f.in.length} of ${f.all || f.in.length} rules`),
        el("div", { class: "table-wrap" }, el("table", { class: "mix-rules" },
          el("thead", {}, el("tr", {}, el("th", {}, "Rule"), el("th", {}, "Level"), el("th", {}, "Message"), el("th", {}, "Note"), el("th", { class: "actions", "aria-label": "Remove" }))),
          el("tbody", {}, f.in.map((r) => el("tr", {},
            el("td", { class: "nowrap" }, r.missing ? String(r.id) : el("a", { href: "/rules/" + r.id }, String(r.id))),
            el("td", { class: "num" }, r.level ? String(r.level) : "–"),
            el("td", { class: "wrap" }, r.msg || "–"),
            el("td", {}, note(r)),
            el("td", { class: "actions" }, button("Remove", () => changeRules({ remove: [r.id] }, "Removing the rule"), "link", "close"))))))),
        f.in.length > 1 ? el("div", { class: "button-row" }, button(`Remove the ${f.in.length} rules of this file`, () => changeRules({ remove: f.in.map((r) => r.id) }, "Removing the rules"), "small danger", "trash-can")) : null);

      return el("section", { class: "card" },
        el("h2", {}, `Rules: ${count(mix.rules.length, "rule")}`),
        el("p", { class: "summary" },
          el("span", {}, `${count(inMix.filter((r) => !r.own && !r.missing).length, "CRS rule")}, ${count(inMix.filter((r) => r.own).length, "own rule")}`),
          above ? el("span", {}, `${count(above, "rule")} above level ${cat.level}, which the IDS doesn't run`) : null,
          inMix.some((r) => r.missing) ? el("span", { class: "error" }, `${count(inMix.filter((r) => r.missing).length, "rule")} not in ${mix.config}`) : null),
        shownFiles.length ? el("div", { class: "mix-files" }, shownFiles.map(fileBlock)) : el("p", { class: "muted" }, "No rules yet: add some below, or from the Rules tab."),
        el("div", { class: "test-bar" },
          field("Rule numbers", numbers), button("Add", addNumbers, "small", "add"),
          fileSel.options.length ? [field("A whole file", fileSel, "wide"), button("Add the file", addFile, "small", "add")] : null,
          ownToAdd.length ? [field("Own rule", ownSel, "wide"), button("Add", addOwn, "small", "add")] : null),
        c && c.ids ? el("label", { class: "check-row" }, pending, "With the pending changes for every application, so that own rules waiting there can be in the mix") : null,
        (cat.notes || []).map((n) => el("p", { class: "muted" }, n[0].toUpperCase() + n.slice(1) + ".")),
        el("p", { class: "muted" }, `Always run, whatever the mix: ${of("901")} setup rules (901), ${of("905")} common exceptions (905), ${gates.length} level gates, ${of("949")} score rules (949)`,
          helpers.length ? ` and ${helpers.length} helpers without a level (${helpers.map((r) => r.id).join(", ")}), which detection rules read` : "",
          ". Every rule of the mix runs, whatever its level; every other detection rule is off."));
    }

    // ---- Draft rules (X2, stage 5) ----

    // draftsCard lists the mix's draft rules, with the own-rule form to
    // write one or change one. The open form is kept while the page is
    // drawn again.
    function draftsCard() {
      if (cat.error) return null;
      const drafts = cat.drafts || [];
      const closeEditor = () => { draftEditor = null; draw(); };
      const openEditor = (start) => {
        const mode = {
          url: "/api/sandbox/" + encodeURIComponent(mix.id) + "/draft",
          save: (d) => save((m) => {
            const list = (m.drafts || []).filter((x) => x.id !== (start.rule || d.rule));
            const at = (m.drafts || []).findIndex((x) => x.id === start.rule);
            list.splice(at >= 0 ? at : list.length, 0, { id: d.rule, text: d.text });
            m.drafts = list;
          }, () => { draftEditor = null; }).then(async (ok) => {
            if (!ok) return false;
            await loadCatalogue();
            draw();
            say("success", start.rule ? `Draft rule ${d.rule} is saved.` : `Draft rule ${d.rule} is in the mix.`, "Run the mix to see what it finds beside the other rules.");
            return true;
          }),
        };
        draftEditor = { rule: start.rule, box: ownEditor(cat.form, start, (d) => { if (!d) closeEditor(); }, mode) };
        draw();
        draftEditor.box.scrollIntoView({ behavior: "smooth", block: "nearest" });
      };
      const remove = (d) => save((m) => { m.drafts = (m.drafts || []).filter((x) => x.id !== d.id); }).then(async (ok) => {
        if (!ok) return;
        if (draftEditor && draftEditor.rule === d.id) draftEditor = null;
        await loadCatalogue();
        draw();
      });
      const full = drafts.length >= maxDrafts;
      return el("section", { class: "card" },
        el("div", { class: "card-head" }, el("h2", {}, `Draft rules: ${drafts.length}`),
          !draftEditor && !full ? button("New draft rule", () => openEditor({ rule: 0, form: null, text: "" }), "small primary", "add") : null),
        el("p", { class: "muted" }, `Own rules written only for this mix, with the New rule form or as SecLang text, at most ${maxDrafts}. The IDS checks them as it checks own rules; they always run in this mix, at every level, and never in the IDS.`),
        drafts.length ? el("div", { class: "table-wrap" }, el("table", { class: "mix-rules mix-drafts" },
          el("thead", {}, el("tr", {}, el("th", {}, "Rule"), el("th", {}, "Message"), el("th", {}, "Severity"), el("th", {}, "For"), el("th", { class: "actions", "aria-label": "Change or remove" }))),
          el("tbody", {}, drafts.map((d) => el("tr", { class: draftEditor && draftEditor.rule === d.id ? "selected" : "" },
            el("td", { class: "nowrap" }, String(d.id)),
            el("td", { class: "wrap" }, d.msg || "–", d.form ? null : el("div", { class: "sub" }, "written as text")),
            el("td", {}, d.severity || "–"),
            el("td", { class: "wrap" }, forWhom(d.applications),
              (d.applications || []).length ? el("div", { class: "sub" }, "here for every request") : null),
            el("td", { class: "actions nowrap" },
              button("Change", () => openEditor({ rule: d.id, form: d.form, text: d.text }), "small", "edit"),
              button("Remove", () => remove(d), "small danger", "trash-can"))))))) : null,
        draftEditor ? draftEditor.box : null);
    }

    // ---- Requests ----

    function requestsCard() {
      const full = mix.requests.length >= info.max_requests;
      const addRequests = async (list, what) => {
        const room = info.max_requests - mix.requests.length;
        const taken = list.slice(0, room);
        if (!taken.length) {
          say("warning", "Nothing added.", `A mix has at most ${info.max_requests} requests.`);
          return;
        }
        const ok = await save((m) => { m.requests.push(...taken); });
        if (ok) say("success", `${count(taken.length, "request")} added${what ? " from " + what : ""}.`,
          taken.length < list.length ? `${list.length - taken.length} more did not fit: a mix has at most ${info.max_requests}.` : "");
      };
      const fromExample = (ex, expectIDs, noExpect) => ({ name: cutName(ex.name), text: ex.text, client: ex.client || "", body_crlf: !!ex.body_crlf,
        response: ex.response || "", expect_ids: expectIDs || [], no_expect_ids: noExpect || [] });

      const exampleSel = el("select", { name: "example" }, option("", "Choose an example…"),
        tests.examples.map((ex, i) => option(String(i), ex.name, { disabled: !ex.writable })));
      exampleSel.addEventListener("change", () => {
        const ex = tests.examples[Number(exampleSel.value)];
        if (exampleSel.value !== "" && ex) addRequests([fromExample(ex)], "the examples");
      });
      // The CRS tests of the mix's rules, as the Test tab lists them.
      const withTests = tests.files.filter((f) => mix.rules.includes(Number(f.name)));
      const testSel = el("select", { name: "tests" }, option("", "Choose a rule of the mix…"),
        withTests.map((f) => option(f.name, `${f.name} (${count(f.tests, "test")})`)));
      testSel.addEventListener("change", async () => {
        if (!testSel.value) return;
        let data;
        try {
          data = await api("/api/test/files/" + encodeURIComponent(testSel.value));
        } catch (err) {
          fail("The rule's tests could not be loaded")(err);
          return;
        }
        const list = data.examples.filter((ex) => ex.writable).map((ex) => fromExample(ex, ex.expect_ids, ex.no_expect_ids));
        addRequests(list, `rule ${testSel.value}'s CRS tests`);
      });
      const ownRules = (tests.own || []).filter((r) => mix.rules.includes(r.id));
      const draftRules = cat.drafts || [];
      const ownSel = el("select", { name: "own-request" }, option("", "Choose an own rule…"), ownRules.map((r) => option(String(r.id), `${r.id}: ${r.msg}`)),
        draftRules.map((d) => option("draft:" + d.id, `${d.id} (draft): ${d.msg}`)));
      ownSel.addEventListener("change", async () => {
        if (!ownSel.value) return;
        if (ownSel.value.startsWith("draft:")) {
          const d = draftRules.find((x) => "draft:" + x.id === ownSel.value);
          if (!d.request) say("warning", `No request is written for draft rule ${d.id}.`, `${d.why[0].toUpperCase() + d.why.slice(1)}. Write one it should match.`);
          else addRequests([fromExample(d.request, [d.id])], `draft rule ${d.id}`);
          return;
        }
        let o;
        try {
          o = await api("/api/test/own/" + encodeURIComponent(ownSel.value));
        } catch (err) {
          fail("The own rule could not be loaded")(err);
          return;
        }
        if (!o.example) {
          say("warning", `No request is written for rule ${o.rule}.`, `${o.why}. Write one it should match.`);
          return;
        }
        addRequests([fromExample(Object.assign({}, o.example, { name: `Own rule ${o.rule}: ${o.msg}` }), [o.rule])], `rule ${o.rule}`);
      });

      const rows = mix.requests.map((q, i) => el("tr", {},
        el("td", { class: "wrap" }, q.name),
        el("td", { class: "wrap" }, expectText(q) || el("span", { class: "muted" }, "nothing")),
        el("td", { class: "mono wrap" }, short(q.text.split("\n")[0], 90)),
        el("td", { class: "actions nowrap" },
          button("Edit", () => { editing = i; draw(); }, "small", "edit"),
          button("Remove", () => save((m) => { m.requests.splice(i, 1); }, () => { if (editing === i) editing = null; }), "link", "close"))));
      return el("section", { class: "card" },
        el("h2", {}, `Requests: ${mix.requests.length} of ${info.max_requests}`),
        mix.requests.length ? el("div", { class: "table-wrap" }, el("table", { class: "mix-requests" },
          el("thead", {}, el("tr", {}, el("th", {}, "Name"), el("th", {}, "Should give"), el("th", {}, "Request line"), el("th", { class: "actions", "aria-label": "Edit or remove" }))),
          el("tbody", {}, rows)))
          : el("p", { class: "muted" }, "No requests yet. Write one, add examples or the CRS tests of the mix's rules, or add the request of the One request tab."),
        editing !== null ? requestEditor(editing) : null,
        full ? banner("info", `The mix has ${info.max_requests} requests.`, "That is the most it can hold; remove one to add another.") : el("div", { class: "test-bar" },
          button("Write a request", () => { editing = -1; draw(); }, "small", "add"),
          field("Built-in example", exampleSel, "wide"),
          withTests.length ? field("CRS tests of", testSel, "wide") : null,
          ownRules.length || draftRules.length ? field("Own rule's request", ownSel, "wide") : null));
    }

    function requestEditor(i) {
      const q = i >= 0 ? mix.requests[i] : { name: "", text: "GET / HTTP/1.1\nHost: localhost\n", client: "", body_crlf: false, expect: "", expect_ids: [], no_expect_ids: [] };
      const name = el("input", { name: "request-name", value: q.name, maxlength: 80, autocomplete: "off", placeholder: `Request ${mix.requests.length + 1}` });
      const text = el("textarea", { class: "editor", rows: 10, spellcheck: "false", autocomplete: "off", autocapitalize: "off", wrap: "off", "aria-label": "The request as raw HTTP text" });
      text.value = q.text;
      const client = el("input", { name: "client", value: q.client || "", placeholder: "none", autocomplete: "off", spellcheck: "false" });
      const crlf = el("select", { name: "crlf" }, option("0", "\\n, as typed"), option("1", "\\r\\n, as multipart needs"));
      crlf.value = q.body_crlf ? "1" : "0";
      // The application's answer, for the response rules (B10 of
      // docs/engine/development-plan-response-rules.md).
      const responseText = el("textarea", { class: "editor", rows: 5, spellcheck: "false", autocomplete: "off", autocapitalize: "off", wrap: "off", "aria-label": "The response as raw HTTP text",
        placeholder: "HTTP/1.1 500 Internal Server Error\nContent-Type: text/html\n\n<p>ORA-00933: SQL command not properly ended</p>" });
      responseText.value = q.response || "";
      const responseBox = el("details", { class: "response-box", open: !!q.response },
        el("summary", {}, "Response"),
        el("p", { class: "help" }, "Optional: what the application answered, as raw HTTP text, for the response rules."),
        responseText);
      const expect = el("select", { name: "expect" }, option("", "Nothing about the score"), option("alert", "An alert"), option("no alert", "No alert"));
      expect.value = q.expect || "";
      const must = el("input", { name: "expect-ids", value: (q.expect_ids || []).join(", "), placeholder: "942100", autocomplete: "off", spellcheck: "false" });
      const mustNot = el("input", { name: "no-expect-ids", value: (q.no_expect_ids || []).join(", "), placeholder: "none", autocomplete: "off", spellcheck: "false" });
      const store = async () => {
        let next;
        try {
          next = { name: name.value.trim() || name.placeholder, text: text.value, client: client.value.trim(), body_crlf: crlf.value === "1",
            response: responseText.value.trim() ? responseText.value : "",
            expect: expect.value, expect_ids: ruleList(must.value), no_expect_ids: ruleList(mustNot.value) };
        } catch (err) {
          say("error", "The request was not saved.", err.message);
          return;
        }
        await save((m) => { if (i >= 0) m.requests[i] = next; else m.requests.push(next); }, () => { editing = null; });
      };
      setTimeout(() => (i >= 0 ? text : name).focus(), 0);
      return el("div", { class: "request-editor" },
        el("h3", {}, i >= 0 ? `Edit ${q.name}` : "A new request"),
        el("div", { class: "test-bar" }, field("Name", name, "wide")),
        text,
        responseBox,
        el("div", { class: "test-bar settings" }, field("Client address", client), field("Body line ends", crlf),
          field("Should give", expect), field("Rules that must match", must), field("Rules that must not match", mustNot)),
        el("div", { class: "button-row" }, button(i >= 0 ? "Save the request" : "Add the request", store, "small primary", "checkmark"),
          button("Cancel", () => { editing = null; draw(); })));
    }

    // ---- Threshold, CRS settings and exceptions (X11) ----

    function settingsCard() {
      const threshold = el("input", { name: "threshold", inputmode: "numeric", value: mix.threshold ? String(mix.threshold) : "", placeholder: "the configuration's", autocomplete: "off" });
      const setThreshold = () => {
        const v = threshold.value.trim();
        if (v !== "" && !/^\d{1,5}$/.test(v)) {
          say("error", "The threshold was not saved.", "It is a whole number, or empty for the configuration's.");
          return;
        }
        if (Number(v || 0) === (mix.threshold || 0)) return;
        save((m) => { m.threshold = Number(v || 0); });
      };
      // Enter, or leaving the field, saves it.
      threshold.addEventListener("change", setThreshold);

      const settings = Object.entries(mix.settings || {}).sort(([a], [b]) => a.localeCompare(b));
      const settingSel = el("select", { name: "setting" }, info.settings.filter((s) => !(s.name in (mix.settings || {}))).map((s) => option(s.name, s.name)));
      const value = el("input", { name: "setting-value", autocomplete: "off", spellcheck: "false" });
      const kindOf = (n) => (info.settings.find((s) => s.name === n) || {}).kind;
      const hint = () => { value.placeholder = { flag: "0 or 1", number: "a whole number", text: "a value" }[kindOf(settingSel.value)] || ""; };
      settingSel.addEventListener("change", hint);
      hint();
      const addSetting = () => {
        if (!settingSel.value || value.value.trim() === "") return;
        save((m) => { m.settings = Object.assign({}, m.settings, { [settingSel.value]: value.value.trim() }); });
      };

      const skips = Object.entries(mix.skips || {}).flatMap(([id, vars]) => vars.map((v) => ({ id, v }))).sort((a, b) => a.id - b.id);
      const skipRule = el("input", { name: "skip-rule", inputmode: "numeric", autocomplete: "off", placeholder: "942100" });
      const skipVar = el("input", { name: "skip-variable", autocomplete: "off", spellcheck: "false", placeholder: "ARGS:q" });
      const addSkip = () => {
        const id = skipRule.value.trim(), v = skipVar.value.trim();
        if (!/^\d{1,9}$/.test(id) || !v) {
          say("error", "The exception was not added.", "Give a rule number and a variable, such as ARGS:q or REQUEST_COOKIES:session.");
          return;
        }
        save((m) => {
          m.skips = Object.assign({}, m.skips);
          m.skips[id] = [...new Set([...(m.skips[id] || []), v])];
        });
      };
      const removeSkip = (s) => save((m) => {
        m.skips[s.id] = m.skips[s.id].filter((x) => x !== s.v);
        if (!m.skips[s.id].length) delete m.skips[s.id];
      });
      const list = (items, empty) => items.length ? el("ul", { class: "plain" }, items) : el("p", { class: "muted" }, empty);
      // The ML layer (ML11): the configuration's model on the mix's
      // requests, with a threshold of the mix's own.
      const mlOn = el("input", { type: "checkbox", name: "ml", checked: !!mix.ml });
      mlOn.addEventListener("change", () => save((m) => { m.ml = mlOn.checked; }));
      const mlThreshold = el("input", { name: "ml-threshold", inputmode: "decimal", autocomplete: "off",
        value: typeof mix.ml_threshold === "number" ? String(mix.ml_threshold) : "", placeholder: cat && cat.ml_model ? `the model's, ${mlNum(cat.ml_threshold)}` : "the model's" });
      mlThreshold.addEventListener("change", () => {
        const v = mlThreshold.value.trim();
        if (v !== "" && !(Number.isFinite(Number(v)) && Math.abs(Number(v)) <= 1000)) {
          say("error", "The ML threshold was not saved.", "It is a number of -1,000 to 1,000, or empty for the model's.");
          return;
        }
        save((m) => { if (v === "") delete m.ml_threshold; else m.ml_threshold = Number(v); });
      });
      const mlPart = cat && cat.ml_model ? el("div", { class: "mix-ml" }, el("h3", {}, "ML layer"),
        el("label", { class: "check-row" }, mlOn, ` Run the model ${cat.ml_model} on the mix's requests`),
        el("div", { class: "test-bar" }, field("ML threshold", mlThreshold)),
        el("p", { class: "muted" }, "Its finding, a score over the threshold or a side rule's hit, makes the request an alert of the mix, as in alert mode. The applications' ML exceptions are not used."))
        : mix.ml ? el("p", { class: "muted" }, "The mix runs the ML layer, and this configuration has none: it runs the rules alone.") : null;
      return el("section", { class: "card" },
        el("h2", {}, "Threshold, settings and exceptions"),
        el("p", { class: "muted" }, "They apply to the mix only, for every request; the IDS's side of the comparison keeps its own."),
        el("div", { class: "grid-3 mix-settings" },
          el("div", {}, el("h3", {}, "Inbound threshold"),
            el("div", { class: "test-bar" }, field("Threshold", threshold)),
            el("p", { class: "muted" }, "A request whose score reaches it is an alert. Empty keeps the configuration's.")),
          el("div", {}, el("h3", {}, "CRS settings"),
            list(settings.map(([n, v]) => el("li", { class: "mix-item" }, el("code", {}, `${n} = ${v}`),
              button("Remove", () => save((m) => { delete m.settings[n]; }), "link", "close"))), "None changed."),
            settingSel.options.length ? el("div", { class: "test-bar" }, field("Setting", settingSel, "wide"), field("Value", value), button("Set", addSetting, "small", "add")) : null),
          el("div", {}, el("h3", {}, "Exceptions"),
            list(skips.map((s) => el("li", { class: "mix-item" }, el("span", {}, `Rule ${s.id} skips `, el("code", {}, s.v)),
              button("Remove", () => removeSkip(s), "link", "close"))), "None."),
            el("div", { class: "test-bar" }, field("Rule", skipRule), field("Variable", skipVar), button("Add", addSkip, "small", "add")))),
        mlPart);
    }

    // ---- From the mix to the IDS (X12) ----

    // The groups of the changes a mix gives, in their order.
    const proposalGroups = [
      ["draft", "Draft rules, as new own rules", "For every application's changes: each gets the next own rule's number."],
      ["skip", "Exceptions", "Each adds the places the mix skips to those the rule skips already."],
      ["setting", "CRS settings", ""],
      ["on", "Rules switched back on", () => "Rules of the mix the IDS has switched off. None is chosen at first: choose those you mean."],
      ["off", "Rules switched off", (pr) => `The mix holds ${nf.format(pr.kept)} of the ${nf.format(pr.runs)} detection rules the IDS runs for ${reachName(pr.to)}; these are the others. A mix keeps the rules it started from, so none is chosen at first: choose those you mean to switch off.`],
    ];

    async function listProposal(to) {
      proposing = Object.assign(proposing || { reason: "" }, { to, pr: null, error: "", busy: true });
      draw();
      try {
        const pr = await api("/api/sandbox/" + encodeURIComponent(mix.id) + "/proposal?" + query({ to }));
        if (!proposing || proposing.to !== to) return;
        proposing.pr = pr;
        proposing.chosen = new Set(pr.changes.filter((c) => c.chosen).map((c) => c.key));
      } catch (err) {
        if (err.message === "login required") return;
        if (proposing) proposing.error = err.message;
      }
      if (!proposing) return;
      proposing.busy = false;
      draw();
    }

    async function propose() {
      const p = proposing;
      const keys = p.pr.changes.filter((c) => p.chosen.has(c.key)).map((c) => c.key);
      p.busy = true;
      draw();
      let a;
      try {
        a = await send("/api/sandbox/" + encodeURIComponent(mix.id) + "/propose", { to: p.to, keys, reason: p.reason.trim() });
      } catch (err) {
        p.busy = false;
        draw();
        fail("Nothing was proposed")(err);
        return;
      }
      const done = a.done.filter((x) => !x.error), failed = a.done.filter((x) => x.error);
      const objects = [...new Set(done.map((x) => x.object))];
      const where = (object) => object === "global" ? "/settings" : appLink(object.replace(/^app:/, ""));
      const proposal = done.some((x) => x.proposal);
      proposing = null;
      draw();
      say(failed.length ? "warning" : "success",
        done.length ? `${count(done.length, "change")} ${proposal ? "proposed" : "added to the pending changes"}.` : "Nothing was proposed.",
        proposal ? "An admin applies them, after their preview, or turns them down. Nothing changed in the mix." : done.length ? "They are applied with the others, after their preview. Nothing changed in the mix." : "",
        done.length ? el("ul", { class: "plain" }, done.map((x) => el("li", {}, x.what))) : null,
        failed.length ? el("div", {}, el("div", { class: "sub" }, `${count(failed.length, "change")} not added`),
          el("ul", { class: "plain" }, failed.map((x) => el("li", {}, `${x.what}: ${x.error}`)))) : null,
        objects.length ? el("div", { class: "button-row" }, objects.map((o) => goLink(where(o), `The pending changes for ${reachName(o)}`))) : null);
      notice.scrollIntoView({ block: "nearest" });
    }

    function proposeCard() {
      const c = configOf(mix.config);
      if (!c || !c.ids) return null;
      const lead = el("p", { class: "muted" }, adminRole
        ? "The differences between the mix and the rules the IDS runs become pending changes, for every application or one, applied after their preview as any change is. Nothing is applied from here."
        : "The differences between the mix and the rules the IDS runs become proposals, for every application or one; an admin applies them after their preview, or turns them down. Nothing is applied from here.");
      if (!proposing) {
        return el("section", { class: "card" }, el("h2", {}, "Propose as changes"), lead,
          el("div", { class: "button-row" }, button(adminRole ? "List the changes" : "List the changes to propose", () => listProposal("global"), "small", "pending")));
      }
      const p = proposing;
      const toSel = el("select", { name: "propose-to", "aria-label": "For" }, option("global", "Every application"),
        ((p.pr && p.pr.applications) || []).map((a) => option("app:" + a, a)));
      if (p.pr || p.error) toSel.value = p.to;
      toSel.disabled = p.busy;
      toSel.addEventListener("change", () => listProposal(toSel.value));
      const close = button("Close", () => { proposing = null; draw(); });
      const head = el("div", { class: "test-bar" }, field("For", toSel, "wide"));
      if (p.error) return el("section", { class: "card" }, el("h2", {}, "Propose as changes"), lead, head,
        banner("error", "The changes could not be listed.", p.error), el("div", { class: "button-row" }, close));
      if (!p.pr) return el("section", { class: "card" }, el("h2", {}, "Propose as changes"), lead, head, el("p", { class: "muted" }, "Listing the changes…"));

      const changes = p.pr.changes;
      const sendButton = button("", propose, "small primary", "arrow--right");
      const reason = el("input", { name: "propose-reason", value: p.reason, maxlength: 1000, autocomplete: "off", placeholder: "Tried in the sandbox with mix " + mix.name });
      reason.addEventListener("input", () => { p.reason = reason.value; });
      const needReason = () => changes.some((c) => p.chosen.has(c.key) && c.group !== "draft" && c.change.kind !== "rule_on" && c.change.kind !== "include");
      const update = () => {
        const n = p.chosen.size;
        refill(sendButton, n ? (adminRole ? `Add ${count(n, "change")} to the pending changes` : `Propose ${count(n, "change")}`) : "Choose the changes", icon("arrow--right"));
        sendButton.disabled = p.busy || !n;
      };
      const groups = proposalGroups.map(([g, title, about]) => {
        const items = changes.filter((c) => c.group === g);
        if (!items.length) return null;
        const can = items.filter((c) => !c.cannot);
        const boxes = items.map((c) => {
          const b = el("input", { type: "checkbox", value: c.key, checked: p.chosen.has(c.key), disabled: !!c.cannot || p.busy });
          b.addEventListener("change", () => { if (b.checked) p.chosen.add(c.key); else p.chosen.delete(c.key); update(); });
          return b;
        });
        const all = (on) => { can.forEach((c) => { if (on) p.chosen.add(c.key); else p.chosen.delete(c.key); }); boxes.forEach((b) => { if (!b.disabled) b.checked = on; }); update(); };
        return el("div", { class: "proposal-group" },
          el("h3", {}, `${title} · ${items.length}`),
          about ? el("p", { class: "muted" }, typeof about === "function" ? about(p.pr) : about) : null,
          can.length > 1 ? el("div", { class: "button-row" }, button("Choose all", () => all(true), "link"), button("Choose none", () => all(false), "link")) : null,
          el("ul", { class: "plain proposal-list" }, items.map((c, i) => el("li", {},
            el("label", { class: "check-row" }, boxes[i], el("span", {}, c.what || c.key)),
            c.cannot ? el("div", { class: "muted proposal-cannot" }, "Not for you: " + c.cannot) : null))));
      });
      update();
      return el("section", { class: "card" }, el("h2", {}, "Propose as changes"), lead, head,
        changes.length ? groups : el("p", { class: "empty" }, `The mix gives no change for ${reachName(p.to)}.`),
        p.pr.notes.length ? el("div", { class: "proposal-notes" }, el("h3", {}, "What is not proposed"), el("ul", { class: "plain notes" }, p.pr.notes.map((n) => el("li", { class: "muted" }, sentence(n))))) : null,
        changes.length ? el("div", { class: "test-bar" }, field(needReason() ? "Reason, shown next to each exception" : "Reason", reason, "wide")) : null,
        el("div", { class: "button-row" }, changes.length ? sendButton : null, close));
    }

    // ---- Running the mix ----

    const runButton = el("button", { type: "button", class: "primary" }, "Run the mix", icon("play"));
    runButton.addEventListener("click", run);

    function runCard() {
      runButton.disabled = !mix.requests.length || !!cat.error;
      const c = configOf(mix.config);
      return el("section", { class: "card" },
        el("div", { class: "test-run mix-run" }, runButton,
          el("span", { class: "muted" }, mix.requests.length
            ? `Each request runs twice: with the mix, and as the IDS runs it (${mix.config} as on disk, at level ${cat.level || (c && c.paranoia_level) || "?"}, each request's application by Host and path).`
            : "Add a request to run the mix."),
          goLink("/analyse?" + query({ mix: mix.id }), "Run it on request files in Analyse files")),
        stale ? el("p", { class: "muted" }, "The mix changed after the results below; run it again.") : null);
    }

    async function run() {
      runButton.disabled = true;
      box.classList.add("loading");
      try {
        answer = await send("/api/sandbox/" + encodeURIComponent(mix.id) + "/run", {});
        stale = false;
        traced = null;
        refill(notice);
      } catch (err) {
        fail("The mix could not be run")(err);
      } finally {
        box.classList.remove("loading");
      }
      draw();
      const r = box.querySelector(".mix-results");
      if (r) r.scrollIntoView({ block: "start", behavior: "smooth" });
    }

    // With a response, its own score too (B6).
    const scoreCell = (o) => el("td", { class: "num nowrap" }, `${o.score} / ${o.threshold}`,
      o.outbound !== undefined ? el("div", { class: "sub", title: "The response's score and its threshold" }, `response ${o.outbound} / ${o.outbound_threshold}`) : null,
      o.ml_score !== undefined ? el("div", { class: "sub", title: "The ML layer's score and its threshold" }, `ML ${mlNum(o.ml_score)} / ${mlNum(o.ml_threshold)}`) : null);
    const alertCell = (o) => el("td", { class: "nowrap" }, o.alert ? el("span", { class: "badge alert" }, "alert") : el("span", { class: "badge" }, "no alert"),
      o.ml_found ? el("div", { class: "sub" }, o.alert_by && !o.alert_by.includes("ml") ? "ML found it (monitor)" : "ML found it") : null);
    const ruleChips = (ids) => ids.length ? el("div", { class: "chips" }, ids.map((id) => ruleLink(id, "chip"))) : el("span", { class: "muted" }, "–");

    function resultCards() {
      const a = answer;
      const ok = a.rows.filter((r) => !r.error);
      const expected = ok.filter((r) => r.met !== undefined && r.met !== null);
      const met = expected.filter((r) => r.met).length;
      const inMix = new Set(a.counts.map((c) => c.id));
      const rows = a.rows.map((r, i) => {
        if (r.error) {
          return el("tr", {}, el("td", { class: "wrap" }, r.name), el("td", { colspan: 7, class: "wrap error" }, "Can't be read: " + r.error));
        }
        const mixRules = r.mix.rules.filter((id) => !scoring(id));
        const idsOnly = r.ids.rules.filter((id) => !scoring(id) && !r.mix.rules.includes(id));
        const q = mix.requests[i];
        return el("tr", { class: traced && traced.index === i ? "selected" : null },
          el("td", { class: "wrap" }, r.name, q && expectText(q) ? el("div", { class: "sub" }, "Should give: " + expectText(q)) : null),
          el("td", { class: "wrap" }, r.met === undefined || r.met === null ? el("span", { class: "muted" }, "–")
            : r.met ? el("span", { class: "badge active" }, "yes") : [el("span", { class: "badge alert" }, "no"), el("div", { class: "sub" }, r.missed.join("; "))]),
          scoreCell(r.mix), alertCell(r.mix), scoreCell(r.ids), alertCell(r.ids),
          el("td", {}, ruleChips(mixRules), idsOnly.length ? el("div", { class: "sub" }, `The IDS also: ${idsOnly.join(", ")}`) : null),
          el("td", { class: "actions" }, button("Why", () => trace(i), "small", "view")));
      });
      const reqs = ok.length;
      const countRows = a.counts.map((c) => {
        let note = "";
        if (!c.matched) note = "matched no request";
        else if (!c.alone) note = "matched only requests other rules of the mix matched too";
        return el("tr", {},
          el("td", { class: "nowrap" }, ruleLink(c.id)),
          el("td", { class: "nowrap" }, c.draft ? "Draft rules" : c.group === "own" ? ownGroup : c.group),
          el("td", { class: "num" }, c.level ? String(c.level) : "–"),
          el("td", { class: "wrap" }, c.msg || "–"),
          el("td", { class: "num nowrap" }, `${c.matched} of ${reqs}`),
          el("td", { class: "num nowrap" }, String(c.alone)),
          el("td", { class: "wrap" }, note ? el("span", { class: "sub" }, note) : "",
            c.level > a.level ? el("div", { class: "sub" }, `level ${c.level}: the IDS runs up to ${a.level}`) : null));
      });
      return [
        el("section", { class: "card mix-results" },
          el("h2", {}, "Results"),
          el("p", { class: "summary" },
            expected.length ? el("span", {}, `${met} of ${expected.length} requests gave what they should`) : null,
            el("span", {}, `the mix: ${ok.filter((r) => r.mix.alert).length} of ${reqs} alerts`),
            el("span", {}, `the IDS: ${ok.filter((r) => r.ids.alert).length} of ${reqs} alerts`),
            a.rows.length > reqs ? el("span", { class: "error" }, `${a.rows.length - reqs} can't be read`) : null,
            el("span", { title: "How long the requests took, both runs" }, `${a.millis.toFixed(1)} ms`)),
          (a.missing || []).length ? banner("warning", `${count(a.missing.length, "rule")} of the mix ${a.missing.length === 1 ? "is" : "are"} not in ${a.config}.`, a.missing.join(", ")) : null,
          (a.notes || []).map((n) => el("p", { class: "muted" }, n[0].toUpperCase() + n.slice(1) + ".")),
          el("div", { class: "table-wrap" }, el("table", { class: "mix-table" },
            el("thead", {}, el("tr", {}, el("th", {}, "Request"), el("th", {}, "As it should"), el("th", { class: "num" }, "Mix: score"), el("th", {}, "Mix"),
              el("th", { class: "num" }, "IDS: score"), el("th", {}, "IDS"), el("th", {}, "Rules of the mix matched"), el("th", { class: "actions", "aria-label": "Why" }))),
            el("tbody", {}, rows)))),
        el("section", { class: "card" },
          el("h2", {}, "Each rule of the mix"),
          el("p", { class: "muted" }, "Alone: how many requests no other rule of the mix matched. A rule that matches only requests others match too adds points, not detection."),
          a.counts.length ? el("div", { class: "table-wrap" }, el("table", { class: "mix-table" },
            el("thead", {}, el("tr", {}, el("th", {}, "Rule"), el("th", {}, "File"), el("th", { class: "num" }, "Level"), el("th", {}, "Message"),
              el("th", { class: "num" }, "Matched"), el("th", { class: "num" }, "Alone"), el("th", {}, "Note"))),
            el("tbody", {}, countRows))) : el("p", { class: "muted" }, "The mix has no rules.")),
      ];
    }

    // ---- Why: one request, rule by rule ----

    async function trace(i) {
      try {
        traced = await send("/api/sandbox/" + encodeURIComponent(mix.id) + "/trace", { request: i });
      } catch (err) {
        fail("The request could not be traced")(err);
        return;
      }
      draw();
      const t = box.querySelector(".mix-trace");
      if (t) t.scrollIntoView({ block: "start", behavior: "smooth" });
    }

    const outcomes = { matched: "matched", "no match": "no match", skipped: "skipped", off: "off", removed: "taken out" };
    function traceCard() {
      const t = traced, o = t.row.mix;
      const msg = new Map(cat.rules.map((r) => [r.id, r.msg]));
      const sum = t.build_up.reduce((n, p) => n + p.score, 0);
      const values = (link) => {
        const vs = link.values || [];
        if (!vs.length) return el("span", { class: "muted" }, link.operator ? "no values to test" : "tests nothing");
        const hits = vs.filter((v) => v.matched);
        return el("details", {}, el("summary", {}, `${count(vs.length + (link.more || 0), "value")} tested${hits.length ? `, ${hits.length} matched` : ""}`),
          el("div", { class: "table-wrap" }, el("table", { class: "trace-values" },
            el("thead", {}, el("tr", {}, el("th", {}, "Variable"), el("th", {}, "Value, after the transformations"), el("th", {}, "Matched"))),
            el("tbody", {}, vs.map((v) => el("tr", {},
              el("td", { class: "mono wrap" }, v.variable),
              el("td", { class: "mono wrap" }, v.value, v.cut ? el("span", { class: "muted" }, " … (cut)") : null),
              el("td", { class: "nowrap" }, v.matched ? el("span", { class: "badge alert" }, "yes") : el("span", { class: "badge" }, "no"))))))),
          link.more ? el("p", { class: "muted" }, `${nf.format(link.more)} more values were tested and are not listed.`) : null);
      };
      const why = (r) => {
        if (r.outcome === "skipped") return `Skipped: rule ${r.by}${isGate(r.by) ? ", a level gate," : ""} jumped over it.`;
        if (r.outcome === "removed") return `Taken out by rule ${r.by}, which removes it for this request.`;
        if (r.outcome === "off") return "Off.";
        return el("ol", { class: "trace-links" }, (r.links || []).map((l, k) => el("li", {},
          el("div", {}, el("code", { class: "wrap" }, l.operator || "SecAction"),
            (l.transforms || []).length ? el("span", { class: "sub" }, " after " + l.transforms.join(", ")) : null,
            k > 0 ? el("span", { class: "sub" }, " (chained)") : null,
            " ", l.matched ? el("span", { class: "badge alert" }, "matched") : el("span", { class: "badge" }, "did not match")),
          values(l))));
      };
      // The rules that matched, or did not run, first; those that ran and
      // did not match are folded away.
      const ran = t.trace.filter((r) => r.outcome !== "no match");
      const missed = t.trace.filter((r) => r.outcome === "no match");
      const traceTable = (list) => el("div", { class: "table-wrap" }, el("table", { class: "trace-table" },
        el("thead", {}, el("tr", {}, el("th", {}, "Rule"), el("th", {}, "Outcome"), el("th", {}, "Why"), el("th", { class: "num" }, "Points"))),
        el("tbody", {}, list.map((r) => el("tr", {},
          el("td", { class: "nowrap" }, ruleLink(r.id), el("div", { class: "sub" }, short(msg.get(r.id) || "", 60))),
          el("td", { class: "nowrap" }, el("span", { class: "badge" + (r.outcome === "matched" ? " alert" : r.outcome === "no match" ? "" : " off") }, outcomes[r.outcome] || r.outcome)),
          el("td", { class: "wrap" }, why(r)),
          el("td", { class: "num" }, r.score ? `+${r.score}` : "–"))))));
      return el("section", { class: "card mix-trace" },
        el("div", { class: "card-head" }, el("h2", {}, `Why: ${t.row.name}`), button("Close", () => { traced = null; draw(); }, "small", "close")),
        el("p", { class: "summary" },
          el("span", {}, `the mix: score ${o.score} / ${o.threshold}, ${o.alert ? "an alert" : "no alert"}`),
          el("span", {}, `the IDS: ${t.row.ids.score} / ${t.row.ids.threshold}${t.row.ids.application ? ", application " + t.row.ids.application : ""}`),
          el("span", {}, `${t.millis.toFixed(2)} ms`)),
        el("div", { class: "grid-2" },
          el("div", {}, el("h3", {}, "The score, rule by rule"),
            t.build_up.length ? el("ul", { class: "plain" }, t.build_up.map((p) => el("li", {}, el("strong", {}, `+${p.score}`), ` ${p.id} `, el("span", { class: "muted" }, p.msg || ""))),
              el("li", {}, `= ${sum} against the threshold ${o.threshold}${sum !== o.score ? ` (the score is ${o.score}: rules outside the mix add the rest)` : ""}`))
              : el("p", { class: "muted" }, "No rule of the mix added points.")),
          el("div", {}, el("h3", {}, "What the engine read"), kv([
            ["Request line", el("code", { class: "wrap" }, `${t.read.method} ${t.read.target}${t.read.version ? " " + t.read.version : ""}`)],
            ["Path, decoded", el("code", { class: "wrap" }, t.read.path || "–")],
            ["Parameters", t.read.params.length ? t.read.params.map((p) => p.name).join(", ") : "none"],
            ["Client", t.read.client || "none given"]]))),
        el("h3", {}, `Each rule of the mix: ${t.trace.filter((r) => r.outcome === "matched").length} of ${t.trace.length} matched`),
        ran.length ? traceTable(ran) : el("p", { class: "muted" }, "No rule of the mix matched or was skipped."),
        missed.length ? el("details", { class: "trace-missed" }, el("summary", {}, `${count(missed.length, "rule")} ran and did not match`), traceTable(missed)) : null);
    }

    replace(el("div", { class: "stack" }, notice, box), false);
    const asked = new URLSearchParams(location.search).get("mix");
    const first = info.mixes.find((m) => m.id === asked) || info.mixes.find((m) => m.id === info.open) || info.mixes[0];
    if (first) await open(first.id);
    else draw();
  }

  // ---- Users, your account and the log (docs/dashboard/development-plan-marks-users.md, G3–G5) ----

  // send posts JSON, or sends it with another method, and returns the
  // answer; an answer that is not OK throws an error with its message and
  // status.
  async function send(path, data, method = "POST") {
    const res = await fetch(path, {
      method, credentials: "same-origin", body: JSON.stringify(data),
      headers: { "Content-Type": "application/json", Accept: "application/json" },
    });
    if (res.status === 401) {
      location.assign("/login?" + query({ next: location.pathname + location.search }));
      throw new Error("login required");
    }
    let answer = {};
    try { answer = await res.json(); } catch (e) { /* no JSON */ }
    if (!res.ok) {
      const err = new Error(answer.error || `${res.status} ${res.statusText}`);
      err.status = res.status;
      throw err;
    }
    return answer;
  }

  const roleNames = { viewer: "Viewer", analyst: "Analyst", admin: "Admin" };
  const roleText = {
    viewer: "reads every page",
    analyst: "also marks alerts and uses the sandbox",
    admin: "also manages users and sees the log",
  };

  // shown is a notification above a page's content: what a change did.
  function shown(box, kind, title, text, ...more) {
    refill(box, el("div", { class: "stack" }, banner(kind, title, text), ...more));
  }

  // ---- Access tokens (MC2, MC10 of docs/mcp/development-plan-mcp.md) ----

  const tokenRoleText = {
    viewer: "reads the alerts, rules, applications and changes",
    analyst: "also tries changes and proposes them; an admin applies them",
    admin: "also reads the users and the log, and proposes any change an admin makes, for every application too; it never applies one, and makes no user or token: a person applies its proposals here",
  };

  // tokenTable lists tokens, each with a Revoke button; withOwner adds
  // the owner's column, for the Users page.
  function tokenTable(list, withOwner, revoke) {
    if (!list.length) return el("p", { class: "empty" }, withOwner ? "No user has an access token." : "You have no access token.");
    return el("div", { class: "table-wrap" }, el("table", { class: "users tokens" },
      el("thead", {}, el("tr", {}, withOwner ? el("th", {}, "User") : null, el("th", {}, "Name"), el("th", {}, "Role"),
        el("th", {}, "Addresses"), el("th", {}, "Made"), el("th", {}, "Ends"), el("th", {}, "Last used"), el("th", {}, ""))),
      el("tbody", {}, list.map((t) => el("tr", {},
        withOwner ? el("td", {}, t.owner) : null,
        el("td", { class: "nowrap" }, el("code", {}, t.name)),
        el("td", {}, roleNames[t.role] || t.role),
        el("td", {}, t.addresses ? "shown" : "pseudonyms"),
        el("td", { class: "nowrap" }, fmtTime(t.created)),
        el("td", { class: "nowrap" }, t.ended ? el("span", { class: "muted" }, "ended " + fmtTime(t.expires)) : fmtTime(t.expires)),
        el("td", {}, t.last_used ? [el("span", { class: "nowrap" }, fmtTime(t.last_used)), t.last_ip ? el("div", { class: "sub muted" }, "from " + t.last_ip) : null]
          : el("span", { class: "muted" }, "not since the dashboard started")),
        el("td", { class: "nowrap actions" }, el("button", { type: "button", class: "small danger", onclick: () => revoke(t) }, "Revoke", icon("trash-can"))))))));
  }

  // revokeToken asks, revokes a token, and says what it did in notice.
  async function revokeToken(t, notice, after) {
    const whose = t.owner === me ? "" : ` of ${t.owner}`;
    if (!window.confirm(`Revoke the access token ${t.name}${whose}? A program that uses it is refused from its next request.`)) return;
    try {
      await send("/api/tokens", { action: "revoke", id: t.id });
      shown(notice, "success", `The token ${t.name}${whose} is revoked.`, "It is written to the log.");
    } catch (err) {
      if (err.message !== "login required") shown(notice, "error", "Not revoked.", err.message);
    }
    await after();
  }

  async function usersPage() {
    const notice = el("div", { "aria-live": "polite" });
    const password = el("input", { type: "password", name: "password", autocomplete: "current-password", placeholder: "Your password" });
    const table = el("div");
    const newName = el("input", { name: "name", autocomplete: "off", spellcheck: "false", placeholder: "for example ayse" });
    const newRole = el("select", { name: "role" }, ["viewer", "analyst", "admin"].map((r) => el("option", { value: r }, roleNames[r])));
    let data;

    async function act(change, done) {
      if (!password.value) {
        shown(notice, "warning", "Your password is needed.", "Every change of users asks for it again.");
        password.focus();
        return;
      }
      try {
        const answer = await send("/api/users", Object.assign({ password: password.value }, change));
        const extra = answer.password ? el("p", {}, "New password for ", el("strong", {}, change.name), " (shown only now): ",
          el("code", {}, answer.password), copyButton(answer.password, "the password")) : null;
        shown(notice, answer.warning ? "warning" : "success", done + ".", answer.warning || "It is written to the log.", extra);
        await load();
      } catch (err) {
        if (err.message !== "login required") shown(notice, "error", "Not changed.", err.message);
      }
    }

    function row(u) {
      const role = el("select", { name: "role-" + u.name, "aria-label": "Role of " + u.name },
        data.roles.map((r) => el("option", { value: r, selected: r === u.role }, roleNames[r] || r)));
      const save = el("button", { type: "button", class: "small", hidden: true }, "Change role");
      role.addEventListener("change", () => { save.hidden = role.value === u.role; });
      save.addEventListener("click", () => act({ action: "role", name: u.name, role: role.value },
        `${u.name} is now ${roleNames[role.value] || role.value}`));
      const you = u.name === data.you;
      return el("tr", {},
        el("td", {}, u.name, you ? el("span", { class: "muted" }, " (you)") : null),
        el("td", {}, el("div", { class: "role-cell" }, role, save)),
        el("td", { class: "nowrap" }, fmtTime(u.created)),
        el("td", { class: "nowrap actions" },
          el("button", { type: "button", class: "small", onclick: () => act({ action: "reset", name: u.name }, `${u.name} has a new password`) }, "Reset password"),
          el("button", {
            type: "button", class: "small danger", onclick: () => {
              if (window.confirm(`Remove the user ${u.name}?${you ? " You will be logged out." : ""}`)) act({ action: "remove", name: u.name }, `${u.name} is removed`);
            },
          }, "Remove", icon("trash-can"))));
    }

    const tokens = el("div");
    async function load() {
      let all;
      try {
        [data, all] = await Promise.all([api("/api/users"), api("/api/tokens")]);
      } catch (err) {
        if (err.message !== "login required") failed(err);
        return;
      }
      refill(table, el("div", { class: "table-wrap" }, el("table", { class: "users" },
        el("thead", {}, el("tr", {}, el("th", {}, "User"), el("th", {}, "Role"), el("th", {}, "Added"), el("th", {}, ""))),
        el("tbody", {}, data.users.map(row)))));
      // An admin's token first (MA1 of docs/mcp/development-plan-mcp-2.md)
      const byRole = (all.all || []).slice().sort((a, b) => (b.role === "admin") - (a.role === "admin"));
      refill(tokens, tokenTable(byRole, true, (t) => revokeToken(t, notice, load)));
    }

    replace(el("div", { class: "stack" },
      notice,
      card("Your password", el("div", { class: "test-bar" }, el("label", {}, "Asked again for every change below", password))),
      card("Users", table),
      card("Add a user",
        el("form", { class: "test-bar", onsubmit: (e) => {
          e.preventDefault();
          const name = newName.value.trim();
          act({ action: "add", name, role: newRole.value }, `${name} is added as ${roleNames[newRole.value]}`).then(() => { newName.value = ""; });
        } },
        el("label", {}, "Name", newName), el("label", {}, "Role", newRole),
        el("button", { type: "submit", class: "primary" }, "Add user", icon("add"))),
        el("ul", { class: "plain muted" }, ["viewer", "analyst", "admin"].map((r) => el("li", {}, `${roleNames[r]}: ${roleText[r]}.`))),
        brief("The password is made at random and shown once; pass it on.", "They can change it on their account page.")),
      card("Access tokens of every user",
        brief("Each user makes their own on their account page.", "A program such as ids-mcp, an AI assistant's way into the IDS, sends a token in place of a login. A token is a viewer, an analyst or an admin, never more than its user. An analyst's or an admin's token proposes changes, and a person applies them here; no token applies a change, and none adds a user or a token. Revoking needs no password; removing a user takes out their tokens."),
        tokens)), false);
    await load();
  }

  async function accountPage() {
    const notice = el("div", { "aria-live": "polite" });
    const field = (name, label, auto) => el("label", {}, label, el("input", { type: "password", name, autocomplete: auto }));
    const form = el("form", { class: "account-form" },
      field("current", "Current password", "current-password"),
      field("new", "New password", "new-password"),
      field("again", "New password again", "new-password"),
      el("div", {}, el("button", { type: "submit", class: "primary" }, "Change password")));
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const v = (n) => form.elements[n].value;
      if (v("new") !== v("again")) {
        shown(notice, "error", "Not changed.", "The two new passwords are not the same.");
        return;
      }
      try {
        const answer = await send("/api/account", { current: v("current"), new: v("new"), again: v("again") });
        form.reset();
        shown(notice, answer.warning ? "warning" : "success", "Your password is changed.", answer.warning || "Your other sessions have ended; this one goes on.");
      } catch (err) {
        if (err.message !== "login required") shown(notice, "error", "Not changed.", err.message);
      }
    });
    const role = body.dataset.role || "";

    // Access tokens: make one, list and revoke one's own.
    const tokensNotice = el("div", { "aria-live": "polite" });
    const tokensList = el("div");
    const tName = el("input", { name: "token-name", autocomplete: "off", spellcheck: "false", maxlength: 40, placeholder: "for example claude-laptop" });
    const tRole = el("select", { name: "token-role" });
    const tDays = el("select", { name: "token-days" });
    const tRoleText = el("p", { class: "muted" });
    const tAddresses = el("input", { type: "checkbox", name: "token-addresses" });
    const tPassword = el("input", { type: "password", name: "token-password", autocomplete: "current-password" });
    // An admin's token lasts 7 or 30 days (MA1).
    let tokenChoices = null;
    const showRole = () => {
      tRoleText.textContent = `${roleNames[tRole.value] || tRole.value}: ${tokenRoleText[tRole.value] || ""}.`;
      if (!tokenChoices) return;
      const days = tRole.value === "admin" ? tokenChoices.admin_days : tokenChoices.days;
      const keep = days.includes(Number(tDays.value)) ? Number(tDays.value) : tokenChoices.default_days;
      refill(tDays, days.map((d) => el("option", { value: d, selected: d === keep }, `${d} days`)));
    };
    tRole.addEventListener("change", showRole);
    const tokenForm = el("form", { class: "account-form" },
      el("label", {}, "Name, to tell your tokens apart", tName),
      el("label", {}, "Role", tRole), tRoleText,
      el("label", {}, "Lasts", tDays),
      el("label", { class: "check-row" }, tAddresses, " Show clients' addresses (without it, the token sees a pseudonym for each address)"),
      el("label", {}, "Your password", tPassword),
      el("div", {}, el("button", { type: "submit", class: "primary" }, "Make token", icon("add"))));
    let filled = false;
    async function loadTokens() {
      let t;
      try {
        t = await api("/api/tokens");
      } catch (err) {
        if (err.message !== "login required") failed(err);
        return;
      }
      if (!filled) {
        // An analyst's token is offered first: an admin's is the wider one.
        const first = t.roles.includes("analyst") ? "analyst" : t.roles[t.roles.length - 1];
        refill(tRole, t.roles.map((r) => el("option", { value: r, selected: r === first }, roleNames[r] || r)));
        refill(tDays, t.days.map((d) => el("option", { value: d, selected: d === t.default_days }, `${d} days`)));
        tokenChoices = { days: t.days, admin_days: t.admin_days || t.days, default_days: t.default_days };
        showRole();
        filled = true;
      }
      refill(tokensList, tokenTable(t.tokens, false, (x) => revokeToken(x, tokensNotice, loadTokens)));
    }
    tokenForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const name = tName.value.trim();
      try {
        const answer = await send("/api/tokens", { action: "make", name, role: tRole.value, days: Number(tDays.value), addresses: tAddresses.checked, password: tPassword.value });
        tName.value = "";
        tPassword.value = "";
        tAddresses.checked = false;
        shown(tokensNotice, "success", `The token ${name} is made.`, "It is shown only now. Copy it into a file that only you can read, and give that file to the program.",
          el("p", { class: "token-made" }, el("code", {}, answer.token), copyButton(answer.token, "the token")),
          el("p", { class: "muted" }, "For ids-mcp: save it, for example, as ~/.config/ids-mcp/token with chmod 600, and start ids-mcp with -token-file and that path."));
        await loadTokens();
      } catch (err) {
        if (err.message !== "login required") shown(tokensNotice, "error", "No token made.", err.message);
      }
    });

    replace(el("div", { class: "stack" },
      notice,
      card("You", kv([["User", me], ["Role", `${roleNames[role] || role}: ${roleText[role] || ""}`]])),
      card("Change your password", form,
        brief("At least 15 characters.", "Any characters count, and there are no rules about mixing kinds: a few unrelated words make a long password that is easy to remember.")),
      card("Access tokens",
        brief("A token lets a program act for you without your password.", "A program such as ids-mcp, an AI assistant's way into the IDS, sends it in place of a login. It can do less than you: a viewer's token reads; an analyst's token also proposes changes for an application; an admin's token proposes any change an admin makes. A person applies every proposal here: no token applies a change, adds a user or makes a token. It never sees the full requests, and sees each client address as a pseudonym unless you choose otherwise. It ends after the days you choose, and you can revoke it here."),
        tokensNotice, tokensList),
      card("Make a token", tokenForm)), false);
    await loadTokens();
  }

  async function logPage() {
    const params = new URLSearchParams(location.search);
    const kinds = [
      ["", "Everything"], ["change", "Changes"], ["login", "Logins"], ["mark", "Marks"],
      ["user_added", "User added"], ["user_removed", "User removed"], ["role_changed", "Role changed"],
      ["password_reset", "Password reset"], ["password_changed", "Own password changed"],
      ["changes_applied", "IDS changes applied"], ["change_added", "IDS change added"], ["change_proposed", "IDS change proposed"],
      ["change_dropped", "IDS change dropped"], ["change_turned_down", "IDS proposal turned down"],
      ["token_created", "Access token made"], ["token_revoked", "Access token revoked"],
    ];
    const userSel = el("select", { name: "user" }, el("option", { value: "" }, "Every user"));
    const kindSel = el("select", { name: "kind" }, kinds.map(([v, t]) => el("option", { value: v }, t)));
    const pager = el("div", { class: "pager" });
    const table = el("div");
    let page = Number(params.get("page")) || 1;
    kindSel.value = params.get("kind") || "";

    const verdictNames = { not_reviewed: "not reviewed", real_attack: "real attack", expected: "expected", false_positive: "false positive", undetermined: "undetermined" };
    function what(e) {
      if (e.kind === "login") {
        const results = { ok: "logged in", failed: "wrong password at login", wait: "login refused while waiting", logout: "logged out",
          "confirm ok": "confirmed their password", "confirm failed": "wrong password when confirming a change", "confirm wait": "change refused while waiting" };
        const refused = e.result.startsWith("token refused: ") ? "access token refused: " + e.result.slice("token refused: ".length) : "";
        return [results[e.result] || refused || e.result, e.ip ? el("span", { class: "muted" }, " from " + e.ip) : null];
      }
      const c = e.change;
      switch (c.action) {
        case "user_added": return `added the user ${c.target} as ${c.role}`;
        case "user_removed": return `removed the user ${c.target} (${c.role})`;
        case "role_changed": return `changed the role of ${c.target} from ${c.old_role} to ${c.role}`;
        case "password_reset": return `reset the password of ${c.target}`;
        case "password_changed": return "changed their own password";
        case "mark": return [c.confirm ? `confirmed the assistant's marks of ${nf.format(c.records)} ${c.records === 1 ? "record" : "records"}`
          : `marked ${nf.format(c.records)} ${c.records === 1 ? "record" : "records"} as ${verdictNames[c.verdict] || c.verdict}`,
          c.via ? el("span", { class: "muted" }, ", with the access token " + c.via + " (the assistant)") : null,
          c.after ? el("div", { class: "sub" }, "Confirmed: " + Object.entries(c.after).map(([v, n]) => `${nf.format(n)} ${verdictNames[v] || v}`).join(", ")) : null,
          c.note ? el("div", { class: "sub" }, "Note: " + c.note) : null,
          c.filter ? el("div", { class: "sub" }, "All that matched ", el("a", { href: "/alerts?" + c.filter }, c.filter)) : null,
          c.ids && c.ids.length ? el("div", { class: "sub" }, "Records: ", c.ids.slice(0, 10).map((id, i) => [i ? ", " : "", el("a", { href: "/alerts/" + encodeURIComponent(id) }, id.slice(0, 8))]), c.ids.length > 10 ? ` and ${c.ids.length - 10} more` : "") : null,
          c.before ? el("div", { class: "sub" }, "Before: " + Object.entries(c.before).map(([v, n]) => `${nf.format(n)} ${verdictNames[v] || v}`).join(", ")) : null];
        case "changes_applied": case "change_added": case "change_proposed": case "change_dropped": case "change_turned_down": {
          const verbs = { changes_applied: "applied changes for", change_added: "added a pending change for", change_proposed: "proposed a change for", change_dropped: "dropped a pending change for", change_turned_down: `turned down a proposal of ${c.target} for` };
          return [`${verbs[c.action]} ${reachName(c.object)}`, c.version ? el("span", { class: "muted" }, ", version " + c.version) : null,
            c.via ? el("span", { class: "muted" }, ", with the access token " + c.via) : null,
            (c.what || []).map((w) => el("div", { class: "sub" }, w)),
            c.reason ? el("div", { class: "sub" }, "Reason: " + c.reason) : null];
        }
        case "token_created": return ["made an access token", (c.what || []).map((w) => el("div", { class: "sub" }, w))];
        case "token_revoked": return [c.target === e.user ? "revoked their access token" : `revoked an access token of ${c.target}`,
          (c.what || []).map((w) => el("div", { class: "sub" }, w))];
      }
      return c.action;
    }

    async function load() {
      let p;
      try {
        p = await api("/api/log?" + query({ user: userSel.value, kind: kindSel.value, page }));
      } catch (err) {
        if (err.message !== "login required") failed(err);
        return;
      }
      const chosen = userSel.value;
      refill(userSel, el("option", { value: "" }, "Every user"), p.users.map((u) => el("option", { value: u }, u)));
      userSel.value = p.users.includes(chosen) ? chosen : "";
      page = p.page;
      history.replaceState(null, "", "/log?" + query({ user: userSel.value, kind: kindSel.value, page: page > 1 ? page : "" }));
      refill(pager, el("span", { class: "muted" }, `${nf.format(p.total)} ${p.total === 1 ? "entry" : "entries"}`), el("span", { class: "grow" }),
        p.pages > 1 ? [el("span", { class: "muted" }, `Page ${p.page} of ${p.pages}`),
          pageButtons(p.page, p.pages, (to) => { page = to; load(); }, "Newer page", "Older page")] : null);
      refill(table, p.entries.length ? el("div", { class: "table-wrap" }, el("table", {},
        el("thead", {}, el("tr", {}, el("th", {}, "Time"), el("th", {}, "User"), el("th", {}, "Kind"), el("th", {}, "What"))),
        el("tbody", {}, p.entries.map((e) => el("tr", {},
          el("td", { class: "nowrap" }, fmtTime(e.time)),
          el("td", { class: "nowrap" }, e.user || "–"),
          el("td", { class: "nowrap" }, e.kind === "login" ? "login" : "change"),
          el("td", { class: "wrap" }, what(e)))))))
        : el("p", { class: "empty" }, "Nothing in the log for this choice."),
      p.unreadable ? el("p", { class: "muted" }, `${nf.format(p.unreadable)} lines of the log files could not be read.`) : null);
    }

    userSel.value = params.get("user") || "";
    for (const s of [userSel, kindSel]) s.addEventListener("change", () => { page = 1; load(); });
    replace(el("div", { class: "stack" },
      el("section", { class: "card" },
        el("div", { class: "test-bar" }, el("label", {}, "User", userSel), el("label", {}, "Kind", kindSel)),
        pager, table)), false);
    await load();
  }

  // ---- The UI shell (Y8 of docs/dashboard/development-plan-dashboard-carbon.md) ----

  // The side navigation is open on wide screens, 1312 pixels and more as
  // in app.css; narrower, the menu button opens it over the page, and
  // Escape or a click beside it closes it. Open, Carbon's side navigation
  // takes the header's name and actions out of the tab order, for the
  // overlay of a narrow screen; beside the page they stay in it.
  const side = document.getElementById("side");
  const menuButton = document.getElementById("menu");
  if (side && menuButton) {
    const wide = window.matchMedia("(min-width: 1312px)");
    const setOpen = async (open) => {
      side.expanded = open;
      menuButton.active = open;
      await side.updateComplete;
      if (wide.matches) for (const n of document.querySelectorAll("cds-header-name, cds-header-global-action")) n.removeAttribute("tabindex");
    };
    customElements.whenDefined("cds-side-nav").then(async () => {
      await setOpen(wide.matches);
      side.classList.add("ready");
    });
    wide.addEventListener("change", () => setOpen(wide.matches));
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && !wide.matches && side.expanded) {
        setOpen(false);
        menuButton.focus();
      }
    });
    document.addEventListener("click", (e) => {
      if (!wide.matches && side.expanded && !e.composedPath().some((n) => n === side || n === menuButton)) setOpen(false);
    });
  }

  // The colour theme (U7): the system's, or one chosen in the header's
  // panel. theme.js applies a stored choice before the page is drawn.
  const theme = document.getElementById("theme");
  if (theme) {
    const showTheme = () => {
      const v = document.documentElement.dataset.theme || "";
      for (const b of theme.querySelectorAll("button[data-value]")) b.setAttribute("aria-pressed", String(b.dataset.value === v));
    };
    showTheme();
    theme.addEventListener("click", (e) => {
      const b = e.target.closest("button[data-value]");
      if (!b) return;
      if (b.dataset.value) document.documentElement.dataset.theme = b.dataset.value;
      else delete document.documentElement.dataset.theme;
      store("localStorage", "ids.theme", b.dataset.value);
      showTheme();
    });
  }

  // Until a page's first data comes, its view shows Carbon's skeleton:
  // grey lines where the cards will be (stage 5 of
  // docs/dashboard/development-plan-dashboard-carbon.md). replace() puts the page
  // in its place; a fast answer never shows it.
  function skeleton() {
    const lines = (n) => Array.from({ length: n }, (_, i) => el("cds-skeleton-text", { width: i === n - 1 ? "60%" : "100%" }));
    return el("div", { class: "stack skeleton", "aria-busy": "true", role: "status", "aria-label": "Loading" },
      el("section", { class: "card" }, el("cds-skeleton-text", { type: "heading", width: "30%" }), lines(4)),
      el("section", { class: "card" }, el("cds-skeleton-text", { type: "heading", width: "25%" }), lines(6)));
  }
  if (view && !view.firstChild) setTimeout(() => { if (!drawn && !view.firstChild) view.append(skeleton()); }, 200);

  const pages = { overview: overviewPage, alerts: alertsPage, alert: alertPage, rules: rulesPage, rule: rulePage, applications: applicationsPage, application: applicationPage, settings: settingsPage, settingshistory: settingsHistoryPage, proposals: proposalsPage, analyse: analysePage, clients: clientsPage, client: clientPage, endpoints: endpointsPage, records: recordsPage, dashsettings: dashSettingsPage, engine: enginePage, model: modelPage, test: testPage, sandbox: sandboxPage, users: usersPage, account: accountPage, log: logPage, login: loginPage };
  if (pages[page] && (view || page === "login")) pages[page]();
})();
