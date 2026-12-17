/* spacing-check.js measures the dashboard's spacing against the Spacing
   section of docs/dashboard/development-plan-dashboard-ui.md, in a browser round:

     1. In Playwright MCP, log in to the dashboard in a new browser
        context, made with ignoreHTTPSErrors for the dashboard's own
        certificate, and leave that context open (one browser_run_code
        call). The script holds no password and never logs in. A new
        context has an empty cache, so it loads the app.css as built.
     2. Run this file: browser_run_code with filename set to its path. It
        uses the open page that shows the dashboard.

   It visits every page at 1366 and 1920 pixels in light, and at 1366 in
   dark, opens the own-rule form on Rules and runs one request on the
   Test tab, runs and traces the open mix of the sandbox and lists the
   changes it gives; it changes nothing (no change is added, applied or
   marked). It returns a report:
   "No findings", or each finding with its page and the views it was seen
   in. Every number it expects is a value of the Spacing section; a new
   kind of page part gets its value there first. */
async (mcpPage) => {
  const open = mcpPage.context().browser().contexts().flatMap((c) => c.pages());
  const page = open.find((p) => /^https?:/.test(p.url()) && new URL(p.url()).pathname !== "/login");
  if (!page) return "Log in to the dashboard first, in a context left open; no open page shows it.";
  const base = new URL(page.url()).origin;

  // measure runs in the page and returns the findings of the page as it is.
  const measure = () => {
    const out = [];
    const R = (e) => e.getBoundingClientRect();
    const px = (n) => String(Math.round(n * 10) / 10);
    const near = (a, b) => Math.abs(a - b) < 0.75;
    // clip is the part of e that its scrolling boxes show: a list that
    // scrolls inside a box of its own keeps its hidden rows' places
    // below the box, where they are not drawn.
    const clip = (e) => {
      const r = R(e);
      let top = r.top, bottom = r.bottom, left = r.left, right = r.right;
      for (let p = e.parentElement; p && p !== document.body; p = p.parentElement) {
        const o = getComputedStyle(p);
        if (o.overflowX === "visible" && o.overflowY === "visible") continue;
        const rp = R(p);
        top = Math.max(top, rp.top); bottom = Math.min(bottom, rp.bottom);
        left = Math.max(left, rp.left); right = Math.min(right, rp.right);
      }
      return { top, bottom, left, right, width: Math.max(0, right - left), height: Math.max(0, bottom - top) };
    };
    const shown = (e) => {
      const s = getComputedStyle(e);
      if (s.display === "none" || s.visibility === "hidden") return false;
      // A closed details box hides all but its summary, yet its content keeps a place
      const closed = e.parentElement && e.parentElement.closest("details:not([open])");
      if (closed && !e.closest("summary")) return false;
      const r = clip(e);
      return r.width > 0 && r.height > 0;
    };
    const inFlow = (e) => { const s = getComputedStyle(e); return s.display !== "none" && s.position !== "absolute" && s.position !== "fixed"; };
    const name = (e) => {
      const t = e.tagName.toLowerCase();
      const c = [...e.classList].slice(0, 2).join(".");
      const words = (e.getAttribute("aria-label") || e.innerText || e.value || e.placeholder || "").trim().replace(/\s+/g, " ").slice(0, 32);
      return t + (c ? "." + c : "") + (e.id ? "#" + e.id : "") + (words ? ` "${words}"` : "");
    };
    const main = document.querySelector("main#main");
    if (!main) return ["the page has no main element"];

    // 1. The parts of the page: 24px under the page head, 16px under every
    // other part (the tabs, the filters, the boxes above them, the cards).
    const top = [...main.children].filter((e) => shown(e) && inFlow(e));
    for (let i = 0; i + 1 < top.length; i++) {
      const want = top[i].matches(".pagehead") ? 24 : 16;
      const gap = R(top[i + 1]).top - R(top[i]).bottom;
      if (!near(gap, want)) out.push(`page: ${px(gap)}px under ${name(top[i])}, before ${name(top[i + 1])}; expected ${want}px`);
    }
    const head = main.querySelector(".pagehead");
    if (head) {
      const parts = [...head.children].filter(shown);
      if (parts.some((x) => R(x).top >= R(parts[0]).bottom - 0.5)) out.push("the page head takes two lines: its tools went under the title");
    }

    // 2. Stacks: their items follow each other at the stack's gap, and no
    // empty item adds a gap of its own.
    for (const st of main.querySelectorAll(".stack")) {
      if (!shown(st)) continue;
      const want = parseFloat(getComputedStyle(st).rowGap);
      const items = [...st.children].filter(inFlow);
      items.forEach((it, i) => {
        if (R(it).height < 1 && items.slice(i + 1).some((x) => R(x).height >= 1)) out.push(`an empty item in ${name(st)} adds a gap: ${name(it)}`);
      });
      const full = items.filter((it) => R(it).height >= 1);
      for (let i = 0; i + 1 < full.length; i++) {
        const gap = R(full[i + 1]).top - R(full[i]).bottom;
        if (!near(gap, want)) out.push(`${px(gap)}px between items of a stack, ${name(full[i])} and ${name(full[i + 1])}; expected ${want}px`);
      }
    }

    // 3. Cards: 16px inside, 16px between cards side by side or one under
    // the other.
    const cards = [...main.querySelectorAll(".card")].filter((c) => shown(c) && inFlow(c));
    for (const c of cards) {
      const s = getComputedStyle(c);
      if (![s.paddingTop, s.paddingRight, s.paddingBottom, s.paddingLeft].every((v) => v === "16px")) out.push(`card padding ${s.padding} in ${name(c)}; expected 16px`);
      const rc = R(c);
      // In a grid a short card ends above its row's end, so the gap below is
      // from the lowest item that starts at the card's top to the nearest
      // item under that; it counts when that item is a card.
      const sibs = [...c.parentElement.children].filter((x) => shown(x) && inFlow(x));
      const rowEnd = Math.max(...sibs.filter((x) => near(R(x).top, rc.top)).map((x) => R(x).bottom));
      let below = null, right = null;
      for (const x of sibs) {
        if (x === c) continue;
        const r = R(x);
        if (Math.min(rc.right, r.right) - Math.max(rc.left, r.left) > 20 && r.top >= rowEnd - 0.5 && (!below || r.top < R(below).top)) below = x;
        if (x.classList.contains("card") && Math.min(rc.bottom, r.bottom) - Math.max(rc.top, r.top) > 20 && r.left >= rc.right - 0.5 && (!right || r.left < R(right).left)) right = x;
      }
      if (below && below.classList.contains("card") && !near(R(below).top - rowEnd, 16)) out.push(`${px(R(below).top - rowEnd)}px between cards ${name(c)} and ${name(below)}; expected 16px`);
      if (right && !near(R(right).left - rc.right, 16)) out.push(`${px(R(right).left - rc.right)}px beside card ${name(c)}; expected 16px`);
    }

    // 4. The parts of a card: a block part keeps 16px from the next part,
    // the parts of one form 12px, Copy 8px above its code; anything else at
    // least 8px.
    const blockPart = ".table-wrap, table, pre, ul, ol, dl, .form-grid, .inline-form, .form-actions, .button-row, cds-inline-notification";
    const formPart = ".form-grid, .inline-form, .form-actions";
    const boxPart = blockPart + ", .card, fieldset, details, .raw-tools, .button-row, .test-bar, .mark-bar, .export-bar, button, a.button, input, select, textarea";
    for (const c of cards) {
      if (getComputedStyle(c).display !== "block") continue;
      const parts = [...c.children].filter((x) => shown(x) && inFlow(x));
      for (let i = 0; i + 1 < parts.length; i++) {
        const a = parts[i], b = parts[i + 1];
        const gap = R(b).top - R(a).bottom;
        let want = null;
        if (a.matches(".raw-tools")) want = 8;
        else if (a.matches(formPart) && b.matches(formPart)) want = 12;
        else if (a.matches(blockPart)) want = 16;
        if (want === null && !a.matches(boxPart) && !b.matches(boxPart)) continue; // two lines of text
        if (want === null ? gap < 7.5 : !near(gap, want)) out.push(`${px(gap)}px from ${name(a)} to ${name(b)} in a card; expected ${want === null ? "at least 8" : want}px`);
      }
    }

    // 5. Nothing drawn touches inside a card: two controls or boxes keep at
    // least 8px, a control or box and a line of text at least 4px (a field's
    // help text sits 4px under it). Parts of one component are left out.
    const component = "cds-content-switcher, .page-buttons, nav.tabs, details.finding, .chips, .track, cds-breadcrumb, .title-row, .card-head, svg";
    const drawn = "button, a.button, cds-button, input:not([type=checkbox]):not([type=radio]):not([type=hidden]):not([type=file]), select, textarea, pre, table";
    const text = "p, h2, h3, legend, .sub, .help, .field-label, label.check-row, ul.plain > li";
    for (const c of cards) {
      const items = [...c.querySelectorAll(`${drawn}, ${text}`)]
        .filter((e) => shown(e) && !e.closest(component) && !(e.parentElement && e.parentElement.closest("table")))
        .map((e) => ({ e, isText: e.matches(text) && !e.matches(drawn), r: clip(e) }));
      for (const a of items) {
        let next = null;
        for (const b of items) {
          if (a === b || a.e.contains(b.e) || b.e.contains(a.e)) continue;
          if (Math.min(a.r.right, b.r.right) - Math.max(a.r.left, b.r.left) <= 1 || b.r.top < a.r.bottom - 0.5) continue;
          if (!next || b.r.top < next.r.top) next = b;
        }
        if (!next || (a.isText && next.isText)) continue;
        const gap = next.r.top - a.r.bottom, least = a.isText || next.isText ? 4 : 8;
        if (gap < least - 0.5) out.push(`${px(gap)}px from ${name(a.e)} to ${name(next.e)}; expected at least ${least}px`);
      }
    }

    // 6. Buttons side by side: 8px apart. Pager arrows and switcher items
    // are parts of one component; Copy and link buttons read as links.
    const buttons = [...main.querySelectorAll("button, a.button, cds-button")]
      .filter((b) => shown(b) && !b.matches(".copy, .link") && !b.closest("cds-content-switcher, .page-buttons, nav.tabs, header"));
    for (const a of buttons) {
      const ra = R(a);
      let next = null;
      for (const b of buttons) {
        if (a === b || a.contains(b) || b.contains(a)) continue;
        const rb = R(b);
        if (Math.min(ra.bottom, rb.bottom) - Math.max(ra.top, rb.top) < Math.min(ra.height, rb.height) / 2 || rb.left < ra.right - 0.5) continue;
        if (!next || rb.left < R(next).left) next = b;
      }
      if (!next) continue;
      const gap = R(next).left - ra.right;
      if (gap <= 40 && !near(gap, 8)) out.push(`${px(gap)}px between buttons ${name(a)} and ${name(next)}; expected 8px`);
    }

    // 7. In a form, the button of a field sits 12px beside it, with its top
    // and height (40px beside a field of several lines).
    const fieldSel = "input:not([type=checkbox]):not([type=radio]):not([type=hidden]):not([type=file]), select, textarea";
    for (const b of main.querySelectorAll(".inline-form button, .form-grid > button")) {
      if (!shown(b) || b.matches(".copy")) continue;
      const form = b.closest(".inline-form, .form-grid");
      const rb = R(b);
      const left = (sel) => [...form.querySelectorAll(sel)].filter((f) => f !== b && shown(f) && Math.min(R(f).bottom, rb.bottom) - Math.max(R(f).top, rb.top) > 4 && R(f).right <= rb.left + 0.5);
      const fields = left(fieldSel);
      if (!fields.length) continue;
      const f = fields.reduce((x, y) => (R(y).right > R(x).right ? y : x));
      if (left("button").some((o) => R(o).left >= R(f).right - 0.5)) continue; // a later button of a row: step 6
      const rf = R(f);
      const gap = rb.left - rf.right;
      if (!near(gap, 12)) out.push(`button ${name(b)} is ${px(gap)}px from its field ${name(f)}; expected 12px`);
      // Beside a field of several lines the button is a field's 40px tall
      const height = f.matches("textarea") ? 40 : rf.height;
      if (!near(rb.top, rf.top) || !near(rb.height, height)) out.push(`button ${name(b)}: top ${px(rb.top - rf.top)}px from its field's, ${px(rb.height)}px tall beside ${px(rf.height)}px; expected the field's top and ${px(height)}px`);
    }
    return out;
  };

  const settle = async () => {
    await page.waitForFunction(() => { const v = document.getElementById("view"); return !v || v.children.length > 0; }, null, { timeout: 8000 }).catch(() => {});
    await page.waitForTimeout(700);
  };
  // A page that fails to open is tried three times: a network blip (seen as
  // ERR_NETWORK_CHANGED in WSL) makes Chromium reload its error page, which
  // interrupts the next navigation.
  const go = async (path) => {
    for (let tries = 1; ; tries++) {
      try {
        await page.goto(base + path + (path.includes("?") ? "&" : "?") + "range=all");
        break;
      } catch (err) {
        if (tries === 3) throw err;
        await page.waitForTimeout(1500);
      }
    }
    await settle();
    if (new URL(page.url()).pathname === "/login") throw new Error("not logged in");
  };
  const firstLink = (sel) => page.evaluate((s) => { const a = document.querySelector(s); return a ? a.getAttribute("href").split("?")[0] : null; }, sel);

  try {
    await go("/");
  } catch (err) {
    return "Log in first: the dashboard at " + base + " shows its login page.";
  }
  await go("/alerts"); const alert = await firstLink("#view a[href^='/alerts/']");
  let rule = null;
  if (alert) { await go(alert); rule = await firstLink("#view a[href^='/rules/']"); }
  await go("/clients"); const client = await firstLink("#view a[href^='/clients/']");
  await go("/applications"); const app = await firstLink("#view a[href^='/applications/']");
  const routes = ["/", "/alerts", alert, "/rules", rule || "/rules/942100", "/applications",
    app, app && app + "/rules", app && app + "/profile", app && app + "/settings", app && app + "/history",
    "/settings", "/settings/history", "/records", "/clients", client, "/endpoints", "/engine", "/model", "/test", "/sandbox", "/analyse",
    "/proposals", "/users", "/log", "/account", "/dashboard-settings"].filter(Boolean);

  const found = new Map(); // "page: finding" -> the views it was seen in
  const note = (where, view, list) => { for (const f of list) { const k = where + ": " + f; if (!found.has(k)) found.set(k, []); found.get(k).push(view); } };
  const skipped = [];
  const views = [[1366, "light"], [1920, "light"], [1366, "dark"]];
  for (const [width, theme] of views) {
    const view = `${width} ${theme}`;
    await page.setViewportSize({ width, height: 900 });
    await page.emulateMedia({ colorScheme: theme });
    for (const path of routes) {
      try { await go(path); } catch (err) { skipped.push(`${path} (${view}: ${String(err.message || err).split("\n")[0].slice(0, 120)})`); continue; }
      if (new URL(page.url()).pathname !== path) { skipped.push(path + " (sent to " + new URL(page.url()).pathname + ")"); continue; }
      note(path, view, await page.evaluate(measure));
      if (path === "/rules") {
        const open = page.getByRole("button", { name: "New rule" });
        if (await open.count()) { await open.first().click(); await page.waitForTimeout(800); note("/rules, New rule open", view, await page.evaluate(measure)); }
      }
      if (path === "/test") {
        const run = page.locator("button.primary", { hasText: "Analyse" });
        if (await run.count()) {
          await run.first().click();
          await page.waitForFunction(() => { const r = document.getElementById("result"); return r && r.children.length > 0; }, null, { timeout: 15000 }).catch(() => {});
          await page.waitForTimeout(500);
          note("/test, after Analyse", view, await page.evaluate(measure));
        }
      }
      // The sandbox's open mix, run, and its first request traced: a run
      // changes nothing.
      if (path === "/sandbox") {
        const run = page.locator("button.primary", { hasText: "Run the mix" });
        if (await run.count() && await run.first().isEnabled()) {
          await run.first().click();
          await page.waitForSelector(".mix-results", { timeout: 30000 }).catch(() => {});
          await page.waitForTimeout(500);
          note("/sandbox, after a run", view, await page.evaluate(measure));
          const why = page.locator(".mix-results button", { hasText: "Why" });
          if (await why.count()) {
            await why.first().click();
            await page.waitForSelector(".mix-trace", { timeout: 15000 }).catch(() => {});
            await page.waitForTimeout(500);
            note("/sandbox, a request traced", view, await page.evaluate(measure));
          }
        }
        // The changes the mix gives (X12): listing them adds none.
        const list = page.locator("section.card button", { hasText: "List the changes" });
        if (await list.count()) {
          await list.first().click();
          await page.waitForSelector(".proposal-group, .proposal-notes, .card .empty", { timeout: 15000 }).catch(() => {});
          await page.waitForTimeout(300);
          note("/sandbox, the changes of the mix listed", view, await page.evaluate(measure));
        }
      }
    }
  }
  await page.emulateMedia({ colorScheme: null });
  const lines = [...found.entries()].map(([k, v]) => `- ${k} (${v.length === views.length ? "every view" : v.join(", ")})`);
  const skip = [...new Set(skipped)];
  return `Spacing check of ${base}: ${routes.length} pages, ${views.length} views. ` +
    (lines.length ? `${lines.length} findings:\n${lines.join("\n")}` : "No findings.") +
    (skip.length ? `\nNot checked, so this round does not count:\n${skip.map((x) => "- " + x).join("\n")}` : "");
}
