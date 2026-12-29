// 用假的頁面跑一次 tabs.js，看它換了什麼。scripts_test.go 會用 node 執行，參數是 tabs.js 的位置。
"use strict";
const assert = require("node:assert");
const { readFileSync } = require("node:fs");
const vm = require("node:vm");

const source = readFileSync(process.argv[2], "utf8");
const site = "https://ldapdesk.example.org";
const settle = () => new Promise((done) => setImmediate(done));

// open 打開 path 那一頁。pages 是每個網址的回答，沒寫的就是連不到；hold 裡的網址要等 go 才回答
function open(path, { pages = {}, hold = {}, keep } = {}) {
  const on = {}, tabs = { scrollLeft: 40, focused: 0, focus() { this.focused++; } };
  const main = {
    childNodes: ["open " + path], attrs: {}, boxes: [],
    replaceChildren(...all) { this.childNodes = all; this.boxes = all.flatMap((x) => x.boxes ?? []); tabs.scrollLeft = 0; },
    setAttribute(name, value) { this.attrs[name] = value; },
    removeAttribute(name) { delete this.attrs[name]; },
    querySelectorAll() { return this.boxes; },
  };
  const page = { main, tabs, woken: 0, went: [], pushed: [], asked: [] };
  const location = { reload: () => page.went.push("reload") };
  let at = new URL(path, site).href;
  Object.defineProperty(location, "href", { get: () => at, set: (to) => page.went.push(to) });
  const document = {
    title: "open", body: { dataset: { left: "1" } }, activeElement: { closest: () => page.pressed },
    getElementById: () => main,
    documentElement: { lang: "en" },
    querySelector: (what) => ({ "#main": main, ".tabs": tabs, ".tabs [aria-current]": tabs, ".me": { textContent: "ming" } })[what],
    addEventListener: (name, f) => (on[name] = f),
  };
  vm.runInNewContext(source + "\nliveTabs(options);", {
    document, location, URL, Map, Error,
    options: { parts: ["#main"], wake: () => page.woken++, keep },
    history: { pushState: (a, b, to) => { at = new URL(to, site).href; page.pushed.push(to); } },
    addEventListener: (name, f) => (on[name] = f),
    fetch: async (href) => {
      const to = href.slice(site.length).split("#")[0];
      page.asked.push(to);
      if (hold[to]) await new Promise((go) => (hold[to] = go));
      if (!pages[to]) throw new Error("連不到");
      return { ok: true, redirected: false, text: async () => pages[to], ...pages[to] };
    },
    DOMParser: class {
      parseFromString({ title, inside, tabs = true, left = "9", me = "ming", lang = "en" }) {
        const has = { "#main": inside && { childNodes: inside }, ".tabs": tabs ? {} : null, ".me": { textContent: me } };
        return { title, documentElement: { lang }, body: { dataset: { left } }, querySelector: (what) => has[what] };
      }
    },
  });
  page.click = async (to, how = {}) => {
    const event = { button: 0, defaultPrevented: false, preventDefault() { this.defaultPrevented = true; }, target: { closest: () => ({ href: site + to }) }, ...how };
    on.click(event);
    await settle();
    return event;
  };
  page.back = async (to) => { at = site + to; on.popstate(); await settle(); };
  return Object.assign(page, { document });
}

const typed = (value, before = "") => ({ boxes: [{ type: "text", tagName: "INPUT", value, defaultValue: before }] });
const logins = { title: "logins", inside: ["logins"] }, audit = { title: "audit", inside: ["audit"] }, first = { title: "first", inside: ["first"] };

(async () => {
  {
    const page = open("/people/ming", { pages: { "/people/ming?tab=logins": logins, "/people/ming": first } });
    page.pressed = {};
    assert.ok((await page.click("/people/ming?tab=logins")).defaultPrevented, "不能整頁重來");
    assert.deepEqual([page.main.childNodes, page.document.title, page.document.body.dataset.left], [["logins"], "logins", "9"]);
    assert.deepEqual([page.pushed, page.went, page.woken], [[site + "/people/ming?tab=logins"], [], 1]);
    assert.deepEqual([page.tabs.scrollLeft, page.tabs.focused, page.main.attrs], [40, 1, {}], "tab 那一行不能跳，按的地方還在，也不是還在等");
    await page.back("/people/ming#main");
    assert.deepEqual([page.main.childNodes, page.pushed.length], [["first"], 1], "上一頁要換回去，不能又多一筆紀錄");
    await page.back("/people/ming");
    assert.equal(page.asked.length, 2, "只是跳到頁面裡的某個地方，不用重拿");
  }

  for (const how of [{ metaKey: true }, { ctrlKey: true }, { shiftKey: true }, { altKey: true }, { button: 1 }]) {
    const page = open("/keys", { pages: { "/": first } });
    assert.ok(!(await page.click("/", how)).defaultPrevented, "要在新分頁打開的，不要管");
    assert.deepEqual(page.asked, []);
  }

  // 拿不到、登入過期、不是有 tab 的頁面、在別的分頁換了人或語言，就照平常的樣子打開
  for (const answer of [undefined, { ...logins, ok: false }, { ...logins, redirected: true }, { ...logins, tabs: false }, { title: "x", inside: null }, { ...logins, me: "amy" }, { ...logins, lang: "zh-Hant-TW" }]) {
    const page = open("/", { pages: { "/keys": answer } });
    await page.click("/keys");
    assert.deepEqual([page.went, page.main.childNodes, page.pushed], [[site + "/keys"], ["open /"], []]);
    await page.back("/keys");
    assert.deepEqual(page.went[1], "reload");
  }

  { // 連著按兩個，慢的那個後來才到也不算
    const hold = { "/p?tab=logins": true };
    const page = open("/p", { pages: { "/p?tab=logins": logins, "/p?tab=audit": audit }, hold });
    await page.click("/p?tab=logins");
    assert.equal(page.main.attrs["aria-busy"], "true");
    await page.click("/p?tab=audit");
    hold["/p?tab=logins"]();
    await settle();
    assert.deepEqual([page.main.childNodes, page.pushed, page.main.attrs], [["audit"], [site + "/p?tab=audit"], {}]);
  }

  for (const keep of [true, false]) { // 填到一半的：管理網站留著，自助網站的密碼不留
    const form = typed("half");
    const page = open("/p", { pages: { "/p?tab=services": { title: "services", inside: [form] }, "/p?tab=audit": audit }, keep });
    await page.click("/p?tab=services");
    await page.click("/p?tab=audit");
    await page.click("/p?tab=services");
    assert.deepEqual([page.asked.length, page.woken], keep ? [2, 2] : [3, 3]);
    assert.equal(page.main.childNodes[0], form);
    await page.click("/p?tab=services");
    assert.equal(page.asked.length, keep ? 2 : 4, "再按一次現在這個，填到一半的不能不見");
  }

  { // 沒有動過的不用留，回來要看到新的
    const page = open("/p", { pages: { "/p?tab=services": { title: "services", inside: [typed("same", "same")] }, "/p?tab=audit": audit }, keep: true });
    for (const tab of ["services", "audit", "services"]) await page.click("/p?tab=" + tab);
    assert.equal(page.asked.length, 3);
  }
})().catch((e) => { console.error(e); process.exit(1); });
