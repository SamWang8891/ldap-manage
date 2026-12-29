// 用假的頁面跑一次 portal.js，看它做了什麼。script_test.go 會用 node 執行，參數是 portal.js 和 theme.js 的位置。
"use strict";
const assert = require("node:assert");
const { readFileSync } = require("node:fs");
const vm = require("node:vm");

// t 在 theme.js 裡，兩支都是整頁共用的
const [say] = readFileSync(process.argv[3], "utf8").match(/^const t = .*$/m);
const source = say + "\n" + readFileSync(process.argv[2], "utf8");

// 只有 portal.js 用得到的那些
class Node {
  constructor(tag, props = {}) {
    Object.assign(this, { tag, on: {}, attrs: {}, dataset: {}, value: "", hidden: false, textContent: "", children: [] }, props);
  }
  addEventListener(name, f) { (this.on[name] ??= []).push(f); }
  fire(name) {
    const event = { defaultPrevented: false, preventDefault() { this.defaultPrevented = true; } };
    for (const f of this.on[name] ?? []) f(event);
    return event;
  }
  setAttribute(name, value) { this.attrs[name] = value; }
  append(...all) { this.children.push(...all); }
  after(node) { (this.next ??= []).push(node); }
  focus() { this.page.focused = this; }
  reset() { this.wasReset = true; }
  submit() { this.page.submitted = this; }
}

// open 打開一頁。forms 是上面的表單，lang 是頁面的語言。回傳這一頁和它做過的事。
function open(path, { dataset = {}, forms = [], lang = "zh-Hant-TW" } = {}) {
  const url = new URL(path, "https://password.example.org");
  const page = new Node("body", { dataset, addresses: [], timers: [], now: 0, ids: {}, forms });
  const make = (tag, props) => new Node(tag, { page, ...props });
  const id = (name, node) => (page.ids[name] = Object.assign(node, { id: name, page }));
  id("sending", make("p"));
  for (const form of forms) {
    form.page = page;
    form.elements = { namedItem: (name) => form.inputs?.[name] ?? null };
    if (form.button) Object.assign(form.button, { form, page });
    for (const [name, input] of Object.entries(form.inputs ?? {})) {
      id(name, input);
      input.parentElement = make("div");
    }
    if (form.show) Object.assign(form.show, { page, closest: () => form, querySelector: () => form.show.box });
    form.querySelectorAll = () => Object.values(form.inputs);
  }
  const location = { pathname: url.pathname, hash: url.hash, replace: (to) => (page.wentTo = to), reload: () => (page.reloaded = true) };
  const document = {
    body: page, forms, documentElement: { lang },
    getElementById: (name) => page.ids[name] ?? null,
    createElement: (tag) => make(tag),
    querySelector: () => null,
    querySelectorAll(what) {
      if (what === "form[data-rules]") return forms.filter((f) => f.dataset.rules);
      if (what === "[data-mail]") return forms.flatMap((f) => f.orgs ?? []);
      if (what === ".show") return forms.flatMap((f) => f.show ?? []);
      if (what.startsWith("form[method")) return forms.flatMap((f) => f.button ?? []);
      throw new Error("沒準備 " + what);
    },
  };
  vm.runInNewContext(source, {
    document, location,
    history: { replaceState: (a, b, to) => page.addresses.push(to) },
    Date: { now: () => page.now },
    addEventListener: (name, f) => page.addEventListener(name, f),
    setTimeout: (f, wait) => page.timers.push({ f, wait }),
    setInterval: (f) => (page.tick = f),
    clearInterval: () => (page.tick = null),
    liveTabs: () => assert.fail("這一頁沒有 tab"), // 換 tab 在 tabs.js，web/testdata/tabs.js 會試
  });
  return page;
}

const token = "Ab-_9".repeat(40);

for (const [path, opens] of [["/start#" + token, true], ["/start#" + token + "%E3%80%82", true], ["/login#" + token, true], ["/login#main", false], ["/start", false]]) {
  const page = open(path);
  assert.equal(page.submitted?.children[0].value, opens ? token : undefined, path);
  assert.deepEqual(page.addresses, opens ? [new URL(path, "https://x").pathname] : [], "連結的內容不能留在網址裡");
  if (opens) assert.deepEqual([page.submitted.method, page.submitted.action], ["post", "/start"]);
}

{
  const page = open("/password", { dataset: { here: "/" } });
  assert.deepEqual(page.addresses, ["/"], "送出表單的回答，要換成打得開的網址");
  page.on.pageshow[0]({ persisted: false });
  assert.ok(!page.reloaded);
  page.on.pageshow[0]({ persisted: true });
  assert.ok(page.reloaded, "從瀏覽器的記憶裡回來的，要重新讀一次");
}

for (const [typed, on] of [["ming.wang@Branch.example.org ", 1], ["ming.wang", -1], ["ming.wang@example.com", -1]]) {
  const orgs = ["example.org", "branch.example.org"].map((mail) => new Node("input", { dataset: { mail }, checked: false }));
  const form = new Node("form", { orgs, inputs: { uid: new Node("input", { value: typed }) } });
  open("/login", { forms: [form] });
  form.inputs.uid.fire("change");
  assert.equal(orgs.findIndex((org) => org.checked), on, typed);
}

// 改密碼的表單
const password = (old, fresh, again) => new Node("form", {
  dataset: { rules: JSON.stringify({ Min: 10, Max: 256, Need: [], Not: [] }) },
  inputs: { old: new Node("input", { value: old }), new: new Node("input", { value: fresh }), again: new Node("input", { value: again }) },
  button: new Node("button", { textContent: "變更密碼" }),
  show: new Node("label", { hidden: true, box: new Node("input", { checked: false }) }),
});
for (const [fresh, again, at, text, lang] of [
  ["short", "short", "new", "密碼至少需要 10 個字元"],
  ["the-old-one", "the-old-one", "new", "新密碼不能與目前密碼相同"],
  ["the-new-one", "the-new-on", "again", "兩次輸入的密碼不一致"],
  ["short", "short", "new", "Password must be at least 10 characters", "en-US"],
  ["the-old-one", "the-old-one", "new", "New password can't be the same as the current one", "en-US"],
  ["the-new-one", "the-new-on", "again", "Passwords don't match", "en-US"],
]) {
  const form = password("the-old-one", fresh, again);
  const page = open("/", { forms: [form], lang });
  assert.ok(form.fire("submit").defaultPrevented, text + "：不能送出去");
  assert.equal(page.focused, form.inputs[at], text + "：游標要在那一格");
  const [error] = form.inputs[at].next;
  assert.equal(error.textContent, text);
  assert.equal(form.inputs[at].attrs["aria-describedby"], at + "-error");
  assert.equal(form.inputs.new.value, fresh, "打好的不能清掉");
  assert.equal(form.button.textContent, "變更密碼", "沒有送出去，按鈕不能說處理中");
}

{
  const form = password("the-old-one", "the-new-one", "the-new-one");
  const page = open("/", { forms: [form], dataset: { left: "600", over: "/login?why=idle" } });
  form.inputs.new.fire("input");
  assert.equal(form.inputs.new.parentElement.children[0].textContent, "符合密碼規則");

  assert.ok(!form.show.hidden, "有 JavaScript 才有顯示密碼");
  form.show.box.checked = true;
  form.show.box.fire("change");
  assert.equal(form.inputs.old.type, "text");
  assert.ok(!form.fire("submit").defaultPrevented);
  assert.equal(form.inputs.old.type, "password", "送出去之前要變回密碼，不然瀏覽器會記成一般的字");

  assert.deepEqual([form.button.textContent, page.ids.sending.textContent], ["處理中…", "已送出，處理中"]);
  assert.ok(form.fire("submit").defaultPrevented, "按兩下只能送一次");
  const [timer] = page.timers;
  assert.equal(timer.wait, 10000);
  timer.f();
  assert.equal(form.button.textContent, "變更密碼");
  assert.ok(!form.fire("submit").defaultPrevented, "網路斷掉的人要能再按一次");

  page.now = 599000;
  page.tick();
  assert.ok(!form.wasReset && !page.wentTo);
  page.now = 600000;
  page.tick();
  assert.ok(form.wasReset, "打到一半的密碼不能留在畫面上");
  assert.equal(page.wentTo, "/login?why=idle");
}
