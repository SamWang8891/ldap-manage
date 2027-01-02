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
  reset() { this.wasReset = true; this.fire("reset"); }
  submit() { this.page.submitted = this; }
}

// open 打開一頁。forms 是上面的表單，lang 是頁面的語言。回傳這一頁和它做過的事。
function open(path, { dataset = {}, forms = [], lang = "zh-Hant-TW" } = {}) {
  const url = new URL(path, "https://password.example.org");
  const page = new Node("body", { dataset, addresses: [], timers: [], now: 0, random: 1, ids: {}, forms });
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
    form.querySelectorAll = (what) => (what === "[data-rule]" ? form.rules : Object.values(form.inputs));
    form.querySelector = (what) => ({ ".made": form.made, ".generate": form.generate })[what];
  }
  page.copied = [];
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
    crypto: { getRandomValues: (list) => list.map(() => (page.random = (page.random * 5 + 7) % 256)) },
    navigator: { clipboard: { writeText: async (text) => { if (page.noCopy) throw new Error("no"); page.copied.push(text); } } },
    getSelection: () => ({ selectAllChildren: (node) => (page.selected = node) }),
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
const rules = { Min: 10, Max: 256, Need: [{ ID: "digit", Name: "數字", Chars: "0123456789" }], Not: [{ ID: "username", Plain: "ming", Name: "帳號名稱" }] };
const password = (old, fresh, again) => new Node("form", {
  dataset: { rules: JSON.stringify(rules) },
  inputs: { old: new Node("input", { value: old }), new: new Node("input", { value: fresh }), again: new Node("input", { value: again }) },
  rules: ["min", "digit", "username", "old"].map((rule) => {
    const said = new Node("span");
    return new Node("li", { dataset: { rule }, said, querySelector: () => said });
  }),
  generate: new Node("button", { hidden: true }),
  made: new Node("div", { hidden: true, children: [new Node("span"), new Node("button")] }),
  button: new Node("button", { textContent: "變更密碼" }),
  show: new Node("label", { hidden: true, box: new Node("input", { checked: false }) }),
});
for (const [fresh, again, at, text, lang] of [
  ["short", "short", "new", "密碼至少需要 10 個字元"],
  ["the-old-one-1", "the-old-one-1", "new", "新密碼不能與目前密碼相同"],
  ["the-new-one-1", "the-new-one", "again", "兩次輸入的密碼不一致"],
  ["short", "short", "new", "Password must be at least 10 characters", "en-US"],
  ["the-old-one-1", "the-old-one-1", "new", "New password can't be the same as the current one", "en-US"],
  ["the-new-one-1", "the-new-one", "again", "Passwords don't match", "en-US"],
]) {
  const form = password("the-old-one-1", fresh, again);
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
  const form = password("the-old-one-1", "the-new-one-1", "the-new-one-1");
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

// 用連結設密碼的那一頁也一樣，產生的密碼要清掉
{
  const form = password("", "", "");
  const page = open("/start/set", { forms: [form], dataset: { left: "1800", over: "/start/set" } });
  form.generate.fire("click");
  assert.ok(!form.made.hidden && form.made.children[0].textContent);
  page.now = 1800000;
  page.tick();
  assert.deepEqual([form.wasReset, form.made.hidden, form.made.children[0].textContent, page.wentTo], [true, true, "", "/start/set"]);
}

// 邊打邊標：清單上每一條是勾、叉，還是還不知道
for (const [old, typed, marks, seen] of [
  ["the-old-one-1", "", ["", "", "", ""], ""],
  ["the-old-one-1", "short", ["no", "no", "yes", "yes"], ""], // 清單上看得到的，不用再寫一次
  ["the-old-one-1", "the-old-one-1", ["yes", "yes", "yes", "no"], ""],
  ["", "the-new-one-1", ["yes", "yes", "yes", ""], ""], // 還沒打目前的密碼，不能說不一樣
  ["the-old-one-1", "xx-MING-xx-1", ["yes", "yes", "no", "yes"], "密碼不能包含帳號名稱"],
  ["the-old-one-1", "the-new-one-1 ", ["yes", "yes", "yes", "yes"], "密碼前後不能有空白"], // 清單上沒有的，要寫出來
]) {
  const form = password(old, typed, "");
  open("/", { forms: [form] });
  const state = form.inputs.new.parentElement.children[0];
  form.inputs[old && typed === "the-old-one-1" ? "old" : "new"].fire("input"); // 改目前的密碼，也要重新比
  assert.deepEqual(form.rules.map((rule) => rule.className), marks, typed);
  assert.deepEqual(form.rules.map((rule) => rule.said.textContent), marks.map((x) => ({ yes: "，符合", no: "，不符合" })[x] ?? ""), "用聽的也要知道");
  assert.equal(state.className === "hint" ? state.textContent : "", seen, typed);
}

// 產生隨機密碼：兩格都填好，看得到也可以複製。自己改過就不是那一個了
(async () => {
  const form = password("the-old-one-1", "short", "x");
  const page = open("/", { forms: [form] });
  const [secret, copy] = form.made.children, state = form.inputs.new.parentElement.children[0];
  assert.ok(!form.generate.hidden && form.made.hidden, "有 JavaScript 才有產生的按鈕");
  form.generate.fire("click");
  const first = secret.textContent;
  assert.match(first, /^[A-HJ-NP-Za-km-z2-9_.+=!?-]{16}$/);
  assert.deepEqual([form.inputs.new.value, form.inputs.again.value, form.made.hidden], [first, first, false]);
  assert.deepEqual(form.rules.map((rule) => rule.className), ["yes", "yes", "yes", "yes"]);
  assert.match(state.textContent, /^已填入兩個欄位/);
  form.generate.fire("click");
  assert.notEqual(secret.textContent, first, "再按一次要換一個");

  await Promise.all(copy.on.click.map((f) => f()));
  assert.deepEqual([page.copied, state.textContent], [[secret.textContent], "已複製，請存到密碼管理員"]);
  page.noCopy = true;
  await Promise.all(copy.on.click.map((f) => f()));
  assert.equal(page.selected, secret, "不能複製的瀏覽器，幫他選好");
  assert.match(state.textContent, /請手動複製$/);

  form.inputs.new.fire("input");
  assert.deepEqual([form.made.hidden, secret.textContent], [true, ""], "自己改過了，下面那個就要收起來");
  form.generate.fire("click");
  form.fire("reset");
  assert.equal(secret.textContent, "", "自動登出的時候不能留在畫面上");
})();
