// 目錄樹：打開一層、換右邊那一筆，都不用整頁重來。沒有 JavaScript 的時候，每個連結自己就會換頁。
"use strict";

const tree = document.querySelector(".people.tree");
const branches = document.getElementById("branches");
const narrow = matchMedia("(max-width: 900px)");

// 打開了哪些、在看哪一筆，都從畫面上看，網址才不會和看到的不一樣

const items = (inside) => [...inside.querySelectorAll("li[data-dn]")];
const fork = (li) => li.querySelector(":scope > .node > .fork");
const level = (li) => li.querySelector(":scope > .twigs");
const opened = (li) => fork(li).getAttribute("aria-expanded") === "true";
const now = () => new URL(location.href).searchParams.get("dn") ?? "";

// address 是在這個樣子之下看 dn 的網址。opening 是正要打開、畫面上還沒打開的
function address(path, dn, opening) {
  const url = new URL(location.href);
  const query = new URLSearchParams();
  if (dn) query.set("dn", dn);
  if (opening) query.append("open", opening);
  if (branches) {
    for (const li of items(branches)) if (li.hasAttribute("data-full") && opened(li)) query.append("open", li.dataset.dn);
  } else {
    for (const name of ["q", "in", "open"]) for (const v of url.searchParams.getAll(name)) query.append(name, v);
  }
  url.pathname = path;
  url.search = query;
  url.hash = "";
  return url;
}

// piece 拿一小塊。過期了、出錯了就不拿，讓瀏覽器照平常的樣子打開那個連結，那裡會說原因
async function piece(url) {
  const reply = await fetch(url, { headers: { Accept: "text/html" } });
  const text = await reply.text();
  if (!reply.ok || reply.redirected || /^\s*<!doctype/i.test(text)) throw new Error("not a piece");
  const box = document.createElement("template");
  box.innerHTML = text;
  return box.content;
}

// verb 是箭頭按下去會怎樣，和 templates/tree.html 的 tree-node 寫的一樣。open 是現在打開了沒有
const verb = (open) => (open ? t("收起", "Collapse") : t("展開", "Expand"));

function mark(li, open) {
  const button = fork(li);
  button.setAttribute("aria-expanded", open);
  const name = button.querySelector(".visually-hidden");
  name.textContent = name.textContent.replace(verb(!open), verb(open));
}

async function unfoldBranch(li) {
  const url = address("/tree/level", li.dataset.dn);
  url.searchParams.set("now", now());
  li.append(await waiting(li, piece(url)));
  mark(li, true);
}

// waiting 在等的時候把箭頭變淡，才知道有按到
async function waiting(li, work) {
  const button = fork(li);
  button.setAttribute("aria-busy", "true");
  try {
    return await work;
  } finally {
    button.removeAttribute("aria-busy");
  }
}

function foldBranch(li) {
  level(li)?.remove();
  mark(li, false);
}

// current 標出右邊是哪一筆
function current(dn) {
  for (const node of tree.querySelectorAll(".list .node")) {
    const at = node.closest("li")?.dataset.dn ?? "";
    const on = at === dn && at !== "";
    node.classList.toggle("on", on);
    const leaf = node.querySelector(".leaf");
    if (on) leaf.setAttribute("aria-current", "true");
    else leaf.removeAttribute("aria-current");
  }
}

let latest = 0; // 連著按好幾筆的話，只有最後一筆算
let shown = now(); // 右邊現在是哪一筆。按上一頁的時候網址已經換了，要另外記

async function show(dn, li) {
  const mine = ++latest;
  const shut = branches && li.hasAttribute("data-full") && !opened(li);
  const url = address("/tree/entry", dn, shut ? dn : "");
  if (shut) url.searchParams.set("level", "1");
  const content = await waiting(li, piece(url));
  if (mine !== latest) return;
  const twigs = content.firstElementChild;
  if (twigs.matches(".twigs")) {
    twigs.remove();
    if (!opened(li)) {
      li.append(twigs);
      mark(li, true);
    }
  }
  const pane = document.getElementById("main").matches(".person") ? document.getElementById("main") : swap();
  pane.replaceChildren(content);
  tree.classList.add("one");
  layPanels(); // 左邊變成名單了，中間要有可以拖的線
  history.pushState(null, "", address("/tree", dn));
  current(dn);
  shown = dn;
  const title = document.getElementById("entry-title");
  document.title = `${title.textContent} - ldapdesk`;
  if (narrow.matches) scrollTo(0, 0);
  title.focus({ preventScroll: true }); // 螢幕報讀從這裡開始念
}

// swap 是第一次選一筆：左邊本來是主要內容，現在換成右邊
function swap() {
  const list = document.getElementById("main");
  const side = document.createElement("section");
  side.className = "list";
  side.id = "list";
  side.setAttribute("aria-label", t("目錄樹", "Directory tree"));
  const at = list.scrollTop;
  list.querySelector("h1").remove();
  side.append(...list.childNodes);
  const pane = document.createElement("main");
  pane.className = "person";
  list.replaceWith(side);
  document.getElementById("nobody").replaceWith(pane);
  pane.id = "main";
  side.scrollTop = at;
  return pane;
}

const plain = (event) => event.button === 0 && !event.metaKey && !event.ctrlKey && !event.shiftKey && !event.altKey;

tree.addEventListener("click", async (event) => {
  const link = event.target.closest(".fork[href], .leaf");
  if (!link || !plain(event)) return;
  const li = link.closest("li[data-dn]");
  if (!li) return; // 最上層本來就是打開的
  event.preventDefault();
  try {
    if (link.matches(".leaf")) await show(li.dataset.dn, li);
    else {
      if (link.hasAttribute("aria-busy")) return; // 還在等，再按一次不算
      if (opened(li)) foldBranch(li);
      else await unfoldBranch(li);
      history.replaceState(null, "", address("/tree", now()));
    }
  } catch {
    location.href = link.href;
  }
});

// 按上一頁：整頁重拿最不會錯，樹也會跟著對。回到樹的話，停在剛剛那一筆的地方
addEventListener("popstate", () => {
  if (location.hash === "#main") return; // 是「跳到內容」
  if (!now() && shown) {
    history.replaceState(null, "", from(shown));
    history.scrollRestoration = "manual"; // 不然瀏覽器會再捲回最上面
  }
  location.reload();
});

// 回到樹 (手機)：打開了哪些要留著，也回到剛剛那一筆的地方，不用從頭滑
tree.addEventListener("click", (event) => {
  const link = event.target.closest(".to-list a");
  if (!link) return;
  link.href = from(now(), address("/tree", ""));
});

// from 是帶著「從哪一筆回來」的網址，下面打開的時候會用
function from(dn, url = new URL(location.href)) {
  url.hash = `dn=${encodeURIComponent(dn)}`;
  return url;
}

if (location.hash.startsWith("#dn=")) {
  const dn = decodeURIComponent(location.hash.slice(4));
  const leaf = items(tree).find((li) => li.dataset.dn === dn)?.querySelector(".leaf");
  leaf?.scrollIntoView({ block: "center" });
  leaf?.focus({ preventScroll: true });
  history.replaceState(null, "", address("/tree", now()));
}

// 打開的時候，選的那一筆要看得到，不要捲動整頁
{
  const on = tree.querySelector(".list .node.on");
  const list = on?.closest(".list");
  if (on && !narrow.matches) list.scrollTop += on.getBoundingClientRect().top - list.getBoundingClientRect().top - list.clientHeight / 3;
}
