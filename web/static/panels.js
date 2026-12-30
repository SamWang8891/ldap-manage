// 管理網站的面板：選單、名單和一筆，中間的線可以拖，也可以收合。大小記在這個瀏覽器裡，每一種名單分開記。
// 在 <head> 裡直接跑，畫面出來之前寬度就是對的。沒有 JavaScript 的話就是 admin.css 裡預設的大小。
"use strict";

const layPanels = (() => {
  const root = document.documentElement;
  const key = "ldapdesk-panels";
  const step = 16;
  const detail = 420; // 右邊至少要留多寬
  const kind = location.pathname.split("/")[1]; // people、groups、logins、audit、tree
  const panels = {
    menu: { usual: 208, least: 160, most: () => 320, keep: "menu", shut: "icons", name: () => t("選單", "Menu") },
    list: { usual: 300, least: 260, most: () => Math.max(260, document.querySelector(".people").clientWidth - detail), keep: "list-" + kind, shut: "closed", name: () => t("名單", "List") },
  };

  let saved = {};
  try {
    saved = { ...JSON.parse(localStorage.getItem(key)) };
  } catch { /* 不能存，或存的看不懂，就用預設的 */ }

  function save(name, change) {
    saved[name] = { ...saved[name], ...change };
    try {
      localStorage.setItem(key, JSON.stringify(saved));
    } catch { /* 這一頁還是有換，只是下次打開不記得 */ }
  }

  const width = (name) => Math.max(panels[name].least, saved[panels[name].keep]?.width ?? panels[name].usual);
  const isShut = (name) => saved[panels[name].keep]?.shut ?? false;

  function apply(name) {
    root.style.setProperty("--" + name, width(name) + "px");
    if (isShut(name)) root.dataset[name] = panels[name].shut;
    else delete root.dataset[name];
  }
  apply("menu");
  apply("list");

  function resize(name, to) {
    const p = panels[name];
    save(p.keep, { width: Math.round(Math.min(p.most(), Math.max(p.least, to))), shut: false });
    apply(name);
    tell();
  }

  function shut(name, on) {
    save(panels[name].keep, { shut: on });
    apply(name);
    tell();
  }

  // putAway 收合。名單收起來之後，旁邊的線也不見了，鍵盤要移到展開的按鈕上
  function putAway(name) {
    shut(name, true);
    if (name === "list") document.querySelector(".rail button").focus();
  }

  const icons = { left: "M9 4v16M4 4h16v16H4zM15.5 9.5L13 12l2.5 2.5", right: "M9 4v16M4 4h16v16H4zM13 9.5l2.5 2.5-2.5 2.5" };
  function icon(name) {
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("class", "icon");
    svg.setAttribute("aria-hidden", "true");
    path.setAttribute("d", icons[name]);
    svg.append(path);
    return svg;
  }

  // tell 讓按鈕、線和螢幕報讀知道現在的樣子
  function tell() {
    for (const line of document.querySelectorAll(".split")) {
      const p = panels[line.dataset.of];
      line.setAttribute("aria-valuemin", p.least);
      line.setAttribute("aria-valuemax", p.most());
      line.setAttribute("aria-valuenow", isShut(line.dataset.of) ? 0 : Math.min(p.most(), width(line.dataset.of)));
    }
    const menu = document.querySelector(".fold-menu");
    if (menu) {
      const small = isShut("menu");
      const text = small ? t("展開選單", "Expand menu") : t("收合選單", "Collapse menu");
      menu.setAttribute("aria-expanded", String(!small));
      menu.querySelector(".name").textContent = text;
      menu.querySelector(".icon").replaceWith(icon(small ? "right" : "left"));
      for (const x of document.querySelectorAll(".menu > :is(a, button)")) { // 只剩圖示的時候，滑鼠移上去要看得到是什麼
        if (small) x.title = [...x.querySelectorAll(".name, .health > *")].map((part) => part.textContent.trim()).join(" ");
        else x.removeAttribute("title");
      }
    }
  }

  // line 是可以拖的線，放在它管的那一塊後面
  function line(name, pane) {
    const x = document.createElement("div");
    x.className = "split";
    x.dataset.of = name;
    x.tabIndex = 0;
    x.setAttribute("role", "separator");
    x.setAttribute("aria-orientation", "vertical");
    x.setAttribute("aria-controls", pane.id);
    x.setAttribute("aria-label", panels[name].name() + t("寬度", " width"));
    pane.after(x);

    let at = null; // 正在拖的話，滑鼠現在的位置離這一塊的左邊多遠
    let from = 0; // 拖之前多寬。拖到收起來的，下次展開是這個寬度
    const small = () => at < panels[name].least - 70;
    x.addEventListener("pointerdown", (event) => {
      if (event.button !== 0) return;
      event.preventDefault();
      from = width(name);
      x.focus({ preventScroll: true });
      x.setPointerCapture(event.pointerId);
      x.classList.add("dragging");
      root.classList.add("resizing");
    });
    x.addEventListener("pointermove", (event) => {
      if (!x.hasPointerCapture(event.pointerId)) return;
      at = event.clientX - pane.getBoundingClientRect().left;
      if (name === "menu" && small()) shut(name, true);
      else resize(name, at);
    });
    const end = () => {
      const moved = at;
      x.classList.remove("dragging");
      root.classList.remove("resizing");
      if (moved === null) return;
      if (small()) {
        save(panels[name].keep, { width: from });
        putAway(name);
      }
      // 拖到快沒有右邊了，就是只要名單
      else if (name === "list" && moved > panels.list.most() + 120) document.querySelector(".person .close")?.click();
      at = null;
    };
    x.addEventListener("pointerup", end);
    x.addEventListener("pointercancel", end);
    x.addEventListener("dblclick", () => resize(name, panels[name].usual));
    x.addEventListener("keydown", (event) => {
      const now = Math.min(width(name), panels[name].most());
      const to = { ArrowLeft: now - step, ArrowRight: now + step, Home: panels[name].least, End: panels[name].most() }[event.key];
      if (event.key === "Enter") {
        if (isShut(name)) shut(name, false);
        else putAway(name);
      }
      else if (to !== undefined) resize(name, to);
      else return;
      event.preventDefault();
    });
  }

  function button(className, label, picture, press) {
    const b = document.createElement("button");
    b.type = "button";
    b.className = className;
    b.title = label;
    b.setAttribute("aria-label", label);
    b.append(icon(picture));
    b.addEventListener("click", press);
    return b;
  }

  // lay 放上線和按鈕。tree.js 和 tabs.js 換掉名單或右邊之後會再叫一次，已經有的不會再放
  function lay() {
    const menu = document.querySelector(".menu");
    if (menu && !document.querySelector(".fold-menu")) {
      line("menu", menu);
      const fold = document.createElement("button");
      const name = document.createElement("span");
      fold.type = "button";
      fold.className = "fold-menu";
      name.className = "name";
      fold.setAttribute("aria-controls", menu.id);
      fold.append(icon("left"), name);
      fold.addEventListener("click", () => shut("menu", !isShut("menu")));
      menu.append(fold);
    }
    const list = document.querySelector(".people.one > .list");
    if (list && !list.matches(":has(+ .split)")) {
      line("list", list);
      const rail = document.createElement("div");
      rail.className = "rail";
      const show = button("button icon-only", t("展開名單", "Expand list"), "right", () => {
        shut("list", false);
        hide.focus();
      });
      show.setAttribute("aria-expanded", "false");
      show.setAttribute("aria-controls", list.id);
      const hide = button("button icon-only fold-list", t("收合名單", "Collapse list"), "left", () => {
        shut("list", true);
        show.focus();
      });
      hide.setAttribute("aria-expanded", "true");
      hide.setAttribute("aria-controls", list.id);
      rail.append(show);
      list.before(rail);
      list.querySelector(".find, .tree-find")?.append(hide);
    }
    for (const x of document.querySelectorAll("details[data-keep]:not([data-laid])")) {
      x.dataset.laid = "";
      if (saved.blocks?.[x.dataset.keep] === false) x.open = false;
      x.addEventListener("toggle", () => save("blocks", { [x.dataset.keep]: x.open }));
    }
    tell();
  }

  addEventListener("DOMContentLoaded", lay);
  addEventListener("resize", tell);
  return lay;
})();
