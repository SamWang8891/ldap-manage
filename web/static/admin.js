// 管理網站的小幫手：複製、邊打字邊找、邊填邊看會做什麼、找欄位。沒有 JavaScript 的時候，這些都有別的走法。
"use strict";

// wake 讓這一塊動起來。打開的時候是整頁，換 tab 之後是換上來的那一塊
function wake(root) {
  for (const box of root.querySelectorAll("[data-script]")) box.hidden = false;
  for (const button of root.querySelectorAll("[data-copy]")) copies(button);
  for (const label of root.querySelectorAll(".show")) shows(label);
  for (const button of root.querySelectorAll("[data-print]")) {
    button.hidden = false;
    button.addEventListener("click", () => print());
  }
  const services = root.querySelector("form#services");
  if (services) unsaved(services);
  const entry = root.querySelector("#fields");
  if (entry) editor(entry);
  reach();
}

wake(document);
if (document.querySelector(".tabs")) {
  liveTabs({
    parts: ["#main"],
    keep: true,
    wake: (main) => {
      wake(main);
      layPanels(); // 收合起來的那幾塊
    },
  });
}

// 複製

function copies(button) {
  button.hidden = false;
  button.addEventListener("click", async () => {
    const from = document.getElementById(button.dataset.copy);
    const text = from.value ?? from.textContent;
    const said = status(button.closest(".actions"));
    try {
      await navigator.clipboard.writeText(text);
      said.textContent = t("已複製", "Copied");
    } catch {
      pick(from, text);
      said.textContent = t("瀏覽器不允許複製，文字已選取，請手動複製", "The browser blocked copying. The text is selected, copy it yourself");
    }
  });
}

// status 是這一排按鈕後面的那一句話，還沒有就加一個
function status(actions) {
  let said = actions.querySelector("[role=status]");
  if (!said) {
    said = document.createElement("span");
    said.className = "small";
    said.setAttribute("role", "status");
    actions.append(said);
  }
  return said;
}

// pick 把要複製的字選起來。只有連結的那一份看不到，就選整段話裡面的那一段
function pick(from, text) {
  const area = from.type === "hidden" ? document.getElementById("message") : from;
  area.closest("details")?.setAttribute("open", "");
  if (area.setSelectionRange) {
    area.focus();
    area.setSelectionRange(area.value.indexOf(text), area.value.indexOf(text) + text.length);
    return;
  }
  getSelection().selectAllChildren(area);
}

// 送出去之後說一聲。網路慢的時候，畫面都沒有動的話，他會一直按

document.addEventListener("submit", (event) => {
  const form = event.target;
  const button = event.submitter;
  if (event.defaultPrevented || form.method !== "post" || !button || form.matches(".topbar form")) return;
  if (form.dataset.sent) {
    event.preventDefault();
    return;
  }
  form.dataset.sent = "yes";
  const text = button.textContent;
  const said = status(button.closest(".actions") ?? form);
  const before = said.textContent;
  button.textContent = t("處理中…", "Working…");
  said.textContent = t("已送出，請稍候", "Sent, please wait");
  const back = () => {
    clearTimeout(timer);
    removeEventListener("pageshow", back);
    delete form.dataset.sent;
    button.textContent = text;
    said.textContent = before;
  };
  const timer = setTimeout(back, 10_000);
  addEventListener("pageshow", back); // 按上一頁回來
});

// 選單在手機上是可以左右滑的一行，現在這一頁要看得到。不用 scrollIntoView：Chrome 會改成從那裡開始按 Tab，跳到內容就按不到了

const here = document.querySelector(".menu [aria-current]");
if (here) {
  const menu = here.closest("nav");
  const [at, box] = [here.getBoundingClientRect(), menu.getBoundingClientRect()];
  menu.scrollLeft += at.left + at.width / 2 - box.left - box.width / 2;
}

// 表格比畫面寬的時候才讓鍵盤停在上面捲。放得下還停的話，只是多按一次 Tab

function reach() {
  for (const table of document.querySelectorAll(".table-scroll")) {
    const wide = table.scrollWidth > table.clientWidth + 1;
    for (const [name, value] of [["tabindex", "0"], ["role", "region"], ["aria-label", t("表格，可左右捲動", "Table, scrolls sideways")]]) {
      if (wide) table.setAttribute(name, value);
      else table.removeAttribute(name);
    }
  }
}
addEventListener("resize", reach);

// 名單的每一列，按哪裡都是打開那一筆。字可以選起來複製，所以選了字就不算按

for (const row of document.querySelectorAll(".rows tbody tr")) {
  row.addEventListener("click", (event) => {
    if (event.target.closest("a, button, input, label") || String(getSelection())) return;
    const link = row.querySelector(".main a");
    link?.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true, ctrlKey: event.ctrlKey, metaKey: event.metaKey, shiftKey: event.shiftKey }));
  });
}

// 在名單裡找

const find = document.getElementById("find");
if (find) search(find.closest(".list"));

// 要和 internal/desk/board.go 的 Match 一樣：全形半形、大小寫都算一樣，空格隔開的每一段都要有。
// 打的字裡有 @ 才比對 email 的網域，不然網域裡的字每個人都符合。
function matches(all, typed) {
  const short = all.includes("@") ? all.slice(0, all.lastIndexOf("@")) : all;
  const parts = typed.normalize("NFKC").toLowerCase().split(/\s+/).filter(Boolean);
  return parts.every((part) => (part.includes("@") ? all : short).includes(part));
}

function search(list) {
  const found = document.getElementById("found");
  const people = document.querySelector(".people");
  const left = () => [...list.querySelectorAll(".item:not([hidden]) .main a")];
  let timer;

  const keep = (href) => {
    const url = new URL(href);
    if (find.value.trim()) url.searchParams.set("q", find.value.trim());
    else url.searchParams.delete("q");
    return url.href;
  };

  // stay 讓連結留在右邊現在的這個 tab。名單是打開頁面的時候寫好的，之後可能換過
  const stay = (href) => {
    const url = new URL(href), tab = new URL(location.href).searchParams.get("tab");
    if (location.pathname !== url.pathname && !location.pathname.startsWith(url.pathname + "/")) return href;
    url.pathname = location.pathname;
    if (tab) url.searchParams.set("tab", tab);
    else url.searchParams.delete("tab");
    return url.href;
  };

  // 打完才說，不然螢幕報讀每一個字都要念一次
  const say = (wait) => {
    clearTimeout(timer);
    timer = setTimeout(() => {
      const typed = find.value.trim();
      const n = left().length;
      found.textContent = !typed ? "" : n ? t(`${n} 筆符合`, `${n} found`) : found.dataset.before + typed + found.dataset.after;
    }, wait);
  };

  document.getElementById("go").hidden = true;
  // 用滑鼠的人，打開就可以打字。手機不要，鍵盤會蓋住名單
  if (!people.classList.contains("one") && matchMedia("(hover: hover) and (pointer: fine)").matches) find.focus({ preventScroll: true });

  find.addEventListener("input", () => {
    const typed = find.value.trim();
    for (const part of list.querySelectorAll("[data-part]")) {
      const items = [...part.querySelectorAll(".item")];
      for (const item of items) item.hidden = !matches(item.dataset.find, typed);
      const n = items.filter((item) => !item.hidden).length;
      part.hidden = !n;
      part.querySelector("[data-count]").textContent = n;
    }
    say(500);
    history.replaceState(null, "", keep(location.href)); // 重新整理的時候還在
  });

  // 只剩一筆，按 Enter 就打開。還有好幾個的話先不要打開，不然會開到同名的另一個
  find.form.addEventListener("submit", (event) => {
    event.preventDefault();
    if (!find.value.trim()) {
      location.href = keep(location.href);
      return;
    }
    const [first, ...more] = left();
    if (first && !more.length) location.href = keep(first.href);
    else if (first) first.focus();
    say(0);
  });

  // 換一個人看、做一件事，找的字都還在
  people.addEventListener("click", (event) => {
    const link = event.target.closest("a");
    if (!link || link.pathname.split("/")[1] !== location.pathname.split("/")[1] || link.pathname.endsWith("/new") || link.hasAttribute("download")) return;
    link.href = keep(link.href);
    if (list.contains(link) && !link.closest("tbody")) link.href = stay(link.href); // 排序、篩選，右邊不要跳走
  });
  people.addEventListener("submit", (event) => {
    if (event.target.method === "post") event.target.action = keep(event.target.action);
  });
}

// 名單很長的時候，現在看的那一列要在畫面上
const chosen = document.querySelector("#list [data-now]");
if (chosen) {
  const list = chosen.closest("#list"), at = chosen.getBoundingClientRect(), box = list.getBoundingClientRect();
  if (at.bottom > box.bottom) list.scrollTop += at.top - box.top - box.height / 2;
}

// 登入的時間軸：滑鼠移到哪一格，就說那一格是什麼時候、從哪裡、結果怎樣。內容是那一格的 <title>。
// 一格只有 5px，又常常擠在一起，所以找離滑鼠最近的那一格，不用剛好指到。都掛在 document 上，換 tab 之後還是有用

const tip = document.createElement("div");
tip.className = "tip";
tip.hidden = true;
tip.setAttribute("aria-hidden", "true"); // 圖本身有整段的文字，下面的「最近登入」也有每一筆
document.body.append(tip);
let marked = null; // 現在說的是哪一格

function unmark() {
  marked?.classList.remove("on");
  marked = null;
  tip.hidden = true;
}

// markAt 是滑鼠下面的那一格，或鎖定的那一段
function markAt(event) {
  const row = event.target.closest?.(".marks");
  if (!row) return null;
  const at = event.clientX - row.getBoundingClientRect().left;
  let best = null, near = event.pointerType === "touch" ? 16 : 9; // 手指沒有滑鼠準
  for (const mark of row.querySelectorAll(".fail, .ok")) {
    const away = Math.abs(mark.x.baseVal.value - at);
    if (away <= near) [best, near] = [mark, away];
  }
  return best ?? event.target.closest(".locked");
}

function explain(mark) {
  const title = mark.querySelector("title");
  if (title) { // 拿掉，不然過一下瀏覽器自己的小字也會跑出來
    mark.dataset.tip = title.textContent;
    mark.classList.toggle("bad", title.classList.contains("bad"));
    title.remove();
  }
  const [head, ...facts] = mark.dataset.tip.split("\n");
  const strong = document.createElement("strong");
  strong.textContent = head;
  strong.classList.toggle("bad", mark.classList.contains("bad"));
  const list = document.createElement("dl");
  for (const line of facts) {
    const colon = t("：", ": "), cut = line.indexOf(colon);
    for (const [tag, words] of [["dt", line.slice(0, cut)], ["dd", line.slice(cut + colon.length)]]) {
      const part = document.createElement(tag);
      part.textContent = words;
      list.append(part);
    }
  }
  tip.replaceChildren(strong, list);
}

function point(event) {
  const mark = markAt(event);
  if (mark === marked) return;
  unmark();
  if (!mark) return;
  marked = mark;
  mark.classList.add("on");
  explain(mark);
  tip.hidden = false;
  // 放在那一格的正上方，放不下就放下面，左右不超出畫面
  const at = mark.getBoundingClientRect(), row = mark.closest(".marks").getBoundingClientRect(), box = tip.getBoundingClientRect();
  const middle = mark.matches(".locked") ? event.clientX : at.left + at.width / 2;
  const above = row.top - box.height - 6;
  tip.style.left = Math.max(8, Math.min(middle - box.width / 2, document.documentElement.clientWidth - box.width - 8)) + "px";
  tip.style.top = (above >= 8 ? above : row.bottom + 6) + "px";
}

document.addEventListener("pointermove", point);
document.addEventListener("pointerdown", point); // 手指點一下只有這個。點別的地方就收起來
document.documentElement.addEventListener("pointerleave", (event) => {
  if (event.pointerType === "mouse") unmark();
});
document.addEventListener("scroll", unmark, true);
document.addEventListener("click", (event) => { // 用鍵盤換 tab 的時候滑鼠沒有動
  if (!event.target.closest?.(".marks")) unmark();
});
addEventListener("popstate", unmark);
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape") unmark();
});

// 一個人的服務：選了角色就幫他勾好，還沒按「更新服務」就要看得出來

// ticks 是換了角色之後要勾哪些：舊角色有、新角色沒有的拿掉，另外加的不動。和 internal/admin/role.go 的 takeRole 一樣。
function ticks(now, old, role) {
  return [...new Set([...now.filter((x) => !old.includes(x) || role.includes(x)), ...role])];
}

function unsaved(form) {
  const boxes = [...form.querySelectorAll('[name="now"]:not(:disabled)')];
  const roles = [...form.querySelectorAll('[name="role"]')];
  const had = form.elements.had_role;
  const button = form.querySelector(".actions button");
  const said = form.querySelector("#unsaved");
  const codes = (name) => roles.find((x) => x.value === name)?.dataset.services?.split(" ") ?? [];
  const names = (list) => list.map((box) => box.closest("label").querySelector("span").firstChild.textContent.trim()).join(t("、", ", "));
  let sent = false;

  const look = () => {
    const add = boxes.filter((box) => box.checked && !box.defaultChecked);
    const remove = boxes.filter((box) => !box.checked && box.defaultChecked);
    const parts = [];
    if (add.length) parts.push(t("新增 ", "Add ") + names(add));
    if (remove.length) parts.push(t("移除 ", "Remove ") + names(remove));
    said.textContent = parts.length ? t("未儲存：", "Unsaved: ") + parts.join(t("；", "; ")) : "";
    button.classList.toggle("primary", parts.length > 0);
    button.classList.toggle("outline", !parts.length);
    return parts.length > 0;
  };

  form.addEventListener("change", (event) => {
    const role = event.target;
    if (role.name === "role" && role.value) {
      const want = ticks(boxes.filter((box) => box.checked).map((box) => box.value), codes(had.value), codes(role.value));
      for (const box of boxes) box.checked = want.includes(box.value);
      had.value = role.value; // 已經勾好了，送出去之後不用再換一次
    }
    look();
  });
  form.addEventListener("submit", () => { sent = true; });
  addEventListener("pageshow", () => {
    sent = false;
    if (boxes.some((box) => box.checked !== box.defaultChecked)) look();
  });
  addEventListener("beforeunload", (event) => {
    if (!sent && boxes.some((box) => box.checked !== box.defaultChecked)) event.preventDefault();
  });
}

// 新增使用者：把表單送出去，拿回來的頁面裡就有「按下去會」那一塊，或是哪一格填錯了。
// 旁邊的按鈕建的是那一塊寫的那個人，所以表單一改，在拿到新的之前都不能按。

const form = document.getElementById("new");
if (form) preview(form);

// lacking 是還差哪幾格。很多人會把整個姓名貼在「姓」。
function lacking(sn, given, uid) {
  if (/^\p{Script=Han}{3,}$/u.test(sn) && !given) return t("姓和名請分開填寫", "Enter first and last name separately");
  const empty = [[t("姓", "Last name"), sn], [t("名", "First name"), given], [t("帳號", "Username"), uid]].filter(([, value]) => !value).map(([name]) => name);
  return empty.length ? t("未填：", "Missing: ") + empty.join(t("、", ", ")) : "";
}

function preview(form) {
  const plan = document.getElementById("plan");
  const look = document.getElementById("look");
  const said = document.getElementById("say");
  const begin = [...plan.childNodes];
  const wait = document.getElementById("wait");
  const uidField = document.getElementById("uid-field");
  const lost = t("無法連線到 ldapdesk，請稍後再按表單下方的按鈕，內容會保留", "Can't reach ldapdesk. Try the button below the form again later, your input is kept");
  const typed = (name) => form.elements[name].value.trim();
  const lack = () => lacking(typed("sn"), typed("given_name"), typed("uid"));
  let timer, speaking;
  let turn = 0;

  extras();
  form.addEventListener("input", () => {
    turn++;
    plan.classList.add("old");
    for (const button of plan.querySelectorAll("button")) button.disabled = true;
    extras();
    if (lack() || plan.contains(wait)) waiting(lack() || t("檢查中…", "Checking…"));
    clearTimeout(speaking);
    clearTimeout(timer);
    timer = setTimeout(ask, 300);
  });
  document.getElementById("after-side").hidden = false;
  look.hidden = true;
  if (typed("uid")) ask();

  // waiting 換回還不能按的樣子
  function waiting(text) {
    plan.classList.remove("old");
    wait.textContent = text;
    if (!plan.contains(wait)) plan.replaceChildren(...begin);
  }

  // speak 是念給螢幕報讀聽的。停下來一秒才念，而且結果不一樣才念，不然會一直蓋過他打的字
  function speak(text) {
    clearTimeout(speaking);
    speaking = setTimeout(() => {
      if (said.textContent !== text) said.textContent = text;
    }, 1000);
  }

  // 角色裡已經有的服務，不用在「另外加」再列一次
  function extras() {
    const role = form.querySelector('[name="role"]:checked'); // 「不用角色」沒有 data-services
    const given = role?.dataset.services?.split(" ") ?? [];
    const boxes = [...document.querySelectorAll("#extra .check")];
    for (const box of boxes) box.hidden = given.includes(box.querySelector("input").value);
    document.getElementById("extra").closest("fieldset").hidden = boxes.every((box) => box.hidden);
  }

  async function ask() {
    const mine = turn;
    let answer, page;
    try {
      answer = await fetch(form.action, { method: "POST", body: new URLSearchParams(new FormData(form)) });
      page = new DOMParser().parseFromString(await answer.text(), "text/html");
    } catch {
      if (mine === turn) stuck(lost);
      return;
    }
    if (mine !== turn) return; // 等的時候又改了，這一份已經舊了
    plan.classList.remove("old");
    const next = page.getElementById("plan");
    if (answer.status === 401) {
      stuck(t("登入已過期，請在新分頁登入後再按表單下方的按鈕，內容會保留", "Session expired. Sign in from a new tab, then use the button below the form. Your input is kept"), "/login");
    } else if (page.getElementById("new")) {
      const wrong = page.querySelector("#main [role=alert]");
      waiting(lack() || wrong?.textContent || t("請修正標示的欄位", "Fix the highlighted field"));
      look.hidden = true;
      notes(page);
      speak(document.querySelector("#new .error")?.textContent || wait.textContent);
    } else if (answer.ok && next) {
      next.querySelector(".back").remove(); // 「回去改」：表單就在旁邊
      plan.replaceChildren(...next.children);
      look.hidden = true;
      notes(null);
      speak(t(`${typed("uid")} 可以使用`, `${typed("uid")} is available`));
    } else { // 出錯的頁面是一個標題和一句話。都沒有的話不是我們的網頁，是前面的 reverse proxy 說連不到
      stuck([...page.querySelectorAll("#main h1, #main p")].map((x) => x.textContent).join(t("。", ". ")) || lost);
    }
  }

  function stuck(text, link) {
    plan.classList.remove("old");
    const p = document.createElement("p");
    p.className = "error";
    p.textContent = text;
    if (link) {
      const a = document.createElement("a");
      Object.assign(a, { href: link, target: "_blank", textContent: t("登入", "Sign in") });
      p.append(" ", a);
    }
    plan.replaceChildren(begin.find((x) => x.nodeName === "H2"), p);
    look.hidden = false;
    speak(text);
  }

  // notes 換掉每一格下面的字。page 是退回來的表單，都填對了是 null
  function notes(page) {
    for (const name of ["sn", "given_name", "uid"]) {
      const input = form.elements[name];
      const said = page?.getElementById(name + "-note");
      const wrong = Boolean(input.value.trim() && said?.classList.contains("error")); // 還沒填到的先不要念他
      let text = wrong ? said.textContent : "";
      if (name === "uid" && !wrong) {
        text = page ? (input.value.trim() ? said.textContent : uidField.dataset.hint) : uidField.dataset.ok;
      }
      let note = document.getElementById(name + "-note");
      if (!note) {
        note = document.createElement("span");
        note.id = name + "-note";
        input.after(note);
        input.setAttribute("aria-describedby", note.id);
      }
      note.className = wrong ? "error" : "hint";
      note.textContent = text;
      if (wrong) input.setAttribute("aria-invalid", "true");
      else input.removeAttribute("aria-invalid");
    }
  }
}

// 屬性：找欄位、數改了幾個、多加一格、整天或整個小時一起勾。只送有改的，沒改的不用送

function editor(form) {
  const look = document.getElementById("find-field");
  const button = document.getElementById("look-first");
  const folds = [...form.querySelectorAll(".fold")];
  const cells = [...form.querySelectorAll(".cell")];
  const start = new Map(folds.map((fold) => [fold, fold.open]));

  const boxes = (cell) => [...cell.querySelectorAll("input:not([type=hidden]), select, textarea")];
  const value = (box) => (box.type === "checkbox" ? box.checked : box.value.trim());
  const first = (box) => {
    if (box.type === "checkbox") return box.defaultChecked;
    if (box.tagName !== "SELECT") return box.defaultValue.trim();
    return ([...box.options].find((x) => x.defaultSelected) ?? box.options[0])?.value ?? "";
  };
  const changed = (cell) => "changed" in cell.dataset || boxes(cell).some((box) => value(box) !== first(box));

  function count() {
    const n = cells.filter(changed).length;
    button.textContent = t("預覽", "Review") + (n ? ` (${n})` : "");
  }
  form.addEventListener("input", count);
  addEventListener("pageshow", count); // 按上一頁回來的時候，瀏覽器會把打過的字放回去
  count();

  form.addEventListener("submit", () => {
    for (const cell of cells.filter((x) => !changed(x))) {
      for (const box of cell.querySelectorAll("input, select, textarea")) box.disabled = true;
    }
    // 送出之後馬上打開，按上一頁回來才能繼續改
    setTimeout(() => {
      for (const box of form.querySelectorAll(":disabled")) box.disabled = false;
    });
  });

  document.getElementById("field-look").hidden = false;
  look.addEventListener("input", () => {
    const parts = look.value.normalize("NFKC").toLowerCase().split(/\s+/).filter(Boolean);
    let any = false;
    for (const fold of folds) {
      let some = false;
      for (const cell of fold.querySelectorAll(".cell")) {
        cell.hidden = !parts.every((part) => cell.dataset.find.includes(part));
        some ||= !cell.hidden;
      }
      fold.hidden = !some;
      fold.open = parts.length ? some : start.get(fold) || [...fold.querySelectorAll(".cell")].some(changed);
      any ||= some;
    }
    document.getElementById("no-field").textContent = any ? "" : t("沒有符合的屬性，可能在下方「可新增的 object class」", "No match. It may be under Available object classes below");
  });

  // 可以有好幾個值的，每一欄後面都有一格空的。有 JavaScript 就收起來，要加的時候再按
  for (const cell of form.querySelectorAll("[data-many]")) {
    const rows = cell.querySelectorAll("input:not([type=hidden], [type=checkbox]), textarea");
    const spare = rows[rows.length - 1];
    if (!spare || (rows.length === 1 && !cell.querySelector("[type=checkbox]"))) continue;
    const more = document.createElement("button");
    Object.assign(more, { type: "button", className: "button link", textContent: t("新增一個值", "Add value") });
    spare.after(more);
    spare.remove();
    more.addEventListener("click", () => {
      const next = spare.cloneNode();
      if (form.contains(document.getElementById(next.id))) next.removeAttribute("id");
      next.setAttribute("aria-label", t(`${cell.dataset.many}，新增的值`, `${cell.dataset.many}, new value`));
      more.before(next);
      next.focus();
    });
  }

  for (const table of form.querySelectorAll(".hours")) {
    const all = (list) => {
      const on = !list.every((box) => box.checked);
      for (const box of list) box.checked = on;
      count();
    };
    const rows = [...table.tBodies[0].rows].map((row) => [...row.querySelectorAll("input")]);
    const press = (th, list, what) => {
      const b = document.createElement("button");
      b.type = "button";
      b.textContent = th.textContent;
      b.setAttribute("aria-label", t(`${what}全選或全部取消`, `Toggle all, ${what}`));
      b.addEventListener("click", () => all(list));
      th.replaceChildren(b);
    };
    [...table.tBodies[0].rows].forEach((row, i) => press(row.cells[0], rows[i], row.cells[0].textContent));
    [...table.tHead.querySelectorAll("th")].forEach((th, i) => press(th, rows.map((row) => row[i]), th.textContent));
  }
}

// 顯示密碼。送出之前要變回去，不然瀏覽器會把它當成一般的字記下來

function shows(label) {
  const form = label.closest("form");
  const box = label.querySelector("input");
  const inputs = form.querySelectorAll('input[type="password"]');
  const show = (on) => {
    box.checked = on;
    for (const input of inputs) input.type = on ? "text" : "password";
  };
  label.hidden = false;
  box.addEventListener("change", () => show(box.checked));
  form.addEventListener("submit", () => show(false));
}

// 表格：勾一次就是這一頁全部，下面寫勾了幾個

const picked = document.getElementById("picked");
if (picked) {
  const boxes = [...picked.querySelectorAll("[name=pick]")];
  const all = picked.querySelector("[data-all]");
  const whom = picked.querySelector("[name=whom][value=picked]");
  const tell = () => {
    const n = boxes.filter((x) => x.checked).length;
    all.firstElementChild.checked = n > 0 && n === boxes.length;
    all.firstElementChild.indeterminate = n > 0 && n < boxes.length;
    const many = document.getElementById("how-many");
    if (many) many.textContent = n ? ` (${n})` : "";
  };
  all.hidden = !boxes.length;
  picked.addEventListener("change", (event) => {
    if (event.target === all.firstElementChild) for (const x of boxes) x.checked = all.firstElementChild.checked;
    else if (event.target.name !== "pick") return;
    if (whom) whom.checked = true;
    tell();
  });
  addEventListener("pageshow", tell);
  tell();
}
