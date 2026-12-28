// 管理網頁的小幫手：複製、邊打字邊找人、邊填邊看會做什麼、找欄位。沒有 JavaScript 的時候，這些都有別的走法。
"use strict";

// 複製

for (const box of document.querySelectorAll("[data-script]")) box.hidden = false;

for (const button of document.querySelectorAll("[data-copy]")) {
  button.hidden = false;
  button.addEventListener("click", async () => {
    const from = document.getElementById(button.dataset.copy);
    const text = from.value ?? from.textContent;
    const said = status(button.closest(".actions"));
    try {
      await navigator.clipboard.writeText(text);
      said.textContent = `「${button.textContent}」好了`;
    } catch {
      pick(from, text);
      said.textContent = "瀏覽器不讓網頁複製，已經幫你選起來了，請自己按複製";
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
  button.textContent = "處理中…";
  said.textContent = "已經送出了，請等一下";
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

const here = document.querySelector(".topbar nav [aria-current]");
if (here) {
  const menu = here.closest("nav");
  const [at, box] = [here.getBoundingClientRect(), menu.getBoundingClientRect()];
  menu.scrollLeft += at.left + at.width / 2 - box.left - box.width / 2;
}

// 表格比畫面寬的時候才讓鍵盤停在上面捲。放得下還停的話，只是多按一次 Tab

const tables = document.querySelectorAll(".table-scroll");
function reach() {
  for (const table of tables) {
    const wide = table.scrollWidth > table.clientWidth + 1;
    for (const [name, value] of [["tabindex", "0"], ["role", "region"], ["aria-label", "表格，可以左右捲"]]) {
      if (wide) table.setAttribute(name, value);
      else table.removeAttribute(name);
    }
  }
}
if (tables.length) {
  reach();
  addEventListener("resize", reach);
}

// 群組頁：連到收起來的那一個，就打開它

function unfold() {
  const at = [...document.querySelectorAll(".group > details")].find((x) => ["#" + x.id, encodeURI("#" + x.id)].includes(location.hash));
  if (at) at.open = true;
}
if (document.querySelector(".group")) {
  unfold();
  addEventListener("hashchange", unfold);
}

// 名單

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
  const left = () => [...list.querySelectorAll(".item:not(.finding, [hidden])")];
  let timer;

  const keep = (href) => {
    const url = new URL(href);
    if (find.value.trim()) url.searchParams.set("q", find.value.trim());
    else url.searchParams.delete("q");
    return url.href;
  };

  // 打完才說，不然螢幕報讀每一個字都要念一次
  const say = (wait) => {
    clearTimeout(timer);
    timer = setTimeout(() => {
      const typed = find.value.trim();
      const n = left().length;
      found.textContent = !typed ? "" : n ? `找到 ${n} 個人` : `${found.dataset.before}「${typed}」${found.dataset.after}`;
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
      part.hidden = items.every((item) => item.hidden);
    }
    say(500);
    history.replaceState(null, "", keep(location.href)); // 重新整理的時候還在
  });

  // 只剩一個人，按 Enter 就打開他。還有好幾個的話先不要打開，不然會開到同名的另一個人
  find.form.addEventListener("submit", (event) => {
    if (!find.value.trim()) return;
    event.preventDefault();
    const [first, ...more] = left();
    if (first && !more.length) location.href = keep(first.href);
    else if (first) first.focus();
    say(0);
  });

  // 換一個人看、做一件事，找的字都還在
  people.addEventListener("click", (event) => {
    const link = event.target.closest("a");
    if (link?.pathname.startsWith("/people") && link.pathname !== "/people/new") link.href = keep(link.href);
  });
  people.addEventListener("submit", (event) => {
    if (event.target.method === "post") event.target.action = keep(event.target.action);
  });

  const now = list.querySelector(".item[aria-current]");
  if (now && now.offsetTop + now.offsetHeight > list.clientHeight) list.scrollTop = now.offsetTop - list.clientHeight / 2;
}

// 一個人的服務：選了角色就幫他勾好，還沒按「更新服務」就要看得出來

const services = document.querySelector("form#services");
if (services) unsaved(services);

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
  const names = (list) => list.map((box) => box.closest("label").querySelector("span").firstChild.textContent.trim()).join("、");
  let sent = false;

  const look = () => {
    const add = boxes.filter((box) => box.checked && !box.defaultChecked);
    const remove = boxes.filter((box) => !box.checked && box.defaultChecked);
    const parts = [];
    if (add.length) parts.push("加 " + names(add));
    if (remove.length) parts.push("拿掉 " + names(remove));
    said.textContent = parts.length ? "還沒更新：" + parts.join("；") : "";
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
  if (/^\p{Script=Han}{3,}$/u.test(sn) && !given) return "姓和名要分開填";
  const empty = [["姓", sn], ["名", given], ["帳號", uid]].filter(([, value]) => !value).map(([name]) => name);
  return empty.length ? "還差：" + empty.join("、") : "";
}

function preview(form) {
  const plan = document.getElementById("plan");
  const look = document.getElementById("look");
  const said = document.getElementById("say");
  const begin = [...plan.childNodes];
  const wait = document.getElementById("wait");
  const uidField = document.getElementById("uid-field");
  const lost = "連不到這個網站。等一下再按表單下面的按鈕，填好的都還在。";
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
    if (lack() || plan.contains(wait)) waiting(lack() || "正在看這樣可不可以建立…");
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
      stuck("登入過期了。先在新的分頁登入，再回來按表單下面的按鈕，填好的都還在。", "/login");
    } else if (page.getElementById("new")) {
      const wrong = page.querySelector("#main [role=alert]");
      waiting(lack() || wrong?.textContent || "看一下左邊標出來的那一格");
      look.hidden = true;
      notes(page);
      speak(document.querySelector("#new .error")?.textContent || wait.textContent);
    } else if (answer.ok && next) {
      next.querySelector(".back").remove(); // 「回去改」：表單就在旁邊
      plan.replaceChildren(...next.children);
      look.hidden = true;
      notes(null);
      speak(`${typed("uid")} 可以用，可以按「${plan.querySelector("button").textContent}」了`);
    } else { // 出錯的頁面是一個標題和一句話。都沒有的話不是我們的網頁，是前面的 reverse proxy 說連不到
      stuck([...page.querySelectorAll("#main h1, #main p")].map((x) => x.textContent).join("。") || lost);
    }
  }

  function stuck(text, link) {
    plan.classList.remove("old");
    const p = document.createElement("p");
    p.className = "error";
    p.textContent = text;
    if (link) {
      const a = document.createElement("a");
      Object.assign(a, { href: link, target: "_blank", textContent: "打開登入頁" });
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

// 全部欄位：找欄位、數改了幾個、多加一格、整天或整個小時一起勾。只送有改的，沒改的不用送

const entry = document.getElementById("fields");
if (entry) editor(entry);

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
    button.textContent = n ? `看看會改什麼 (${n})` : "看看會改什麼";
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
    document.getElementById("no-field").textContent = any ? "" : "沒有這個欄位。可能在下面「還沒有的欄位」裡，要先加上";
  });

  // 可以有好幾個值的，每一欄後面都有一格空的。有 JavaScript 就收起來，要加的時候再按
  for (const cell of form.querySelectorAll("[data-many]")) {
    const rows = cell.querySelectorAll("input:not([type=hidden], [type=checkbox]), textarea");
    const spare = rows[rows.length - 1];
    if (!spare || (rows.length === 1 && !cell.querySelector("[type=checkbox]"))) continue;
    const more = document.createElement("button");
    Object.assign(more, { type: "button", className: "button link", textContent: "再加一個" });
    spare.after(more);
    spare.remove();
    more.addEventListener("click", () => {
      const next = spare.cloneNode();
      if (form.contains(document.getElementById(next.id))) next.removeAttribute("id");
      next.setAttribute("aria-label", `${cell.dataset.many}，再加一個`);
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
      b.setAttribute("aria-label", `${what}全部勾或全部拿掉`);
      b.addEventListener("click", () => all(list));
      th.replaceChildren(b);
    };
    [...table.tBodies[0].rows].forEach((row, i) => press(row.cells[0], rows[i], row.cells[0].textContent));
    [...table.tHead.querySelectorAll("th")].forEach((th, i) => press(th, rows.map((row) => row[i]), `星期${th.textContent}`));
  }
}

// 顯示密碼。送出之前要變回去，不然瀏覽器會把它當成一般的字記下來

for (const label of document.querySelectorAll(".show")) {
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

// 列印

for (const button of document.querySelectorAll("[data-print]")) {
  button.hidden = false;
  button.addEventListener("click", () => print());
}
