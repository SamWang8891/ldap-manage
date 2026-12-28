// 自助頁的 JavaScript：打開設密碼的連結、送出之前先檢查新密碼、按兩下只送一次、太久沒動就登出。
// 除了打開連結，沒有它每一頁也都能用。
"use strict";

// 這一頁是送出表單的回答。網址換成一般的，按上一頁或重新整理才不會問要不要再送一次。
if (document.body.dataset.here) history.replaceState(null, "", document.body.dataset.here);

// 從瀏覽器的記憶裡回來的是舊的，例如已經刪掉的 key 還在。重新讀一次。
addEventListener("pageshow", (event) => {
  if (event.persisted) location.reload();
});

// tokenOf 是網址 # 後面的連結內容。從聊天室複製的，後面常多一個句號、空白或別的字，中間也可能斷行，都不要。
function tokenOf(hash) {
  let text = hash.slice(1);
  try {
    text = decodeURIComponent(text);
  } catch {} // 有單獨的 %，就用原本的
  return text.replace(/[\s\p{Cf}]/gu, "").match(/^[\w-]*/)[0];
}

// 連結的內容在網址的 # 後面，瀏覽器不會送給 server，前面的 proxy 才不會記下來。所以要在這裡讀出來，用 POST 送。
function openLink() {
  const token = tokenOf(location.hash);
  if (!token || document.getElementById(token)) return; // 是頁面裡的位置，例如「跳到內容」，不是連結
  if (location.pathname !== "/start" && token.length < 100) return; // 網址少了 /start 的連結也打得開
  history.replaceState(null, "", location.pathname); // 先清掉，不要留在網址和瀏覽紀錄裡
  const opening = document.getElementById("opening");
  if (opening) {
    opening.hidden = false;
    document.getElementById("no-link").hidden = true;
  }
  const form = document.createElement("form");
  const input = document.createElement("input");
  form.method = "post";
  form.action = "/start";
  input.type = "hidden";
  input.name = "token";
  input.value = token;
  form.append(input);
  document.body.append(form);
  form.submit();
}

openLink();
addEventListener("hashchange", openLink); // 在同一個分頁再貼一個連結，瀏覽器不會重新載入

// badPassword 說新密碼哪裡不對，可以用就是空的。規則是 server 給的，要和 internal/password 的 Check 說的一樣，有測試會比。
function badPassword(rules, typed) {
  const all = [...typed];
  if (/^\p{White_Space}|\p{White_Space}$/u.test(typed)) return "密碼的開頭和結尾不能有空白";
  if (/[^\p{L}\p{M}\p{N}\p{P}\p{S} ]|[\u{10000}-\u{10FFFF}]|\p{Default_Ignorable_Code_Point}/u.test(typed)) {
    return "密碼裡有不能用的字，例如表情符號、全形空白，或是看不見的字元";
  }
  if (all.length < rules.Min) return `密碼太短，至少要 ${rules.Min} 個字`;
  if (all.length > rules.Max) return `密碼太長，最多 ${rules.Max} 個字`;
  const need = rules.Need.filter((kind) => !all.some((c) => kind.Chars.includes(c))).map((kind) => kind.Name);
  if (need.length) return "密碼裡還要有" + (need.length > 1 ? need.slice(0, -1).join("、") + "和" : "") + need.at(-1);
  const plain = typed.normalize("NFKC").toLowerCase();
  const word = rules.Not.find((word) => plain.includes(word.Plain));
  return word ? "密碼裡不能有" + word.Name : "";
}

// complain 把哪裡不對寫在那一格下面，和 server 寫的在同一個地方。text 是空的就拿掉。
function complain(input, text) {
  const id = input.id + "-error";
  let error = document.getElementById(id);
  if (!error) {
    if (!text) return;
    error = document.createElement("span");
    error.id = id;
    error.className = "error";
    input.after(error);
  }
  error.textContent = text;
  error.hidden = !text;
  input.setAttribute("aria-invalid", String(text !== ""));
  const hint = document.getElementById(input.id + "-hint");
  input.setAttribute("aria-describedby", [text && id, hint && hint.id].filter(Boolean).join(" "));
}

// 新密碼在送出之前先檢查。讓 server 退回來的話，密碼不能放回頁面，每一格都要重打。
for (const form of document.querySelectorAll("form[data-rules]")) {
  const rules = JSON.parse(form.dataset.rules);
  const old = form.elements.namedItem("old");
  const fresh = form.elements.namedItem("new");
  const again = form.elements.namedItem("again");
  const state = document.createElement("span");
  state.className = "hint";
  state.setAttribute("role", "status");
  fresh.parentElement.append(state);
  if (old) old.addEventListener("input", () => complain(old, ""));
  again.addEventListener("input", () => complain(again, ""));
  fresh.addEventListener("input", () => {
    complain(fresh, "");
    state.textContent = fresh.value && (badPassword(rules, fresh.value) || "這個密碼可以用");
  });
  form.addEventListener("submit", (event) => {
    const refuse = (input, text) => {
      event.preventDefault();
      state.textContent = "";
      complain(input, text);
      input.focus();
    };
    const bad = badPassword(rules, fresh.value);
    if (bad) refuse(fresh, bad);
    else if (old && old.value === fresh.value) refuse(fresh, "新密碼和目前的一樣，換一個");
    else if (fresh.value !== again.value) refuse(again, "兩次打的不一樣");
  });
}

// 顯示密碼。送出之前要變回去，不然瀏覽器會把它當成一般的字記下來。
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
  form.addEventListener("submit", (event) => {
    if (!event.defaultPrevented) show(false);
  });
}

// 打整個 email 的人，@ 後面就知道是哪個組織，還沒選的話幫他選好。
const uid = document.getElementById("uid");
if (uid) {
  uid.addEventListener("change", () => {
    const domain = uid.value.trim().toLowerCase().split("@")[1];
    if (!domain || document.querySelector('[name="org"]:checked')) return;
    for (const org of document.querySelectorAll("[data-mail]")) {
      if (org.dataset.mail === domain) org.checked = true;
    }
  });
}

// 送出去之後又按一下，瀏覽器會丟掉第一次的回答，看不到做好了。過了十秒可以再按，網路斷掉的人才能重來。
const sending = document.getElementById("sending");
for (const button of document.querySelectorAll('form[method="post"]:not(.theme) button')) {
  const form = button.form;
  const text = button.textContent;
  let sent = false;
  form.addEventListener("submit", (event) => {
    if (event.defaultPrevented) return;
    if (sent) {
      event.preventDefault();
      return;
    }
    sent = true;
    button.textContent = "處理中…";
    sending.textContent = "已經送出了，請等一下";
    setTimeout(() => {
      sent = false;
      button.textContent = text;
      sending.textContent = "";
    }, 10000);
  });
}

// 太久沒動就自己登出，打到一半的密碼不要留在沒有人的畫面上。電腦睡著的時候不會數，所以看的是時間，不是數了幾次。
const { left, over } = document.body.dataset;
if (left) {
  const end = Date.now() + Number(left) * 1000;
  const timer = setInterval(() => {
    if (Date.now() < end) return;
    clearInterval(timer);
    for (const form of document.forms) form.reset();
    location.replace(over);
  }, 1000);
}
