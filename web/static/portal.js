// 自助網站的 JavaScript：打開密碼連結、邊打邊檢查新密碼、產生隨機密碼、按兩下只送一次、太久沒動就登出。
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
  if (/^\p{White_Space}|\p{White_Space}$/u.test(typed)) return t("密碼前後不能有空白", "Password can't start or end with a space");
  if (/[^\p{L}\p{M}\p{N}\p{P}\p{S} ]|[\u{10000}-\u{10FFFF}]|\p{Default_Ignorable_Code_Point}/u.test(typed)) {
    return t("密碼含有不支援的字元，例如表情符號、全形空白或隱藏字元", "Password has unsupported characters, such as emoji or hidden characters");
  }
  if (all.length < rules.Min) return t(`密碼至少需要 ${rules.Min} 個字元`, `Password must be at least ${rules.Min} characters`);
  if (all.length > rules.Max) return t(`密碼最多 ${rules.Max} 個字元`, `Password can be at most ${rules.Max} characters`);
  const need = rules.Need.filter((kind) => !all.some((c) => kind.Chars.includes(c))).map((kind) => kind.Name).join(t("、", ", "));
  if (need) return t(`密碼缺少：${need}`, `Password needs: ${need}`);
  const plain = typed.normalize("NFKC").toLowerCase();
  const word = rules.Not.find((word) => plain.includes(word.Plain));
  return word ? t(`密碼不能包含${word.Name}`, `Password can't contain ${word.Name}`) : "";
}

// lacking 是還沒符合的規則，用 ID 說是清單裡的哪幾條。
function lacking(rules, typed) {
  const all = [...typed], plain = typed.normalize("NFKC").toLowerCase();
  return [
    ...(all.length < rules.Min ? ["min"] : []),
    ...rules.Need.filter((kind) => !all.some((c) => kind.Chars.includes(c))).map((kind) => kind.ID),
    ...rules.Not.filter((word) => plain.includes(word.Plain)).map((word) => word.ID),
  ];
}

// randomPassword 產生一個符合規則的密碼。剛好 64 種字，一個字是 6 個隨機的位元，所以每種字的機會一樣。
// 沒有 0、O、1、l、I，照著打的時候才不會看錯。
function randomPassword(rules) {
  const kinds = ["ABCDEFGHJKLMNPQRSTUVWXYZ", "abcdefghijkmnopqrstuvwxyz", "23456789", "-_.+=!?"], chars = kinds.join("");
  let made = "";
  for (let i = 0; i < 1000; i++) { // 少了哪一種、剛好有不能用的字，就整個重抽
    made = Array.from(crypto.getRandomValues(new Uint8Array(Math.max(16, rules.Min))), (b) => chars[b & 63]).join("");
    if (!badPassword(rules, made) && kinds.every((kind) => [...made].some((c) => kind.includes(c)))) break;
  }
  return made;
}

// unlisted 是清單上看不出來的：前後有空白、是哪一個字不能用。清單看得出來的就是空的。
function unlisted(rules, typed) {
  const plain = typed.normalize("NFKC").toLowerCase();
  const word = rules.Not.find((word) => word.ID === "words" && plain.includes(word.Plain));
  if (word) return t(`密碼不能包含${word.Name}`, `Password can't contain ${word.Name}`);
  const missing = lacking(rules, typed);
  return missing.some((id) => id === "min" || rules.Need.some((kind) => kind.ID === id)) ? "" : badPassword(rules, typed);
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
function checks(form) {
  const rules = JSON.parse(form.dataset.rules);
  const old = form.elements.namedItem("old");
  const fresh = form.elements.namedItem("new");
  const again = form.elements.namedItem("again");
  const list = form.querySelectorAll("[data-rule]");
  const made = form.querySelector(".made");
  const [secret, copy] = made.children;
  const state = document.createElement("span");
  state.setAttribute("role", "status");
  fresh.parentElement.append(state);
  const say = (text, seen) => {
    state.className = seen ? "hint" : "visually-hidden";
    state.textContent = text;
  };

  // 清單上每一條符不符合。還沒打、還不能比的，先不說
  const check = () => {
    const typed = fresh.value, missing = lacking(rules, typed);
    for (const rule of list) {
      const id = rule.dataset.rule;
      const yes = id === "old" ? old.value !== typed : !missing.includes(id);
      const known = typed && (id !== "old" || old.value);
      rule.className = known ? (yes ? "yes" : "no") : "";
      rule.querySelector(".visually-hidden").textContent = known ? (yes ? t("，符合", ", met") : t("，不符合", ", not met")) : "";
    }
    // 清單看不出來的才寫出來，其他的只給用聽的人
    const more = typed && unlisted(rules, typed);
    say(more || (typed && (badPassword(rules, typed) || t("符合密碼規則", "Meets the requirements"))), more);
  };
  const forget = () => {
    made.hidden = true;
    secret.textContent = "";
  };

  if (old) {
    old.addEventListener("input", () => {
      complain(old, "");
      check();
    });
  }
  again.addEventListener("input", () => complain(again, ""));
  fresh.addEventListener("input", () => {
    complain(fresh, "");
    forget(); // 自己改過的，就不是下面那一個了
    check();
  });
  form.addEventListener("reset", forget);

  const generate = form.querySelector(".generate");
  generate.hidden = false;
  generate.addEventListener("click", () => {
    secret.textContent = fresh.value = again.value = randomPassword(rules);
    made.hidden = false;
    complain(fresh, "");
    complain(again, "");
    check();
    say(t("已填入兩個欄位。請先複製並存到密碼管理員，送出後不再顯示", "Filled in both fields. Copy it to your password manager first. It won't be shown again"), true);
  });
  copy.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(secret.textContent);
      say(t("已複製，請存到密碼管理員", "Copied. Save it in your password manager"), true);
    } catch {
      getSelection().selectAllChildren(secret);
      say(t("瀏覽器不允許複製，文字已選取，請手動複製", "The browser blocked copying. The text is selected, copy it yourself"), true);
    }
  });

  form.addEventListener("submit", (event) => {
    const refuse = (input, text) => {
      event.preventDefault();
      say("");
      complain(input, text);
      input.focus();
    };
    const bad = badPassword(rules, fresh.value);
    if (bad) refuse(fresh, bad);
    else if (old && old.value === fresh.value) refuse(fresh, t("新密碼不能與目前密碼相同", "New password can't be the same as the current one"));
    else if (fresh.value !== again.value) refuse(again, t("兩次輸入的密碼不一致", "Passwords don't match"));
  });
}

// 顯示密碼。送出之前要變回去，不然瀏覽器會把它當成一般的字記下來。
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
function once(button) {
  const sending = document.getElementById("sending");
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
    button.textContent = t("處理中…", "Working…");
    sending.textContent = t("已送出，處理中", "Submitted, working on it");
    setTimeout(() => {
      sent = false;
      button.textContent = text;
      sending.textContent = "";
    }, 10000);
  });
}

// 太久沒動就自己登出，打到一半的密碼不要留在沒有人的畫面上。電腦睡著的時候不會數，所以看的是時間，不是數了幾次。
let end;
if (document.body.dataset.left) {
  const timer = setInterval(() => {
    if (Date.now() < end) return;
    clearInterval(timer);
    for (const form of document.forms) form.reset();
    location.replace(document.body.dataset.over);
  }, 1000);
}

// wake 讓這一塊動起來。打開的時候是整頁，換 tab 之後是換上來的那一塊。
function wake(root) {
  for (const form of root.querySelectorAll("form[data-rules]")) checks(form);
  for (const label of root.querySelectorAll(".show")) shows(label);
  for (const button of root.querySelectorAll('form[method="post"]:not(.theme) button:not([type="button"])')) once(button);
  end = Date.now() + Number(document.body.dataset.left) * 1000;
}

wake(document);
if (document.querySelector(".tabs")) liveTabs({ parts: [".tabs", "#main"], wake }); // 打到一半的密碼不留
