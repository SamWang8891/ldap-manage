// 換主題，和每一支 JavaScript 都會用到的 t。
"use strict";

// t 用這一頁的語言說，寫法和 Go 的 lang.T、模板的 {{t}} 一樣：先中文再英文
const t = (zh, en) => (document.documentElement.lang.startsWith("en") ? en : zh);

// 換跟隨系統、淺色、深色。不重新載入，不然填到一半的表單會不見。
// 沒有 JavaScript 也換得了：那三個按鈕是普通的表單，server 記住之後會帶回同一頁。

for (const form of document.querySelectorAll("form.theme")) {
  form.addEventListener("submit", (event) => {
    const chosen = event.submitter;
    if (!chosen) return;
    event.preventDefault();
    document.getElementById("dark").media = chosen.dataset.media;
    document.querySelector('meta[name="color-scheme"]').content = chosen.dataset.scheme;
    for (const button of form.elements) button.setAttribute("aria-pressed", String(button === chosen));
    // 沒記住沒關係，這一頁已經換了
    fetch(form.action, { method: "POST", body: new URLSearchParams({ theme: chosen.value }) }).catch(() => {});
  });
}
