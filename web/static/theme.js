// 換自動、亮色、暗色。不重新載入，不然填到一半的表單會不見。
// 沒有 JavaScript 也換得了：那三個按鈕是普通的表單，server 記住之後會帶回同一頁。
"use strict";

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
