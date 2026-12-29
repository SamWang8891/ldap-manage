// 換 tab 不用整頁重來：拿到新的那一頁，只換不一樣的幾塊。網址、標題、上一頁都和平常一樣。兩個網站共用。
// 沒有 JavaScript、登入過期、連不到的時候，每個 tab 就是普通的連結。
"use strict";

// touched 說這裡面有沒有填到一半的
function touched(inside) {
  return [...inside.querySelectorAll("input, textarea, select")].some((box) => {
    if (box.type === "checkbox" || box.type === "radio") return box.checked !== box.defaultChecked;
    if (box.tagName !== "SELECT") return box.value !== box.defaultValue;
    const first = [...box.options].find((x) => x.defaultSelected) ?? box.options[0];
    return box.value !== (first?.value ?? "");
  });
}

// liveTabs 的 parts 是要換的幾塊，wake 讓換上來的動起來。keep 是填到一半的要留著，切回來還在
function liveTabs({ parts, wake, keep }) {
  const place = (href) => {
    const url = new URL(href, location.href);
    return `${url.pathname}?${url.searchParams.get("tab") ?? ""}`;
  };
  const main = document.getElementById("main");
  const kept = new Map(); // 填到一半的那幾頁
  let shown = place(location.href); // 畫面上是哪一頁。按上一頁的時候網址已經換了，要另外記
  let turn = 0; // 連著按好幾個的話，只有最後一個算

  // whose 是誰登入的、用哪一種語言。在別的分頁換過的話，標題列也要換，所以整頁重來
  const whose = (page) => [page.querySelector(".me")?.textContent, page.documentElement.lang].join();

  // load 拿一頁。不是有這些 tab 的那種頁面就不拿，讓瀏覽器照平常的樣子打開，那裡會說原因
  async function load(href) {
    const reply = await fetch(href, { headers: { Accept: "text/html" } });
    const page = new DOMParser().parseFromString(await reply.text(), "text/html");
    const boxes = parts.map((part) => page.querySelector(part));
    if (!reply.ok || reply.redirected || !page.querySelector(".tabs") || boxes.includes(null) || whose(page) !== whose(document)) throw new Error("not a tab");
    return { fresh: true, title: page.title, data: { ...page.body.dataset }, inside: boxes.map((box) => [...box.childNodes]) };
  }

  async function show(href, open) {
    const mine = ++turn;
    const to = place(href);
    if (to === shown && keep && touched(main)) {
      main.removeAttribute("aria-busy"); // 剛剛按的別頁不用了
      return;
    }
    main.setAttribute("aria-busy", "true");
    try {
      const next = kept.get(to) ?? await load(href);
      if (mine !== turn) return;
      const boxes = parts.map((part) => document.querySelector(part));
      if (keep && touched(main)) kept.set(shown, { title: document.title, data: {}, inside: boxes.map((box) => [...box.childNodes]) });
      const pressed = document.activeElement?.closest(".tabs");
      const across = document.querySelector(".tabs").scrollLeft; // 手機上 tab 那一行可以左右滑
      boxes.forEach((box, i) => box.replaceChildren(...next.inside[i]));
      document.querySelector(".tabs").scrollLeft = across;
      kept.delete(to);
      shown = to;
      if (href !== location.href) history.pushState(null, "", href);
      document.title = next.title;
      Object.assign(document.body.dataset, next.data);
      if (next.fresh) wake(main);
      if (pressed) document.querySelector(".tabs [aria-current]")?.focus({ preventScroll: true }); // 按的那個連結也換掉了
    } catch {
      if (mine === turn) open();
    } finally {
      if (mine === turn) main.removeAttribute("aria-busy");
    }
  }

  document.addEventListener("click", (event) => {
    const link = event.target.closest(".tabs a");
    if (!link || event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    show(link.href, () => { location.href = link.href; });
  });
  addEventListener("popstate", () => {
    if (place(location.href) !== shown) show(location.href, () => location.reload()); // 一樣的話，只是跳到頁面裡的某個地方
  });
}
