/* PQShift 中英文切换。
   静态文本：元素上写 data-en / data-en-html / data-en-placeholder / data-en-title，原中文保留在 HTML 里。
   动态文本：I18N.L("中文", "English")。切换时在 document 上派发 "langchange"。
   默认中文；?lang=en|zh 或 localStorage("pqshift:lang") 可覆盖。 */
(function () {
  "use strict";
  const KEY = "pqshift:lang";
  const q = new URLSearchParams(location.search).get("lang");
  let lang = q === "en" || q === "zh" ? q : localStorage.getItem(KEY) === "en" ? "en" : "zh";
  if (q) localStorage.setItem(KEY, lang);

  const ATTRS = [["en", "textContent"], ["enHtml", "innerHTML"], ["enPlaceholder", "placeholder"], ["enTitle", "title"]];

  function apply(root) {
    (root || document).querySelectorAll("[data-en],[data-en-html],[data-en-placeholder],[data-en-title]").forEach((el) => {
      for (const [k, prop] of ATTRS) {
        if (el.dataset[k] === undefined) continue;
        const zk = "zh" + k.slice(2);                      // 第一次切换前把中文原文存起来
        if (el.dataset[zk] === undefined) el.dataset[zk] = el[prop];
        el[prop] = lang === "en" ? el.dataset[k] : el.dataset[zk];
      }
    });
    document.documentElement.lang = lang === "en" ? "en" : "zh-CN";
    const t = document.querySelector("meta[data-title-en]");
    if (t) {
      t.dataset.titleZh = t.dataset.titleZh || document.title;
      document.title = lang === "en" ? t.dataset.titleEn : t.dataset.titleZh;
    }
    document.querySelectorAll(".lang-toggle").forEach((b) => {
      b.innerHTML = lang === "en" ? "<b>EN</b> / 中" : "EN / <b>中</b>";
      b.title = lang === "en" ? "切换到中文" : "Switch to English";
    });
  }

  function setLang(l) {
    lang = l === "en" ? "en" : "zh";
    localStorage.setItem(KEY, lang);
    apply();
    document.dispatchEvent(new CustomEvent("langchange", { detail: lang }));
  }

  document.addEventListener("click", (e) => {
    if (e.target.closest(".lang-toggle")) setLang(lang === "en" ? "zh" : "en");
  });

  window.I18N = {
    get lang() { return lang; },
    L: (zh, en) => (lang === "en" ? en : zh),
    setLang, apply,
  };
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", () => apply());
  else apply();
})();
