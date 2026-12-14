(() => {
  function init() {
    const root = document.querySelector("main.library");
    if (!root) return;

    const filter = root.querySelector(".lib-filter");
    if (filter) {
      const input = filter.querySelector("input");
      const select = filter.querySelector("select");
      const reset = filter.querySelector("button");
      const status = root.querySelector(".lib-count");
      const empty = root.querySelector(".lib-empty");
      const normalize = value => value.toLowerCase().replace(/[-–—/]/g, " ").trim();
      const rows = [...root.querySelectorAll("#lib-results > li")].map(el => ({
        el,
        topic: el.dataset.topic,
        text: normalize(el.textContent + " " + el.querySelector("a").getAttribute("href"))
      }));

      function update() {
        const terms = normalize(input.value).split(/\s+/).filter(Boolean);
        const topic = select.value;
        let count = 0;
        for (const row of rows) {
          const matches = (!topic || topic === row.topic) && terms.every(term => row.text.includes(term));
          row.el.hidden = !matches;
          if (matches) count++;
        }
        const filtered = Boolean(input.value || topic);
        const total = filtered ? count + " of " + rows.length : rows.length;
        status.textContent = total + " " + status.dataset.label;
        empty.hidden = count !== 0;
        reset.disabled = !filtered;
      }

      input.addEventListener("input", update);
      select.addEventListener("change", update);
      reset.addEventListener("click", () => {
        input.value = "";
        select.value = "";
        update();
        input.focus();
      });
      window.addEventListener("pageshow", update);
      update();
      filter.hidden = false;
    }

    const contents = root.querySelector(".toc details");
    if (contents) {
      const narrow = matchMedia("(max-width: 900px)");
      const sections = [...contents.querySelectorAll('a[href^="#"]')].map(link => ({
        link, target: document.getElementById(link.hash.slice(1))
      })).filter(section => section.target);
      if (!sections.length) return;
      const setLayout = () => { contents.open = !narrow.matches; };
      setLayout();
      narrow.addEventListener("change", setLayout);

      let active = null;
      let scheduled = false;
      function highlight() {
        scheduled = false;
        let current = null;
        for (const section of sections) {
          if (section.target.getBoundingClientRect().top > 130) break;
          current = section.link;
        }
        if (active === current) return;
        if (active) active.removeAttribute("aria-current");
        if (current) current.setAttribute("aria-current", "location");
        active = current;
      }
      function schedule() {
        if (scheduled) return;
        scheduled = true;
        requestAnimationFrame(highlight);
      }
      window.addEventListener("scroll", schedule, { passive: true });
      window.addEventListener("resize", schedule);
      window.addEventListener("pageshow", schedule);
      root.addEventListener("toggle", schedule, true);
      highlight();
    }
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init, { once: true });
  else init();
})();
