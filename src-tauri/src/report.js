// The report content and source records remain readable without JavaScript.
(() => {
  const select = selector => document.querySelector(selector);
  const print = select("#print");
  print.hidden = false;
  print.onclick = () => window.print();
  const links = Array.from(document.querySelectorAll("nav a"));
  const sections = links.map(link => select(link.hash));
  let queued = false;
  function updateNav() {
    queued = false;
    let current = 0;
    sections.forEach((node, i) => {
      if (node.getBoundingClientRect().top <= 86) current = i;
    });
    if (window.scrollY > 0 && window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 2)
      current = links.length - 1;
    links.forEach((link,i) => {
      if (i === current) link.setAttribute("aria-current","location");
      else link.removeAttribute("aria-current");
    });
  }
  window.addEventListener("scroll", () => {
    if (!queued) requestAnimationFrame(updateNav);
    queued = true;
  }, {passive:true});
  updateNav();
  const tools = select(".tools");
  if (!tools) return;
  const matches = Array.from(document.querySelectorAll(".match"));
  const query = select("#query"), level = select("#level"), expand = select("#expand");
  const index = new WeakMap();
  let shown = matches;
  function updateToggle() {
    expand.disabled = !shown.length;
    const collapse = shown.length && shown.every(row => row.open);
    expand.textContent = (collapse ? "Collapse" : "Expand") + (shown.length === 1 ? "" : " all");
  }
  function filter() {
    const term = query.value.toLowerCase().trim();
    shown = matches.filter(row => {
      if (term && !index.has(row)) index.set(row, row.textContent.toLowerCase());
      row.hidden = !!((level.value && row.dataset.level !== level.value) || (term && !index.get(row).includes(term)));
      return !row.hidden;
    });
    select("#result").textContent = shown.length + " of " + matches.length;
    select("#empty").hidden = shown.length > 0;
    if (term && shown.length === 1) shown[0].open = true;
    updateToggle();
  }
  let timer;
  query.oninput = () => {
    clearTimeout(timer);
    timer = setTimeout(filter, 160);
  };
  level.onchange = filter;
  select("#reset").onclick = () => {
    query.value = level.value = "";
    filter();
    query.focus();
  };
  expand.onclick = () => {
    const open = !shown.every(row => row.open);
    for (const row of shown) row.open = open;
    updateToggle();
  };
  let pending = false;
  select("#rule-matches").addEventListener("toggle", e => {
    if (pending || !e.target.classList.contains("match")) return;
    pending = true;
    requestAnimationFrame(() => {pending = false; updateToggle();});
  }, true);
  tools.hidden = false;
  filter();
  // Print the entire exported selection regardless of temporary viewing filters.
  let prior;
  window.addEventListener("beforeprint", () => {
    if (prior) return;
    prior = matches.map(row => [row.open, row.hidden]);
    for (const row of matches) { row.hidden = false; row.open = true; }
  });
  window.addEventListener("afterprint", () => {
    if (!prior) return;
    matches.forEach((row,i) => { [row.open, row.hidden] = prior[i]; });
    prior = undefined;
    updateToggle();
  });
})();
