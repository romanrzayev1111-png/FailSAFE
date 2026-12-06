(() => {
  const slot = document.getElementById("la-slot");
  if (!slot) return;
  const pending = document.getElementById("la-pending");
  const error = document.getElementById("la-error");
  const csrf = document.querySelector('meta[name="csrf-token"]')?.content || "";
  let busy = false;
  const domain = () => slot.querySelector("#la-results")?.dataset.domain;
  const filters = () => slot.querySelector("form[data-la-filter]");
  const params = () => new URLSearchParams(filters() ? new FormData(filters()) : { domain: domain() });

  const showError = (message) => {
    error.textContent = message;
    error.hidden = !message;
  };

  async function action(label, execute) {
    if (busy) return;
    busy = true;
    showError("");
    pending.textContent = label;
    pending.hidden = false;
    slot.setAttribute("aria-busy", "true");
    const controls = [...slot.querySelectorAll("button, select, input")].filter((item) => !item.disabled);
    controls.forEach((item) => { item.disabled = true; });
    try {
      await execute();
    } catch (exc) {
      showError(exc.message || "The request could not be completed.");
    } finally {
      controls.forEach((item) => { item.disabled = false; });
      slot.removeAttribute("aria-busy");
      pending.hidden = true;
      busy = false;
    }
  }

  async function refresh(query, method = "GET") {
    const response = await fetch("/lookalike/results?" + query, {
      method, headers: method === "POST" ? { "X-CSRF-Token": csrf } : {},
    });
    const text = await response.text();
    if (!response.ok && !response.headers.get("Content-Type")?.startsWith("text/html")) {
      throw new Error("Could not load lookalike results.");
    }
    slot.innerHTML = text;
  }

  async function save(url, method, body) {
    const response = await fetch(url, {
      method, headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
      body: JSON.stringify(body),
    });
    if (!response.ok) throw new Error((await response.json().catch(() => ({}))).error || "Could not save the change.");
  }

  function showDetail(button) {
    const drawer = slot.querySelector("[data-la-drawer]");
    const template = slot.querySelector(`[data-la-evidence="${button.dataset.laDetail}"]`);
    drawer.querySelector("[data-la-drawer-body]").replaceChildren(template.content.cloneNode(true));
    drawer.showModal();
  }

  slot.addEventListener("submit", (event) => {
    if (event.target.matches("[data-la-filter]")) {
      event.preventDefault();
      const query = params();
      action("Updating results…", () => refresh(query));
    } else if (event.target.matches("[data-la-schedule]")) {
      event.preventDefault();
      const query = params();
      const cadence = new FormData(event.target).get("cadence");
      action("Saving schedule…", async () => {
        await save("/api/lookalike/schedules/" + encodeURIComponent(domain()), "PUT", { cadence });
        await refresh(query);
        slot.querySelector("#la-cadence")?.focus();
      });
    }
  });

  slot.addEventListener("click", (event) => {
    if (event.target.closest("[data-la-export]") && busy) {
      event.preventDefault();
      return;
    }
    const button = event.target.closest("button");
    if (!button) return;
    const query = params();
    if (button.hasAttribute("data-la-run")) {
      action("Scan pending. Waiting for evidence…", () => refresh(query, "POST"));
    } else if (button.dataset.laSort) {
      const sort = button.dataset.laSort;
      query.set("direction", query.get("sort") === sort && query.get("direction") === "asc" ? "desc" : "asc");
      query.set("sort", sort);
      action("Sorting results…", async () => {
        await refresh(query);
        slot.querySelector(`[data-la-sort="${sort}"]`)?.focus();
      });
    } else if (button.hasAttribute("data-la-detail")) {
      showDetail(button);
    } else if (button.hasAttribute("data-la-mark")) {
      const { ascii: candidate, laMark: mark } = button.dataset;
      action("Saving disposition…", async () => {
        await save("/api/lookalike/mark", mark ? "POST" : "DELETE", { domain: domain(), candidate, mark });
        slot.querySelector("[data-la-drawer]").close();
        await refresh(query);
        const trigger = [...slot.querySelectorAll("[data-ascii]")].find((row) => row.dataset.ascii === candidate)
          ?.querySelector("[data-la-detail]");
        if (trigger) {
          trigger.focus();
          showDetail(trigger);
        }
      });
    }
  });

  if (window.parent !== window && window.ResizeObserver) {
    new ResizeObserver(() => window.parent.postMessage({
      fsLookalikeHeight: Math.ceil(document.body.getBoundingClientRect().height),
    }, location.origin)).observe(document.body);
  }
})();
