(() => {
  const form = document.querySelector("[data-integration-settings]");
  if (!form) return;
  const status = form.querySelector('[role="status"]');
  const csrf = document.querySelector('meta[name="csrf-token"]').content;
  const buttons = [...form.querySelectorAll("button")];

  async function request(path, method, body) {
    buttons.forEach((button) => { button.disabled = true; });
    try {
      const response = await fetch(path, {
        method, body, headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
      });
      const result = await response.json();
      status.textContent = result.error || (result.outcome === "not_checked" ? "Delivery is disabled." :
        result.outcome ? "Test result: " + result.outcome : "Settings saved.");
    } catch (_) {
      status.textContent = "Request failed.";
    } finally {
      buttons.forEach((button) => { button.disabled = false; });
    }
  }

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    const options = Object.fromEntries([...form.querySelectorAll('input[type="checkbox"]')].map((el) => [el.name, el.checked]));
    request("/api/integrations", "PATCH", JSON.stringify(options));
  });
  form.querySelectorAll("[data-channel]").forEach((button) => button.addEventListener("click", () =>
    request("/api/integrations/test/" + button.dataset.channel, "POST")));
})();
