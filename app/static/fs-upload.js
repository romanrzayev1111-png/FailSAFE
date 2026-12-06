/* Shared file upload control (v14 B2). Markup: app/templates/_upload.html. Plain JavaScript, no libraries.
 *
 * - Dropping files on the zone puts them into the real <input type="file"> and fires its "change" event, so page
 *   scripts that read input.files or listen for "change" work the same for clicking, keyboard and drag and drop.
 * - Shows the chosen files with their size and a Remove button (not for auto controls, which upload at once).
 * - window.fsUpload.clear(id) empties a control after a successful upload.
 * - A file dropped outside an upload zone does nothing (the browser would otherwise try to open it).
 * Server-side checks (type, size, count) are unchanged; this script only improves how files are chosen.
 */
(() => {
  "use strict";

  function formatSize(bytes) {
    const n = Number(bytes) || 0;
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(n < 10 * 1024 ? 1 : 0)} KB`;
    return `${(n / (1024 * 1024)).toFixed(1)} MB`;
  }

  // Replace the input's file list (DataTransfer is the standard way to build a FileList).
  function setFiles(input, files) {
    try {
      const dt = new DataTransfer();
      for (const f of files) dt.items.add(f);
      input.files = dt.files;
      return true;
    } catch (_) {
      return false;
    }
  }

  function render(box, input) {
    const list = box.querySelector(".fs-upload-list");
    if (!list) return;
    list.replaceChildren();
    if (box.classList.contains("fs-upload-auto")) return;
    Array.from(input.files || []).forEach((file, index) => {
      const li = document.createElement("li");
      li.className = "fs-upload-item";
      const name = document.createElement("span");
      name.className = "fs-upload-name mono";
      name.textContent = file.name;
      name.title = file.name;
      const size = document.createElement("span");
      size.className = "fs-upload-size";
      size.textContent = formatSize(file.size);
      const remove = document.createElement("button");
      remove.type = "button";
      remove.className = "btn sm fs-upload-remove";
      remove.textContent = "Remove";
      remove.setAttribute("aria-label", `Remove ${file.name}`);
      remove.addEventListener("click", () => {
        const rest = Array.from(input.files).filter((_, i) => i !== index);
        if (!setFiles(input, rest)) input.value = "";
        render(box, input);
        input.focus();
      });
      li.append(name, size, remove);
      list.append(li);
    });
  }

  function init(box) {
    if (box.dataset.fsUploadReady) return;
    box.dataset.fsUploadReady = "1";
    const input = document.getElementById(box.dataset.target);
    const zone = box.querySelector(".fs-upload-zone");
    if (!input || !zone) return;

    input.addEventListener("change", () => render(box, input));

    zone.addEventListener("dragover", (ev) => {
      ev.preventDefault();
      if (ev.dataTransfer) ev.dataTransfer.dropEffect = "copy";
      box.classList.add("over");
    });
    zone.addEventListener("dragleave", () => box.classList.remove("over"));
    zone.addEventListener("drop", (ev) => {
      ev.preventDefault();
      box.classList.remove("over");
      const dropped = ev.dataTransfer ? Array.from(ev.dataTransfer.files || []) : [];
      if (!dropped.length) return;
      const chosen = input.multiple ? dropped : dropped.slice(0, 1);
      if (setFiles(input, chosen)) input.dispatchEvent(new Event("change", { bubbles: true }));
    });
  }

  function initAll(root) {
    (root || document).querySelectorAll("[data-fs-upload]").forEach(init);
  }

  // A file dropped anywhere else on the page must do nothing. Without this the browser tries to open the file
  // (Firefox logs "Security Error: ... may not load or link to file:///"). Only file drags are stopped, so dragging
  // text into a field still works; drops on an upload zone are left to the zone's own handlers above.
  const isFileDrag = (ev) => !!ev.dataTransfer && Array.from(ev.dataTransfer.types || []).includes("Files");
  const inZone = (ev) => !!(ev.target && ev.target.closest && ev.target.closest(".fs-upload-zone"));
  document.addEventListener("dragover", (ev) => {
    if (!isFileDrag(ev) || inZone(ev)) return;
    ev.preventDefault();
    ev.dataTransfer.dropEffect = "none";
  });
  document.addEventListener("drop", (ev) => {
    if (!isFileDrag(ev) || inZone(ev)) return;
    ev.preventDefault();
  });

  window.fsUpload = {
    init: initAll,
    formatSize,
    clear(id) {
      const input = document.getElementById(id);
      if (!input) return;
      input.value = "";
      const box = input.closest("[data-fs-upload]");
      if (box) render(box, input);
    },
  };

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", () => initAll());
  else initAll();
})();
