// Notes and objective ticks are kept in this browser only, like solved flags.
function read(key, fallback) {
  try { const value = JSON.parse(localStorage.getItem(key)); return value == null ? fallback : value; }
  catch { return fallback; }
}
function write(key, value) {
  try { localStorage.setItem(key, JSON.stringify(value)); return true; } catch { return false; }
}

const page = document.getElementById("operation");
if (page) {
  const id = page.dataset.id;
  const notes = document.getElementById("notes");
  const status = document.getElementById("notes-status");
  const boxes = [...document.querySelectorAll(".objectives input")];
  let timer = null;

  notes.value = read(`op-notes-${id}`, "");

  function saveNotes() {
    clearTimeout(timer);
    timer = null;
    status.textContent = write(`op-notes-${id}`, notes.value)
      ? "Saved on this device."
      : "Could not save. Is private browsing on?";
  }
  notes.addEventListener("input", () => {
    status.textContent = "Saving...";
    clearTimeout(timer);
    timer = setTimeout(saveNotes, 400);
  });
  window.addEventListener("pagehide", () => { if (timer) saveNotes(); });

  const done = read(`op-done-${id}`, []);
  boxes.forEach((box) => {
    box.checked = done.includes(Number(box.dataset.index));
    box.addEventListener("change", () => {
      write(`op-done-${id}`, boxes.filter((b) => b.checked).map((b) => Number(b.dataset.index)));
    });
  });
}

document.querySelectorAll(".op-progress").forEach((el) => {
  const ticked = read(`op-done-${el.dataset.op}`, []).length;
  el.textContent = `${ticked} of ${el.dataset.total} objectives`;
});
