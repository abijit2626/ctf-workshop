// Operation pages and the Operations index. Progress via the Progress module.

// ---- Operation page: stages, hints, flags, fragments, notes ----
const operation = document.getElementById("operation");
if (operation) {
  const opId = operation.dataset.op;
  const setId = operation.dataset.set;

  operation.querySelectorAll(".stage").forEach((stage) => {
    const n = Number(stage.dataset.stage);
    const hintCount = Number(stage.dataset.hints);
    const hintButton = stage.querySelector(".hint-button");
    const hintList = stage.querySelector(".hint-list");
    const form = stage.querySelector(".stage-form");
    const result = stage.querySelector(".stage-result");
    const fragmentEl = stage.querySelector(".fragment-reveal");
    let shown = 0;

    if (Progress.isStageDone(opId, n)) stage.classList.add("done");

    hintButton.addEventListener("click", async () => {
      hintButton.disabled = true;
      try {
        const res = await fetch(`/operations/${opId}/stage/${n}/hint/${shown}`);
        if (!res.ok) throw new Error();
        const li = document.createElement("li");
        li.innerHTML = (await res.json()).html; // escaped by the server
        hintList.append(li);
        shown += 1;
        hintButton.textContent = `Show hint ${shown + 1}`;
        hintButton.hidden = shown >= hintCount;
      } catch {
        hintButton.textContent = "Could not load hint. Try again";
      }
      hintButton.disabled = false;
    });

    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const flag = form.querySelector("input").value;
      try {
        const res = await fetch(`/operations/${opId}/stage/${n}/submit`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ flag }),
        });
        if (!res.ok) throw new Error();
        const data = await res.json();
        if (data.correct) {
          result.textContent = "✓ Correct.";
          result.className = "stage-result good";
          stage.classList.add("done");
          Progress.markStageDone(opId, n);
          if (data.fragment) {
            Progress.addFragment(data.set_id || setId, data.fragment);
            if (fragmentEl) {
              fragmentEl.textContent = "Fragment recovered: " + data.fragment;
              fragmentEl.hidden = false;
            }
          }
        } else {
          result.textContent = data.locked ? "This stage opens later." : "Not quite. Try again.";
          result.className = "stage-result bad";
        }
      } catch {
        result.textContent = "Could not reach the server.";
        result.className = "stage-result bad";
      }
    });
  });

  // Field notes (autosaved)
  const notes = document.getElementById("op-notes");
  if (notes) {
    const status = document.getElementById("notes-status");
    let timer = null;
    notes.value = Progress.notes(opId);
    const save = () => {
      timer = null;
      status.textContent = Progress.setNotes(opId, notes.value)
        ? "Saved on this device." : "Could not save (private browsing?).";
    };
    notes.addEventListener("input", () => {
      status.textContent = "Saving…";
      clearTimeout(timer);
      timer = setTimeout(save, 400);
    });
    window.addEventListener("pagehide", () => { if (timer) save(); });
  }
}

// ---- Operations index: progress counts, fragment lists, final boxes ----
document.querySelectorAll(".op-progress").forEach((el) => {
  const done = Progress.doneStages(el.dataset.op).length;
  el.textContent = `${done} of ${el.dataset.total} stages`;
});

function renderFragments(setId) {
  document.querySelectorAll(`.frag-list[data-set="${setId}"]`).forEach((el) => {
    const frags = Progress.fragments(setId);
    el.textContent = frags.length ? frags.join("   ") : "none yet";
  });
}
document.querySelectorAll(".opset").forEach((s) => renderFragments(s.dataset.set));

const ending = document.getElementById("ending");
function showEnding(title, body, flag) {
  document.getElementById("ending-title").textContent = title;
  document.getElementById("ending-body").textContent = body;
  document.getElementById("ending-flag").textContent = flag ? "Set flag: " + flag : "";
  ending.hidden = false;
}
if (ending) {
  document.getElementById("ending-close").addEventListener("click", () => { ending.hidden = true; });
}

document.querySelectorAll(".final-form").forEach((form) => {
  const setId = form.dataset.set;
  const box = form.closest(".final");
  const result = box.querySelector(".final-result");
  if (Progress.isSetDone(setId)) {
    result.textContent = "✓ Set complete.";
    result.className = "final-result good";
  }
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    try {
      const res = await fetch(`/operations/set/${setId}/final`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ answer: form.querySelector("input").value }),
      });
      if (!res.ok) throw new Error();
      const data = await res.json();
      if (data.correct) {
        result.textContent = "✓ Set complete.";
        result.className = "final-result good";
        Progress.markSetDone(setId);
        showEnding(data.ending_title, data.ending_body, data.flag);
      } else {
        result.textContent = "Not the right assembly. Recheck your fragments and their order.";
        result.className = "final-result bad";
      }
    } catch {
      result.textContent = "Could not reach the server.";
      result.className = "final-result bad";
    }
  });
});
