// Progress is kept in this browser only. There is no leaderboard.
const KEY = "solved";
function load() {
  try { return JSON.parse(localStorage.getItem(KEY)) || []; } catch { return []; }
}
function save(list) {
  try { localStorage.setItem(KEY, JSON.stringify(list)); } catch {}
}
function showProgress() {
  const solved = load();
  document.getElementById("progress").textContent = solved.length + " solved";
  document.querySelectorAll(".card").forEach((card) => {
    card.classList.toggle("solved", solved.includes(card.dataset.id));
  });
}

const article = document.getElementById("challenge");
if (article) {
  const id = article.dataset.id;
  const count = Number(article.dataset.hints);
  const button = document.getElementById("hint-button");
  const result = document.getElementById("result");
  let shown = 0;

  button.addEventListener("click", async () => {
    button.disabled = true;
    try {
      const res = await fetch(`/challenge/${id}/hint/${shown}`);
      if (!res.ok) throw new Error();
      const item = document.createElement("li");
      item.innerHTML = (await res.json()).html; // escaped by the server
      document.getElementById("hints").append(item);
      shown += 1;
      button.textContent = `Show hint ${shown + 1}`;
      button.hidden = shown >= count;
    } catch {
      button.textContent = "Could not load hint. Try again";
    }
    button.disabled = false;
  });

  document.getElementById("flag-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    try {
      const res = await fetch(`/challenge/${id}/submit`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ flag: document.getElementById("flag").value }),
      });
      if (!res.ok) throw new Error();
      const { correct } = await res.json();
      result.textContent = correct ? "✓ Correct! Nice work." : "Not quite. Check the flag and try again.";
      result.className = correct ? "good" : "bad";
      if (correct && !load().includes(id)) { save([...load(), id]); showProgress(); }
    } catch {
      result.textContent = "Could not reach the server.";
      result.className = "bad";
    }
  });
}
showProgress();
