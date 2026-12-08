// Single source of truth for per-player progress, kept in this browser.
// A future server-backed login system can replace this one file: keep the
// same method names and have them call the server instead of localStorage.
(function () {
  function get(key, fallback) {
    try {
      const v = JSON.parse(localStorage.getItem(key));
      return v == null ? fallback : v;
    } catch { return fallback; }
  }
  function set(key, value) {
    try { localStorage.setItem(key, JSON.stringify(value)); return true; }
    catch { return false; }
  }
  function addUnique(key, value) {
    const list = get(key, []);
    if (!list.includes(value)) { list.push(value); set(key, list); }
    return list;
  }

  window.Progress = {
    // --- Prerequisite challenges (by board number, as a string) ---
    solvedChallenges() { return get("solved", []); },
    isChallengeSolved(id) { return this.solvedChallenges().includes(String(id)); },
    markChallengeSolved(id) { return addUnique("solved", String(id)); },

    // --- Operation stages ---
    stageDoneKey(opId) { return `op-stages-${opId}`; },
    doneStages(opId) { return get(this.stageDoneKey(opId), []); },
    isStageDone(opId, n) { return this.doneStages(opId).includes(Number(n)); },
    markStageDone(opId, n) { return addUnique(this.stageDoneKey(opId), Number(n)); },

    // --- Fragments, grouped by set ---
    fragments(setId) { return get(`frags-${setId}`, []); },
    addFragment(setId, fragment) {
      if (!fragment) return this.fragments(setId);
      return addUnique(`frags-${setId}`, fragment);
    },

    // --- Set completion ---
    isSetDone(setId) { return get(`set-done-${setId}`, false); },
    markSetDone(setId) { return set(`set-done-${setId}`, true); },

    // --- Per-operation field notes ---
    notes(opId) { return get(`op-notes-${opId}`, ""); },
    setNotes(opId, text) { return set(`op-notes-${opId}`, text); },
  };
})();
