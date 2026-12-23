const $ = (id) => document.getElementById(id);

const views = ["send", "pair", "unpaired"];

function show(view) {
  for (const id of views) $(id).hidden = id !== view;
  $("paired-as").hidden = view !== "send";
}

function status(message, kind = "") {
  $("status").textContent = message;
  $("status").className = kind;
}

async function api(path, options) {
  let response;
  try {
    response = await fetch(path, options);
  } catch {
    throw new Error("Can't reach your PC. Are you on the same network?");
  }
  if (response.status === 401) show("unpaired");
  if (response.status === 413) throw new Error("That's too long. The limit is 1 MB.");
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    const error = new Error(body.error ?? `Something went wrong (${response.status}).`);
    error.status = response.status;
    throw error;
  }
  return response;
}

// Run an action with its form disabled, so that a double tap can't send twice.
async function busy(form, message, action) {
  const controls = [...form.elements];
  for (const control of controls) control.disabled = true;
  status(message);
  try {
    await action();
  } catch (error) {
    status(error.message, "error");
  } finally {
    for (const control of controls) control.disabled = false;
  }
}

async function send(text) {
  await api("/api/clipboard", {
    method: "POST",
    headers: { "Content-Type": "text/plain; charset=utf-8" },
    body: text,
  });
  status("Sent. It's on your PC's clipboard.", "ok");
}

function paired(name) {
  $("device").textContent = name;
  show("send");
}

function guessName() {
  const ua = navigator.userAgent;
  for (const name of ["iPhone", "iPad", "Android", "Windows", "Mac", "Linux"]) {
    if (ua.includes(name)) return name === "Android" ? "Android phone" : name;
  }
  return "";
}

$("paste").addEventListener("click", () =>
  busy($("send"), "Sending…", async () => {
    let text;
    try {
      text = await navigator.clipboard.readText();
    } catch {
      throw new Error("The browser didn't allow that. Paste into the box below instead.");
    }
    if (!text) throw new Error("There's no text on this device's clipboard.");
    await send(text);
  }),
);

$("send").addEventListener("submit", (event) => {
  event.preventDefault();
  const text = $("text").value;
  if (!text) return status("There's nothing to send.", "error");
  busy($("send"), "Sending…", async () => {
    await send(text);
    $("text").value = "";
  });
});

$("text").addEventListener("keydown", (event) => {
  if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) $("send").requestSubmit();
});

let code = null;

$("pair").addEventListener("submit", (event) => {
  event.preventDefault();
  const name = $("name").value;
  busy($("pair"), "Pairing…", async () => {
    const response = await api("/api/pair", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code, name }),
    });
    paired((await response.json()).name);
    status("Paired. You're ready to send.", "ok");
  });
});

async function start() {
  status("");
  code = new URLSearchParams(location.hash.slice(1)).get("pair");
  if (code) {
    // Keep the code out of the history and bookmarks.
    history.replaceState(null, "", "/");
    $("name").value = guessName();
    show("pair");
    return;
  }
  try {
    paired((await (await api("/api/me")).json()).name);
  } catch (error) {
    // 401 already switched to the "not paired" view, which says it all.
    if (error.status !== 401) status(error.message, "error");
  }
}

// Scanning a code while the page is already open only changes the hash.
addEventListener("hashchange", start);
start();
