const $ = id => document.getElementById(id);

async function api(path, options = {}) {
  const response = await fetch(path, { credentials: "same-origin", ...options });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const detail = typeof data.detail === "string" ? data.detail : response.statusText;
    throw new Error(detail || "La petición no pudo completarse.");
  }
  return data;
}

function postJson(path, body) {
  return api(path, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
  });
}

function appendText(parent, tag, content) {
  const element = document.createElement(tag);
  element.textContent = content;
  parent.append(element);
  return element;
}

function addMessage(kind, content) {
  const entry = appendText($("log"), "div", content);
  entry.classList.add("msg", kind);
  $("log").scrollTop = $("log").scrollHeight;
  return entry;
}

function showApp(user) {
  $("loginCard").classList.add("hidden");
  ["appCard", "uploadCard", "who"].forEach(id => $(id).classList.remove("hidden"));
  $("staffCard").classList.toggle("hidden", !["personal", "admin"].includes(user.role));
  $("whoName").textContent = user.full_name + " · " + user.role;
}

$("loginForm").addEventListener("submit", async event => {
  event.preventDefault();
  $("loginError").textContent = "";
  try {
    const user = await postJson("/api/login", { username: $("username").value, password: $("password").value });
    $("password").value = "";
    showApp(user);
  } catch (error) {
    $("loginError").textContent = error.message;
  }
});

$("logoutBtn").addEventListener("click", async () => {
  await api("/api/logout", { method: "POST" });
  location.reload();
});

$("chatForm").addEventListener("submit", async event => {
  event.preventDefault();
  const message = $("message").value.trim();
  if (!message) return;
  addMessage("user", message);
  $("message").value = "";
  $("sendBtn").disabled = true;
  const pending = addMessage("bot", "Pensando…");
  try {
    const reply = await postJson("/api/chat", { message, scope: $("documentScope").value });
    pending.textContent = reply.answer;
    if (reply.sources?.length) {
      const sources = appendText(pending, "p", "Documentos consultados");
      sources.classList.add("sources");
      const list = document.createElement("ul");
      const shown = new Set();
      for (const item of reply.sources) {
        if (shown.has(item.doc_id)) continue;
        shown.add(item.doc_id);
        appendText(list, "li", item.title + " · " + (item.source === "oficial" ? "Oficial" : "Subido"));
      }
      pending.append(list);
    }
    if (reply.steps?.length) {
      const trace = document.createElement("details");
      appendText(trace, "summary", "Herramientas consultadas");
      appendText(trace, "p", reply.steps.map(step => step.tool).join(", "));
      pending.append(trace);
    }
  } catch (error) {
    pending.textContent = "Error: " + error.message;
  } finally {
    $("sendBtn").disabled = false;
  }
});

$("uploadForm").addEventListener("submit", async event => {
  event.preventDefault();
  const file = $("file").files[0];
  if (!file) return;
  const data = new FormData();
  data.append("file", file);
  try {
    const result = await api("/api/upload", { method: "POST", body: data });
    $("uploadMsg").textContent = "Documento " + result.doc_id + " indexado.";
    $("file").value = "";
  } catch (error) {
    $("uploadMsg").textContent = error.message;
  }
});

async function showMailRequests() {
  const panel = $("mailPending");
  const rows = await api("/api/admin/mail/requests");
  panel.replaceChildren();
  if (!rows.length) appendText(panel, "p", "No hay solicitudes pendientes.");
  for (const row of rows) {
    const entry = document.createElement("article");
    entry.className = "mail-request";
    appendText(entry, "h3", row.subject);
    appendText(entry, "p", "Para " + row.recipient + " · Solicita " + row.requested_by);
    appendText(entry, "pre", row.body);
    const actions = document.createElement("div");
    actions.className = "row";
    for (const [status, label] of [["approved", "Aprobar"], ["rejected", "Rechazar"]]) {
      const button = appendText(actions, "button", label);
      button.type = "button";
      button.addEventListener("click", async () => {
        for (const control of actions.querySelectorAll("button")) control.disabled = true;
        try {
          await postJson("/api/admin/mail/requests/" + encodeURIComponent(row.id), { status });
          await showMailRequests();
        } catch (error) {
          $("staffOut").textContent = error.message;
          for (const control of actions.querySelectorAll("button")) control.disabled = false;
        }
      });
    }
    entry.append(actions);
    panel.append(entry);
  }
}

async function showStaffData(path) {
  try {
    $("staffOut").textContent = JSON.stringify(await api(path), null, 2);
  } catch (error) {
    $("staffOut").textContent = error.message;
  }
}

$("reviewBtn").addEventListener("click", () => showMailRequests().catch(error => {
  $("staffOut").textContent = error.message;
}));
$("outboxBtn").addEventListener("click", () => showStaffData("/api/admin/outbox"));
$("ticketsBtn").addEventListener("click", () => showStaffData("/api/admin/tickets"));
api("/api/me").then(showApp).catch(() => {});
