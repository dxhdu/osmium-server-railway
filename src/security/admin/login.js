const sessionKey = "osmium-admin-session";
const login = document.getElementById("login-view");
const form = document.getElementById("login-form");
const button = document.getElementById("login-submit");
const status = document.getElementById("login-status");
const tokenField = document.getElementById("token");
const loginTitle = document.title;

function report(error) {
  status.textContent = `错误码 ${/^AP-\d{3}$/.test(error?.message) ? error.message : "AP-000"}`;
  status.setAttribute("data-error", "");
}

async function checkedFetch(path, init) {
  const response = await fetch(path, init);
  if (!response.ok) throw new Error(`AP-${response.status}`);
  return response;
}

async function enter(session) {
  const headers = { Authorization: `Bearer ${session}` };
  const authorizedFetch = (path, init = {}) => checkedFetch(path, {
    ...init, headers: { ...init.headers, ...headers }
  });
  const [state, page, script, style] = await Promise.all([
    authorizedFetch("/api/session").then(response => response.json()),
    authorizedFetch("/workspace").then(response => response.text()),
    authorizedFetch("/workspace.js").then(response => response.blob()),
    authorizedFetch("/workspace.css").then(response => response.blob())
  ]);
  const moduleUrl = URL.createObjectURL(script);
  const styleUrl = URL.createObjectURL(style);
  const link = Object.assign(document.createElement("link"), { rel: "stylesheet", href: styleUrl });
  const template = document.createElement("template");
  template.innerHTML = page;
  const workspace = template.content.firstElementChild;
  try {
    const [module] = await Promise.all([
      import(moduleUrl),
      new Promise((resolve, reject) => {
        link.onload = resolve;
        link.onerror = reject;
        document.head.append(link);
      })
    ]);
    document.body.append(workspace);
    function exit() {
      sessionStorage.removeItem(sessionKey);
      workspace.remove();
      link.remove();
      login.hidden = false;
      document.title = loginTitle;
      tokenField.focus();
    }
    module.mount({ root: workspace, state, request: authorizedFetch, exit });
    sessionStorage.setItem(sessionKey, session);
    login.hidden = true;
    document.title = "Osmium 管理平台";
  } catch (error) {
    workspace?.remove();
    link.remove();
    throw error;
  } finally {
    URL.revokeObjectURL(moduleUrl);
    URL.revokeObjectURL(styleUrl);
  }
}

form.addEventListener("submit", async event => {
  event.preventDefault();
  button.disabled = true;
  status.textContent = "";
  const token = tokenField.value;
  tokenField.value = "";
  try {
    const response = await checkedFetch("/api/login", {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ token })
    });
    const { session } = await response.json();
    sessionStorage.setItem(sessionKey, session);
    await enter(session);
  } catch (error) {
    report(error);
  } finally {
    button.disabled = false;
  }
});

const session = sessionStorage.getItem(sessionKey);
if (session) {
  enter(session).catch(error => {
    if (error.message === "AP-401") sessionStorage.removeItem(sessionKey);
    else report(error);
  }).finally(() => { button.disabled = false; });
} else {
  button.disabled = false;
}
window.addEventListener("pageshow", event => { if (event.persisted) location.reload(); });
