const byId = id => document.getElementById(id);
const form = byId("auth-form");
const button = byId("submit");
const sendCode = byId("send-code");
const tabs = byId("auth-tabs").querySelectorAll("button[data-mode]");
const modes = {
  login: { title: "登录", intro: "使用贡献者账户登录。", path: "login" },
  register: { title: "注册", intro: "创建贡献者账户。", path: "register", success: "注册成功，请登录。" },
  reset: { title: "重置密码", intro: "使用注册邮箱验证身份并设置新密码。", path: "password-reset/confirm", success: "密码已重置，请重新登录。" }
};
let mode = "login";
let captchaId;
let verifyEmail = true;
let captchaScript;
let verifying = false;

function showMessage(text, error = false) {
  const status = byId("auth-message");
  status.textContent = text;
  status.toggleAttribute("data-error", error);
}

async function request(path, input) {
  const options = input === undefined ? {} : {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(input)
  };
  const response = await fetch("/api/" + path, options);
  if (!response.ok) {
    const error = [400, 429].includes(response.status) ? await response.json().catch(() => null) : null;
    const code = error?.code;
    throw new Error(code === "CP-4026" || code === "CP-1015" ? code : "CP-" + response.status);
  }
  return response.json();
}

function showError(error) {
  if (error?.message === "CP-4026") return showMessage("今日注册用户已达上限", true);
  if (error?.message === "CP-1015") return showMessage("密码不能与邮箱相同。", true);
  showMessage(`错误码${/^CP-\d{3}$/.test(error?.message) ? error.message : "CP-000"}`, true);
}

function loadCaptchaScript() {
  if (typeof window.initGeetest4 === "function") return Promise.resolve();
  return captchaScript ??= new Promise((resolve, reject) => {
    const script = document.createElement("script");
    script.src = "https://static.geetest.com/v4/gt4.js";
    const fail = () => {
      clearTimeout(deadline);
      script.remove();
      reject(new Error("CP-503"));
    };
    const deadline = setTimeout(fail, 12000);
    script.onload = () => {
      if (typeof window.initGeetest4 !== "function") return fail();
      clearTimeout(deadline);
      resolve();
    };
    script.onerror = fail;
    document.head.append(script);
  }).catch(error => {
    captchaScript = undefined;
    throw error;
  });
}

async function verifyHuman() {
  if (!captchaId) throw new Error("CP-503");
  if (verifying) throw new Error("CP-429");
  verifying = true;
  try {
    await loadCaptchaScript();
    return await new Promise((resolve, reject) => {
      let widget;
      let settled = false;
      const finish = (proof, code = "CP-403") => {
        if (settled) return;
        settled = true;
        clearTimeout(deadline);
        try { widget?.destroy(); } catch {}
        if (proof?.lot_number) resolve(proof);
        else reject(new Error(code));
      };
      const deadline = setTimeout(() => finish(null, "CP-503"), 120000);
      try {
        window.initGeetest4({ captchaId, product: "bind", language: "zho" }, instance => {
          if (settled) return instance.destroy();
          widget = instance;
          instance.onSuccess(() => finish(instance.getValidate()));
          instance.onError(() => finish(null, "CP-503"));
          instance.onClose(() => finish(null));
          instance.onReady(() => { if (!settled) instance.showCaptcha(); });
        });
      } catch { finish(null, "CP-503"); }
    });
  } finally {
    verifying = false;
  }
}

function changeMode(next) {
  if (next !== mode) {
    form.elements.password.value = "";
    form.elements.code.value = "";
  }
  mode = next;
  const { title, intro } = modes[mode];
  const needsCode = mode === "reset" || (mode === "register" && verifyEmail);
  byId("auth-title").textContent = title;
  byId("intro").textContent = intro;
  byId("password-label").textContent = mode === "reset" ? "新密码" : "密码";
  for (const tab of tabs) tab.setAttribute("aria-pressed", String(tab.dataset.mode === mode));
  byId("verification").hidden = !needsCode;
  form.elements.code.required = needsCode;
  form.elements.code.disabled = !needsCode;
  form.elements.password.autocomplete = mode === "login" ? "current-password" : "new-password";
  button.textContent = title;
  showMessage("");
}

function setBusy(busy) {
  button.disabled = sendCode.disabled = busy || !captchaId;
  for (const tab of tabs) tab.disabled = busy;
}

for (const tab of tabs) tab.onclick = () => changeMode(tab.dataset.mode);
sendCode.onclick = async () => {
  if (sendCode.disabled || !form.elements.email.reportValidity()) return;
  const email = form.elements.email.value;
  const reset = mode === "reset";
  setBusy(true);
  try {
    await request(reset ? "password-reset/send-code" : "send-code", { email, captcha: await verifyHuman() });
    showMessage(reset ? "若该邮箱已注册，你将收到验证码。" : "请检查邮箱中的验证码。");
  } catch (error) {
    showError(error);
  } finally {
    setBusy(false);
  }
};

form.onsubmit = async event => {
  event.preventDefault();
  if (button.disabled) return;
  const { path, success } = modes[mode];
  const input = Object.fromEntries(new FormData(form));
  if (mode !== "login" && input.password.normalize("NFKC").trim().toLowerCase() ===
      input.email.normalize("NFKC").trim().toLowerCase()) {
    showError(new Error("CP-1015"));
    form.elements.password.focus();
    return;
  }
  setBusy(true);
  showMessage("");
  try {
    input.captcha = await verifyHuman();
    await request(path, input);
    if (mode === "login") {
      form.reset();
      location.replace("/workspace");
      return;
    }
    changeMode("login");
    showMessage(success);
    form.elements.password.focus();
  } catch (error) {
    showError(error);
  } finally {
    setBusy(false);
  }
};

request("config").then(config => {
  captchaId = config.captchaId;
  verifyEmail = config.verifyEmail === true;
  byId("register-tab").hidden = !config.canRegister;
  byId("reset-tab").hidden = !config.canResetPassword;
  byId("auth-tabs").hidden = !config.canRegister && !config.canResetPassword;
  if (!captchaId) throw new Error("CP-503");
  setBusy(false);
}).catch(showError);
