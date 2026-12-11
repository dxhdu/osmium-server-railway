import { api, button, byId, element, errorCode, field, notice, verifyHuman } from "./common.js";

const panel = byId("auth-panel");
const status = byId("status");
const emailMode = byId("email-mode");
const passwordMode = byId("password-mode");
const redirectToApprovals = new URLSearchParams(location.search).get("next") === "approvals";
let mode = "email";
let state;
let email = "";
let challenge;
let busy = false;

const password = (name, current = false) => field(current ? "初始密码" : "密码", name, {
  type: "password", minlength: 12, maxlength: 128, required: true,
  autocomplete: current || state.stage === "anonymous" ? "current-password" : "new-password"
});

const codeField = text => field(text, "code", { inputmode: "numeric", pattern: "[0-9]{6}", maxlength: 6,
  autocomplete: "one-time-code", required: true });

async function act(operation) {
  if (busy) return;
  busy = true;
  const controls = [...panel.querySelectorAll("button"), emailMode, passwordMode];
  for (const control of controls) control.disabled = true;
  notice(status);
  try { await operation(); }
  catch (error) { notice(status, `错误码${errorCode(error)}`, true); }
  finally {
    for (const control of controls) control.disabled = false;
    busy = false;
  }
}

function form(children, submit, onSubmit) {
  const node = element("form", { className: "form-stack", method: "post" }, children,
    button(submit, null, { type: "submit", className: "primary" }));
  node.onsubmit = event => {
    event.preventDefault();
    const data = Object.fromEntries(new FormData(node));
    void act(() => onSubmit(data));
  };
  return node;
}

function setMode(next) {
  if (busy) return;
  email = panel.querySelector('input[name="email"]')?.value || email;
  mode = next;
  notice(status);
  render();
}

emailMode.onclick = () => setMode("email");
passwordMode.onclick = () => setMode("password");

function render() {
  byId("methods").hidden = state.stage !== "anonymous";
  if (state.stage === "ready") return location.replace(new URL("./workspace" + (redirectToApprovals ? "#approvals" : ""), import.meta.url));
  if (state.stage === "anonymous") {
    byId("title").textContent = "登录";
    emailMode.setAttribute("aria-pressed", String(mode === "email"));
    passwordMode.setAttribute("aria-pressed", String(mode === "password"));
    const emailField = field("电子邮箱", "email", { type: "email", value: email, maxlength: 254, autocomplete: "username", required: true });
    const emailInput = emailField.querySelector("input");
    const fields = [emailField];
    if (mode === "email") {
      fields.push(button("发送邮箱验证码", () => {
        if (!emailInput.reportValidity()) return;
        void act(async () => {
          email = emailInput.value;
          const result = await api("auth/email", { email, captcha: await verifyHuman(state.captchaId) });
          challenge = { id: result.challenge, email: email.trim().toLowerCase() };
          notice(status, "请求已提交，请查收验证码。");
          panel.querySelector('input[name="code"]').focus();
        });
      }, { id: "send-code" }), codeField("邮箱验证码"));
    } else fields.push(password("password"));
    panel.replaceChildren(form(fields, "登录", async input => {
      email = input.email;
      if (mode === "email" && challenge?.email !== email.trim().toLowerCase()) throw new Error("RP-401");
      state = await api("auth/login", { ...input, method: mode, challenge: mode === "email" ? challenge.id : undefined,
        captcha: await verifyHuman(state.captchaId) });
      render();
    }));
    return;
  }
  const back = button("返回登录", () => void act(async () => { await api("auth/logout", {}); location.reload(); }));
  if (state.stage === "password") {
    byId("title").textContent = "设置密码";
    const fields = [];
    if (state.initialPassword) fields.push(password("initialPassword", true));
    fields.push(password("password"));
    panel.replaceChildren(form(fields, "保存并继续", async data => {
      state = await api("auth/password", data);
      render();
    }), back);
    return;
  }
  const enrolling = state.stage === "enroll";
  byId("title").textContent = enrolling ? "设置两步验证" : "两步验证";
  if (enrolling) {
    panel.replaceChildren(button("显示验证器密钥", () => void act(async () => {
      const result = await api("auth/totp/start", {});
      panel.replaceChildren(element("p", {}, "在验证器中添加此密钥，再输入当前的6位验证码。"),
        element("p", {}, element("code", {}, result.secret)),
        element("p", {}, element("a", { href: result.uri }, "打开验证器")),
        form([codeField("验证器验证码")], "启用并登录", verifySecondFactor), back);
    })), back);
  } else panel.replaceChildren(form([codeField("验证器验证码")], "登录", verifySecondFactor), back);

  async function verifySecondFactor(data) {
    state = await api(enrolling ? "auth/totp/enable" : "auth/totp/verify", data);
    render();
  }
}

api("auth/state").then(result => { state = result; render(); })
  .catch(error => notice(status, `错误码${errorCode(error)}`, true));
