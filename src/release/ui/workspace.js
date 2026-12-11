import { api, button, byId, element, errorCode, field, notice, verifyHuman, verifyPublication } from "./common.js";
import { check, details, displayDate, form, section, select } from "./forms.js";
import { announcementPage, kinds, limitsPage, routePage, versionPage } from "./publishing.js";
import { artifactVersionLink, bindingPage, statuses, storagePage, watchProgress } from "./storage.js";

const content = byId("content");
const status = byId("status");
const navigation = byId("navigation");
let state;
let pageVersion = 0;

const show = (text, error) => notice(status, text, error);
const isAdmin = () => state.account.role === "admin";
const group = (title, icon, render, administrator = false) => ({ title, icon, render, administrator });
const pages = {
  versions: group("版本更新", "M16.5 8a6.8 6.8 0 0 0-11.6-2.9L3 7m0-4v4h4m-3.5 5a6.8 6.8 0 0 0 11.6 2.9l1.9-1.9m0 4v-4h-4", async params => {
    const id = params.get("artifact");
    const artifact = id ? await api("r2/artifact?id=" + encodeURIComponent(id)) : undefined;
    return versionPage(state, action, submit, artifact);
  }),
  limits: group("版本限制", "M10 2.5 16 5v4.5c0 3.6-2.5 6-6 8-3.5-2-6-4.4-6-8V5zm-2.5 7h5",
    () => limitsPage(state, action, submit)),
  routes: group("版本路由", "M3 10h4m0 0c3 0 3-5 6-5h4m-10 5c3 0 3 5 6 5h4m-2-12 2 2-2 2m0 6 2 2-2 2",
    () => routePage(state, action, submit)),
  announcements: group("推送公告", "M4 11V7l10-3v10L4 11zm2 1 1 4h2l-1-3m8-6 1-.5M16 10l1 .5",
    () => announcementPage(state, action, submit)),
  approvals: group("审批与记录", "M7 4H5a1 1 0 0 0-1 1v11a1 1 0 0 0 1 1h10a1 1 0 0 0 1-1V5a1 1 0 0 0-1-1h-2M7 3h6v3H7zm0 8 2 2 4-4",
    requestPage),
  storage: group("R2文件", "M3 15V5a1 1 0 0 1 1-1h4l2 2h6a1 1 0 0 1 1 1v8a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1Z",
    () => storagePage(state, action, show, isAdmin())),
  collaborators: group("协作者", "M8.5 10a3 3 0 1 0 0-6 3 3 0 0 0 0 6Zm-5 6v-1a5 5 0 0 1 10 0v1m.5-11a2.5 2.5 0 0 1 0 5m1 2a4 4 0 0 1 2 3.5",
    accountsPage, true),
  policy: group("审批设置", "M4 5h12M4 10h12M4 15h12M7 3v4m6 1v4m-6 1v4", policyPage, true),
  bucket: group("R2存储桶", "M4 5c0-1.4 2.7-2.5 6-2.5s6 1.1 6 2.5-2.7 2.5-6 2.5S4 6.4 4 5Zm0 0v10c0 1.4 2.7 2.5 6 2.5s6-1.1 6-2.5V5M4 10c0 1.4 2.7 2.5 6 2.5s6-1.1 6-2.5",
    () => bindingPage(state, action, refresh), true),
  audit: group("审计日志", "M5 3h10a1 1 0 0 1 1 1v12a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1Zm2 4h6m-6 3h6m-6 3h4",
    auditPage, true),
  account: group("我的账户", "M10 9.5a3 3 0 1 0 0-6 3 3 0 0 0 0 6ZM4 17v-1a6 6 0 0 1 12 0v1", accountPage)
};

function sidebarIcon(path) {
  const namespace = "http://www.w3.org/2000/svg";
  const icon = document.createElementNS(namespace, "svg");
  for (const [name, value] of Object.entries({
    viewBox: "0 0 20 20",
    fill: "none",
    stroke: "currentColor",
    "stroke-width": "1.4",
    "stroke-linecap": "round",
    "stroke-linejoin": "round",
    "aria-hidden": "true"
  })) icon.setAttribute(name, value);
  const shape = document.createElementNS(namespace, "path");
  shape.setAttribute("d", path);
  icon.append(shape);
  return icon;
}

async function action(control, run) {
  if (control.disabled) return;
  control.disabled = true;
  show("");
  try { await run(); }
  catch (error) { show(`错误码${errorCode(error)}`, true); }
  finally { control.disabled = false; }
}

async function refresh(message = "") {
  const snapshot = await api("workspace");
  state = snapshot;
  byId("account").textContent = snapshot.account.email;
  await render();
  if (message) show(message);
}

async function render() {
  const sequence = ++pageVersion;
  const [requested, params] = location.hash.slice(1).split("?", 2);
  const choices = Object.entries(pages).filter(([, page]) => isAdmin() || !page.administrator);
  const [name, page] = choices.find(([id]) => id === requested) ?? choices[0];
  navigation.replaceChildren(...choices.map(([id, item]) => element("a", {
    href: "#" + id, "aria-current": id === name ? "page" : undefined
  }, sidebarIcon(item.icon), item.title)));
  byId("page-title").textContent = page.title;
  show("");
  content.replaceChildren();
  try {
    const view = await page.render(new URLSearchParams(params));
    if (sequence === pageVersion) content.replaceChildren(...[view].flat());
  } catch (error) {
    if (sequence === pageVersion) show(`错误码${errorCode(error)}`, true);
  }
}

async function submit(input) {
  const verify = input.kind === "version" || input.kind === "announcement" ? verifyPublication : verifyHuman;
  const result = await api("requests", { ...input, captcha: await verify(state.captchaId) });
  await refresh(result.status === "pending" ? "变更已提交，等待管理员审批。" : "变更已发布。");
}

async function requestPage() {
  const rows = element("div", { className: "rows" });
  let pending = isAdmin();
  const switchList = button(pending ? "查看全部" : "只看待审批", event => void action(event.currentTarget, async () => {
    pending = !pending;
    event.currentTarget.textContent = pending ? "查看全部" : "只看待审批";
    await list();
  }));
  await list();
  return section("变更记录", element("div", { className: "actions" }, switchList), rows);

  async function list(before) {
    const query = new URLSearchParams({ pending: pending ? "1" : "0", ...(before ? { before: String(before) } : {}) });
    const result = await api("requests?" + query);
    const listing = result.items.map(requestRow);
    if (!listing.length) listing.push(element("p", { className: "muted" }, "暂无记录。"));
    if (result.next) listing.push(button("下一页", event => void action(event.currentTarget, () => list(result.next))));
    rows.replaceChildren(...listing);
    for (const item of rows.querySelectorAll("[data-upload-id]")) {
      const draw = value => {
        const progress = value.status === "uploading" && value.size ? ` ${Math.floor((value.progress ?? 0) / value.size * 100)}%` : "";
        item.textContent = value.phase === "processing" ? "正在生成更新分片" :
          `${statuses[value.status] ?? value.status}${progress}${value.result?.code ? ` ${value.result.code}` : ""}`;
        if (value.status === "applied" && item.hasAttribute("data-artifact-upload")) {
          item.closest(".row")?.append(artifactVersionLink(item.dataset.uploadId));
        }
      };
      setTimeout(() => watchProgress(item.dataset.uploadId, draw, () => item.isConnected), 1000);
    }
  }

  function requestRow(item) {
    const artifact = item.data.artifact;
    const track = item.kind === "upload" && (["queued", "uploading"].includes(item.status) || (artifact && item.status === "pending"));
    const state = element("span", { "data-upload-id": track ? item.id : undefined, "data-artifact-upload": Boolean(artifact) },
      `${statuses[item.status] ?? item.status}${item.result?.code ? ` ${item.result.code}` : ""}`);
    const row = element("div", { className: "row" },
      element("div", { className: "row-title" }, element("strong", {}, item.data.package ?
        `Windows ${item.data.package.arch}更新包` : artifact ? `${artifact.platform === "android" ? "Android" : "macOS"}发布包` : kinds[item.kind]), state),
      element("span", { className: "muted" }, `${item.author} / ${displayDate(item.created_at)}`),
      item.kind === "upload" ? element("p", {}, item.data.object) : null, details("变更详情", item.data));
    if (artifact && item.status === "applied") row.append(artifactVersionLink(item.id));
    if (isAdmin() && item.status === "pending") {
      const decision = (label, value, style) => button(label, event => void action(event.currentTarget, async () => {
        if (!window.confirm(`确定${label}这项变更？`)) return;
        const result = await api("requests/review", { id: item.id, decision: value });
        await list();
        if (result.kind === "upload" && value === "approve" && pending) {
          pending = false;
          switchList.textContent = "只看待审批";
          await list();
        }
        show(value === "approve" ? "审批已通过。" : "变更已拒绝。");
      }), { className: style });
      row.append(element("div", { className: "actions" }, decision("批准", "approve", "primary"), decision("拒绝", "reject", "danger")));
    }
    return row;
  }
}

async function accountsPage() {
  const records = element("div", { className: "rows" });
  const create = form([field("电子邮箱", "email", { type: "email", maxlength: 254, required: true }),
    field("初始密码（可选）", "password", { type: "password", minlength: 12, maxlength: 128, autocomplete: "new-password" })],
  "创建协作者", async (node, values) => {
    await api("accounts", Object.fromEntries(values));
    node.reset();
    await load();
    show("协作者已创建，请使用其邮箱登录并设置密码。");
  }, action);
  await load();
  return [section("创建协作者", create), section("发布账户与目录权限", records)];

  async function load(before) {
    const result = await api("accounts" + (before ? "?before=" + before : ""));
    const rows = result.items.map(row);
    if (result.next) rows.push(button("下一页", event => void action(event.currentTarget, () => load(result.next))));
    records.replaceChildren(...rows);
  }
  function row(account) {
    const output = element("div", { className: "row" }, element("div", { className: "row-title" },
      element("strong", {}, account.email), element("span", {}, account.role === "admin" ? "管理员" : "协作者")),
      element("p", { className: "muted" }, `${account.disabled ? "已禁用" : account.active ? "已激活" : "待激活"} / ${account.twoFactor ? "已启用两步验证" : "未启用两步验证"}`));
    if (account.role === "admin") return output;
    const toggle = button(account.disabled ? "启用账户" : "禁用账户", event => void action(event.currentTarget, async () => {
      if (!account.disabled && !window.confirm(`确定禁用${account.email}？`)) return;
      await api("accounts/status", { id: account.id, disabled: !account.disabled });
      await load();
    }), { className: account.disabled ? "" : "danger" });
    output.append(element("div", { className: "actions" }, toggle));
    if (!state.r2) return output;
    const assigned = element("ul", { className: "links" }, account.grants.map(grant => element("li", {},
      `${grant.prefix} / ${grant.mode === "read" ? "只读" : grant.auto ? "读写，免审批" : "读写，需审批"}`)));
    const grantForm = form([field("目录前缀", "prefix", { required: true, maxlength: 512, placeholder: "releases/windows/" }),
      select("权限", "mode", [["read", "只读"], ["write", "读写"], ["remove", "移除该目录规则"]]),
      check("此目录的写入免审批", "auto")], "保存目录权限", async (_, values) => {
      await api("r2/grants", { id: account.id, prefix: values.get("prefix"), mode: values.get("mode"), auto: values.has("auto") });
      await load();
      show("目录权限已保存。");
    }, action);
    output.append(element("details", {}, element("summary", {}, `目录权限（${account.grants.length}）`), assigned, grantForm));
    return output;
  }
}

function policyPage() {
  const choices = Object.entries(kinds).filter(([key]) => key !== "upload");
  return section("协作者免审批操作", form(choices.map(([key, title]) => check(title, key, state.policy.value.includes(key))),
    "保存审批设置", async (_, values) => {
      await api("approval-policy", { revision: state.policy.revision, kinds: choices.map(([key]) => key).filter(key => values.has(key)) });
      await refresh("审批设置已保存。");
    }, action));
}

async function auditPage() {
  const rows = element("div", { className: "rows" });
  await load();
  return section("操作与登录记录", rows);

  async function load(before) {
    const data = await api("audit" + (before ? "?before=" + before : ""));
    const entries = data.items.map(item => element("div", { className: "row" },
      element("div", { className: "row-title" }, element("strong", {}, item.event),
        element("span", {}, `${displayDate(item.at)} / ${item.status}`)),
      element("p", { className: "muted" }, [item.details.email ?? item.actor, item.details.ip].filter(Boolean).join(" / ")),
      details("详细信息", item.details)));
    if (!entries.length) entries.push(element("p", { className: "muted" }, "暂无记录。"));
    if (data.next) entries.push(button("下一页", event => void action(event.currentTarget, () => load(data.next))));
    rows.replaceChildren(...entries);
  }
}

function accountPage() {
  const twoFactor = state.account.twoFactor;
  const editor = element("div", { className: "section-body" });
  const codeInput = () => field("验证器验证码", "code", { inputmode: "numeric", pattern: "[0-9]{6}", maxlength: 6, required: true, autocomplete: "one-time-code" });
  if (!isAdmin() && twoFactor) editor.append(form([codeInput()], "停用两步验证", async (_, values) => {
    await api("auth/totp/disable", { code: values.get("code") });
    await refresh("两步验证已停用。");
  }, action));
  if (!twoFactor) editor.append(button("设置两步验证", event => void action(event.currentTarget, async () => {
    const result = await api("auth/totp/start", {});
    editor.replaceChildren(element("p", {}, "在验证器中添加此密钥，再输入当前的6位验证码。"),
      element("p", {}, element("code", {}, result.secret)), element("a", { href: result.uri }, "打开验证器"),
      form([codeInput()], "启用两步验证", async (_, values) => {
        await api("auth/totp/enable", { code: values.get("code") });
        await refresh("两步验证已启用。");
      }, action));
  })));
  return section("账户安全", element("p", {}, state.account.email),
    element("p", { className: "muted" }, twoFactor ? "已启用两步验证" : "未启用两步验证"), editor);
}

byId("logout").onclick = event => void action(event.currentTarget, async () => {
  await api("auth/logout", {});
  location.replace("/release/");
});

async function presence() {
  if (document.visibilityState !== "visible") return;
  try { await api("presence", {}); }
  catch (error) { if (errorCode(error) === "RP-401") location.replace("/release/"); }
}

addEventListener("hashchange", () => { if (state) void render(); });
document.addEventListener("visibilitychange", () => { if (state) void presence(); });
refresh().then(() => {
  void presence();
  setInterval(presence, 25000);
}).catch(error => {
  if (errorCode(error) === "RP-401") location.replace("/release/");
  else show(`错误码${errorCode(error)}`, true);
});
