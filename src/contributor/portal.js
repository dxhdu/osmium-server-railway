const get = id => document.getElementById(id);
const make = (tag, text, className) => {
  const el = document.createElement(tag);
  if (text !== undefined) el.textContent = text;
  if (className) el.className = className;
  return el;
};
const number = new Intl.NumberFormat("zh-CN");
const time = new Intl.DateTimeFormat("zh-CN", { dateStyle: "short", timeStyle: "medium", timeZone: "Asia/Shanghai" });
const connectionLabel = { online: "在线", offline: "离线", connecting: "接入中", pending: "待接入" };
const routeLabel = node => ({ available: "可分配", paused: "临时下线", degraded: "暂缓分配",
  probing: "恢复观察中", unavailable: "暂不可分配", offline: "未分配" })[node.health] ?? "—";
const forwardingLabel = node => ({ traffic: "转发中", idle: "有用户，当前无流量", empty: "暂无用户" })[node.forwarding] ?? "—";
const relayRevisionLabel = node => node.relayRevision == null ? "未上报" : String(node.relayRevision);
const tiers = { entry: "基础", standard: "标准", high: "高带宽" };
const auditKinds = { online: "节点上线", offline: "节点离线", login: "账户登录", logout: "退出登录",
  login_failed: "登录失败", account_registered: "账户注册", account_created_by_admin: "账户创建",
  password_reset: "密码重置", node_created: "创建节点",
  node_removed: "移除节点", node_expired: "节点超时未上线自动移除", node_offline_expired: "节点离线三天后自动移除", credential_rotated: "轮换接入密码",
  bandwidth_limit_changed: "调整带宽上限", node_settings_changed: "编辑节点设置",
  node_paused: "临时下线", node_resumed: "恢复分配" };
const page = document.body.dataset.page;
const pendingPause = new Set();
let config = {}, selectedNode, currentCredential, updatedNodeConfig, loaded, geetestScript, verifyingHuman = false, refreshing = false;
let codeCooldownTimer, codeCooldownUntil = 0;
const widgets = new Map();
const displayError = err => /^错误码 CP-\d{3}$/.test(err?.message) ? err.message : "错误码 CP-000";

async function api(path, data) {
  let response, result;
  try {
    response = await fetch(`/api/${path}`, data === undefined ? {} : {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(data)
    });
    result = await response.json();
  } catch {
    throw new Error(`错误码 CP-${response?.status ?? "000"}`);
  }
  if (response.status === 401) location.replace("/");
  if (!response.ok) throw new Error(`错误码 ${/^CP-\d{3}$/.test(result?.code) ? result.code : `CP-${response.status}`}`);
  return result;
}

function size(value, unit) {
  const scale = unit === "B" ? 1024 : 1000;
  const prefix = unit === "B" ? ["", "Ki", "Mi", "Gi", "Ti"] : ["", "k", "M", "G", "T"];
  let i = 0;
  while (value >= scale && i < prefix.length - 1) { value /= scale; i++; }
  return `${value.toLocaleString("zh-CN", { maximumFractionDigits: 1 })} ${prefix[i]}${unit}`;
}

function table(target, headers, rows) {
  if (!rows.length) return target.replaceChildren(make("p", "暂无数据", "empty"));
  const el = make("table"), head = el.createTHead().insertRow(), body = el.createTBody();
  for (const header of headers) {
    const th = make("th", header);
    th.scope = "col";
    head.append(th);
  }
  for (const row of rows) {
    const tr = body.insertRow();
    for (const value of row) {
      const cell = make("td");
      if (value instanceof Node) cell.append(value);
      else cell.textContent = value;
      tr.append(cell);
    }
  }
  target.replaceChildren(el);
}

function drawMetrics(target, metrics) {
  target.replaceChildren(...metrics.map(([name, value, detail]) => {
    const cell = make("div");
    cell.append(make("dt", name), make("dd", value));
    if (detail) cell.append(make("dd", detail, "metric-detail"));
    return cell;
  }));
}

function drawOverview(stats) {
  const t = stats.totals;
  const stages = t.attemptFailures;
  const failures = stages ? [
    `准备 ${number.format(stages.prepare)}`,
    `接入 ${number.format(stages.connect)}`,
    `已连接后中断 ${number.format(stages.interrupted)}`
  ] : [];
  const earlier = stages ? t.failed - stages.prepare - stages.connect - stages.interrupted : 0;
  if (earlier > 0) failures.push(`未分类 ${number.format(earlier)}`);
  failures.push(`未分配 ${number.format(t.unassigned)}`);
  drawMetrics(get("totals"), [
    ["在线中转用户", number.format(t.activeUsers)],
    ["心跳在线节点", `${number.format(t.online)} / ${number.format(t.available + t.unavailable)}`,
      `${number.format(t.available)} 个可分配新连接`],
    ["实时入口", size(t.inBps, "bit/s")], ["实时出口", size(t.outBps, "bit/s")],
    ["今日中转流量", size(t.ingress + t.egress, "B")],
    ["今日节点通道成功 / 失败", `${number.format(t.succeeded)} / ${number.format(t.failed)}`,
      failures.join(" / ")]
  ]);
  table(get("public-nodes"), ["节点名称", "地区", "运营商", "等级", "运行版本", "心跳", "新连接分配", "转发状态", "用户", "入口", "出口"],
    stats.publicNodes.map(n => [make("span", n.name ?? n.label, "global-node-name"), n.region, n.isp, tiers[n.tier] ?? "—", relayRevisionLabel(n),
      make("span", connectionLabel[n.connection], n.connection === "online" ? "mark online" : "mark"),
      routeLabel(n), forwardingLabel(n), n.activeUsers, size(n.inBps, "bit/s"), size(n.outBps, "bit/s")]));
}

function drawConnections(stats) {
  for (const type of ["regions", "networks"]) {
    table(get(type), [type === "regions" ? "地区" : "运营商", "通道成功", "通道失败", "未分配"],
      stats[type].map(n => [n.name, number.format(n.succeeded), number.format(n.failed), number.format(n.unassigned)]));
  }
}

const percent = value => Number.isFinite(value) ? `${number.format(value)}%` : "—";

function drawNodes(nodes) {
  const nodeList = nodes.map(n => {
    const card = make("article", undefined, "node"), action = make("button", "移除", "danger");
    const status = [connectionLabel[n.connection], routeLabel(n), tiers[n.tier]].filter(Boolean).join(" / ");
    card.append(make("h3", n.name), make("p", status, n.connection === "online" ? "good" : "muted"),
      make("p", `${n.hostname ?? n.ip}${n.ddns ? "（DDNS）" : ""} · 管理 ${n.managementPort} · 用户 ${n.userPort}`),
      make("p", `实时用户 ${n.activeUsers} · 今日用户 ${n.dailyUsers} · 本月用户 ${n.monthlyUsers}`),
      make("p", `入口 ${size(n.inBps, "bit/s")} · 出口 ${size(n.outBps, "bit/s")}`),
      make("p", `CPU ${percent(n.cpuPercent)} · 内存 ${percent(n.memoryPercent)}`),
      make("p", `今日通道成功 ${number.format(n.today.succeeded)} · 失败 ${number.format(n.today.failed)} · 流量 ${size(n.today.ingress + n.today.egress, "B")}`),
      make("p", "运行版本 " + relayRevisionLabel(n)),
      make("p", n.pingMs === null ? n.id : `${n.id} · 主服务 RTT ${n.pingMs} ms`));
    if (n.speed.length) {
      const samples = make("ul");
      for (const s of n.speed) samples.append(make("li",
        `${s.region} / ${s.isp} · ${Math.round(s.latencyMs)} ms · ${s.mbps.toFixed(1)} Mbit/s`));
      card.append(samples);
    }
    action.addEventListener("click", () => {
      selectedNode = n.id;
      get("remove-name").textContent = n.name;
      get("remove-form").reset();
      message(get("remove-form"), "");
      get("remove").showModal();
    });
    const edit = make("button", "编辑");
    edit.type = "button";
    edit.onclick = () => {
      selectedNode = n.id;
      const form = get("edit-node-form");
      form.hidden = false;
      updatedNodeConfig = undefined;
      get("updated-node-config").hidden = true;
      get("copy-node-settings").textContent = "复制接入设置";
      form.elements.name.value = n.name;
      form.elements.ip.value = n.hostname ?? n.ip;
      form.elements.ddns.checked = n.ddns;
      form.elements.managementPort.value = n.managementPort;
      form.elements.userPort.value = n.userPort;
      form.elements.uploadLimitMbps.value = n.uploadLimitMbps;
      form.elements.downloadLimitMbps.value = n.downloadLimitMbps;
      message(form, "");
      get("node-editor").showModal();
    };
    const pause = make("button", "临时下线", "pause-switch");
    pause.type = "button";
    pause.setAttribute("role", "switch");
    pause.setAttribute("aria-checked", String(n.paused));
    pause.disabled = pendingPause.has(n.id);
    pause.onclick = () => void setPaused(n, pause);
    card.append(make("p", `上行上限 ${n.uploadLimitMbps} Mbit/s · 下行上限 ${n.downloadLimitMbps} Mbit/s`));
    if (n.unconnectedExpiresAt) {
      card.append(make("p", `尚未上线 · 若未上线将于 ${time.format(n.unconnectedExpiresAt)} 自动删除`, "muted"));
    }
    const actions = make("div", undefined, "actions");
    actions.append(pause, edit, action);
    card.append(actions);
    return card;
  });
  get("own-nodes").replaceChildren(...(nodeList.length ? nodeList : [make("p", "尚未创建节点", "empty")]));
}

async function setPaused(node, button) {
  pendingPause.add(node.id);
  button.disabled = true;
  const status = get("node-action-status");
  status.hidden = true;
  try {
    await api("nodes/pause", { id: node.id, paused: !node.paused });
    button.setAttribute("aria-checked", String(!node.paused));
  } catch (err) {
    status.textContent = displayError(err);
    status.hidden = false;
  } finally {
    pendingPause.delete(node.id);
    button.disabled = false;
    void update();
  }
}

async function update() {
  if (refreshing) return;
  refreshing = true;
  try {
    let observedAt = Date.now();
    if (page === "activity") {
      const { records } = await api("audit");
      table(get("audit"), ["时间（北京时间）", "操作", "节点"], records.map(r => [time.format(r.at), auditKinds[r.kind] ?? "其他操作", r.node ?? "—"]));
    } else {
      const stats = await api("stats");
      observedAt = stats.at;
      if (page === "observations") await drawObservations(stats);
      if (page === "overview") drawOverview(stats);
      if (page === "connections") drawConnections(stats);
      if (page === "nodes") drawNodes(stats.nodes);
      if (page === "map") {
        get("db-ip-credit").hidden = stats.geoAttribution !== "db-ip";
        refreshNodeMap(stats.nodes, stats.mapGroups);
      }
    }
    const updated = get("updated");
    updated.dataset.at = String(observedAt);
    updated.textContent = `更新于 ${time.format(observedAt)}`;
  } catch (err) {
    const updated = get("updated");
    const last = Number(updated.dataset.at);
    updated.textContent = last ? `${displayError(err)} / 上次更新 ${time.format(last)}` : displayError(err);
  } finally { refreshing = false; }
}

function message(form, text) {
  const status = form.querySelector(".message");
  status.textContent = text;
  status.toggleAttribute("data-error", text.startsWith("错误码"));
}

function loadGeetestScript() {
  if (typeof window.initGeetest4 === "function") return Promise.resolve();
  return geetestScript ??= new Promise((resolve, reject) => {
    const script = make("script");
    script.src = "https://static.geetest.com/v4/gt4.js";
    const fail = () => {
      clearTimeout(deadline);
      script.remove();
      reject(new Error("错误码 CP-503"));
    };
    const deadline = setTimeout(fail, 12000);
    script.onload = () => {
      if (typeof window.initGeetest4 !== "function") return fail();
      clearTimeout(deadline);
      resolve();
    };
    script.onerror = fail;
    document.head.append(script);
  }).catch(err => {
    geetestScript = undefined;
    throw err;
  });
}

async function verifyGeetest() {
  if (!config.captchaId) throw new Error("错误码 CP-503");
  if (verifyingHuman) throw new Error("错误码 CP-429");
  verifyingHuman = true;
  const dialog = get("create");
  const reopenDialog = Boolean(dialog?.open);
  if (reopenDialog) dialog.close();
  try {
    await loadGeetestScript();
    return await new Promise((resolve, reject) => {
      let widget;
      let settled = false;
      const finish = (proof, code = "错误码 CP-403") => {
        if (settled) return;
        settled = true;
        clearTimeout(deadline);
        try { widget?.destroy(); } catch {}
        if (proof?.lot_number) resolve(proof);
        else reject(new Error(code));
      };
      const deadline = setTimeout(() => finish(null, "错误码 CP-503"), 120000);
      try {
        window.initGeetest4({ captchaId: config.captchaId, product: "bind", language: "zho" }, instance => {
          if (settled) return instance.destroy();
          widget = instance;
          instance.onSuccess(() => finish(instance.getValidate()));
          instance.onError(() => finish(null, "错误码 CP-503"));
          instance.onClose(() => finish(null));
          instance.onReady(() => { if (!settled) instance.showCaptcha(); });
        });
      } catch { finish(null, "错误码 CP-503"); }
    });
  } finally {
    verifyingHuman = false;
    if (reopenDialog && dialog && !dialog.open) dialog.showModal();
  }
}

async function captcha(target, action) {
  const container = get(target);
  if (config.captchaId || !config.siteKey) {
    if (container) container.hidden = true;
    return;
  }
  if (container) container.hidden = false;
  loaded ??= new Promise((resolve, reject) => {
    const script = make("script");
    script.src = "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit";
    script.onload = resolve;
    script.onerror = reject;
    document.head.append(script);
  });
  try {
    await loaded;
    if (!widgets.has(target)) widgets.set(target, turnstile.render(container, { sitekey: config.siteKey, action, theme: "auto", size: "flexible" }));
  } catch { loaded = undefined; }
}

function captchaValue(target) {
  const id = widgets.get(target);
  return id === undefined ? "" : turnstile.getResponse(id);
}
function resetCaptcha(target) {
  const id = widgets.get(target);
  if (id !== undefined) turnstile.reset(id);
}

async function resolveNodeCaptcha(target) {
  if (config.captchaId) return verifyGeetest();
  if (config.siteKey) {
    const token = captchaValue(target);
    if (!token) throw new Error("错误码 CP-403");
    return token;
  }
  throw new Error("错误码 CP-503");
}

function syncCodeCooldown() {
  const button = get("send-node-code");
  if (!button) return;
  const remaining = Math.ceil((codeCooldownUntil - Date.now()) / 1000);
  if (remaining > 0) {
    button.disabled = true;
    button.textContent = `${remaining} 秒后重发`;
  } else {
    clearInterval(codeCooldownTimer);
    codeCooldownTimer = undefined;
    button.disabled = false;
    button.textContent = "发送验证码";
  }
}

function submit(id, operation) {
  const form = get(id);
  form.addEventListener("submit", async event => {
    event.preventDefault();
    const button = form.querySelector("[type=submit]");
    button.disabled = true;
    message(form, "");
    try { await operation(Object.fromEntries(new FormData(form)), form); }
    catch (err) { message(form, displayError(err)); }
    finally { button.disabled = false; }
  });
}

function nodeFormSettings(form) {
  const fields = form.elements;
  return { name: fields.name.value, ip: fields.ip.value, ddns: fields.ddns.checked,
    managementPort: fields.managementPort.valueAsNumber, userPort: fields.userPort.valueAsNumber,
    uploadLimitMbps: fields.uploadLimitMbps.valueAsNumber, downloadLimitMbps: fields.downloadLimitMbps.valueAsNumber };
}

get("logout").onclick = async () => {
  try { await api("logout", {}); location.replace("/"); }
  catch (err) { get("updated").textContent = displayError(err); }
};
function bindNodeForms() {
  get("open-create").onclick = () => {
    get("copy-credentials").textContent = "复制节点配置";
    get("create-form").hidden = false;
    get("credentials").hidden = true;
    message(get("create-form"), "");
    resetCaptcha("create-captcha");
    syncCodeCooldown();
    get("create").showModal();
    void captcha("create-captcha", "create_node");
  };
  get("send-node-code").onclick = async () => {
    const form = get("create-form");
    const button = get("send-node-code");
    button.disabled = true;
    message(form, "");
    try {
      const proof = await resolveNodeCaptcha("create-captcha");
      await api("nodes/send-code", { captcha: proof });
      codeCooldownUntil = Date.now() + 60_000;
      syncCodeCooldown();
      codeCooldownTimer ??= setInterval(syncCodeCooldown, 1000);
      message(form, "验证码已发送至您的账户邮箱，10 分钟内有效。");
    } catch (err) {
      message(form, displayError(err));
      syncCodeCooldown();
    } finally {
      resetCaptcha("create-captcha");
    }
  };
  submit("create-form", async (data, form) => {
    const settings = nodeFormSettings(form);
    try {
      const proof = await resolveNodeCaptcha("create-captcha");
      currentCredential = await api("nodes", { ...settings, code: data.code, captcha: proof });
      get("credential-id").value = currentCredential.id;
      get("credential-secret").value = currentCredential.password;
      form.reset();
      form.hidden = true;
      get("credentials").hidden = false;
      void update();
    } finally { resetCaptcha("create-captcha"); }
  });
  get("create").onclose = () => {
    currentCredential = undefined;
    get("credential-id").value = "";
    get("credential-secret").value = "";
  };
  get("copy-credentials").onclick = async event => {
    const button = event.currentTarget, node = currentCredential;
    if (!node) return;
    try {
      await navigator.clipboard.writeText(JSON.stringify(node, null, 2));
      button.textContent = "已复制";
    } catch { button.textContent = "错误码 CP-000"; }
  };
  submit("edit-node-form", async (_, form) => {
    const id = selectedNode;
    const result = await api("nodes/edit", { id, ...nodeFormSettings(form) });
    const dialog = get("node-editor");
    if (dialog.open && selectedNode === id) {
      if (result.endpointChanged) {
        updatedNodeConfig = result.configuration;
        form.hidden = true;
        get("updated-node-config").hidden = false;
      } else {
        dialog.close();
      }
    }
    void update();
  });
  get("copy-node-settings").onclick = async event => {
    const button = event.currentTarget;
    if (!updatedNodeConfig) return;
    try {
      await navigator.clipboard.writeText(JSON.stringify(updatedNodeConfig, null, 2));
      button.textContent = "已复制";
    } catch { button.textContent = "错误码 CP-000"; }
  };
  submit("remove-form", async (data, form) => {
    await api("nodes/remove", { id: selectedNode, password: data.password });
    form.reset();
    get("remove").close();
    void update();
  });
}
const legacyPath = { "#nodes": "/workspace/nodes", "#node-map": "/workspace/map",
  "#connections": "/workspace/connections", "#activity": "/workspace/activity" }[location.hash];
if (page === "overview" && legacyPath) location.replace(legacyPath);
if (page === "nodes") bindNodeForms();
if (page === "observations") get("observation-node").addEventListener("change", () => {
  get("observation-detail").hidden = true;
  get("observation-version").hidden = true;
  const status = get("observation-status");
  status.textContent = "加载中…";
  status.hidden = false;
  void update();
});
window.addEventListener("pageshow", event => { if (event.persisted) location.reload(); });
api("workspace").then(data => {
  config = data;
  get("account-email").textContent = data.email;
  void update();
}).catch(err => { get("updated").textContent = displayError(err); });
setInterval(() => { if (document.visibilityState === "visible" && config.email) void update(); }, 3000);
