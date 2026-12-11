export function mount({ root, state, request, exit }) {
  const item = id => root.querySelector(`#${id}`);
  const status = item("admin-status");
  const token = item("generated");
  const accounts = item("accounts");
  const access = item("access");
  const bandwidth = item("bandwidth");
  const accountLink = item("accounts-link");
  const tokenLink = item("token-link");
  const bandwidthLink = item("bandwidth-link");
  const configLink = item("config-link");
  const announcementsLink = item("announcements-link");
  const announcementForm = item("announcement-form");
  const announcementImportant = item("announcement-important");
  const announcementDelayWrap = item("announcement-delay-wrap");
  const announcementList = item("announcement-list");
  const configForm = item("config-form");
  let configInputs = [];
  const bandwidthForm = item("bandwidth-form");
  const nodePicker = bandwidthForm.elements.id;
  const combo = item("node-combo");
  const trigger = item("node-trigger");
  const options = item("node-options");
  let nodes = [];
  let needsRotation = state.needsRotation;

  function notify(text, error = false) {
    status.textContent = text;
    status.hidden = !text;
    status.toggleAttribute("data-error", error);
  }

  function clearToken() {
    token.value = "";
    item("new-token").hidden = true;
  }

  function choose(section) {
    const selected = needsRotation ? "access" : section;
    if (selected !== "access") clearToken();
    if (selected !== "bandwidth") closeOptions();
    for (const [panel, link] of [[accounts, accountLink], [access, tokenLink], [bandwidth, bandwidthLink],
      [item("config"), configLink], [item("announcements"), announcementsLink]]) {
      panel.hidden = panel.id !== selected;
      if (panel.hidden) link.removeAttribute("aria-current");
      else link.setAttribute("aria-current", "location");
    }
    item("workspace-title").textContent =
      { accounts: "贡献者账户", bandwidth: "节点带宽", config: "主服务设置", announcements: "公告推送", access: "管理员令牌" }[selected];
    item("rotation-required").hidden = !needsRotation;
    accountLink.hidden = needsRotation;
    bandwidthLink.hidden = needsRotation;
    configLink.hidden = needsRotation;
    announcementsLink.hidden = needsRotation;
  }

  function showBandwidth() {
    const node = nodes.find(item => item.id === nodePicker.value);
    bandwidthForm.hidden = !node;
    item("bandwidth-empty").hidden = Boolean(node);
    if (!node) return;
    item("node-value").textContent = node.name;
    for (const option of options.children) option.setAttribute("aria-selected", String(option.dataset.id === node.id));
    bandwidthForm.elements.uploadLimitMbps.value = node.uploadLimitMbps;
    bandwidthForm.elements.downloadLimitMbps.value = node.downloadLimitMbps;
    const rate = (node.outBps / 1_000_000).toLocaleString("zh-CN", { maximumFractionDigits: 2 });
    const live = node.applied ? "已应用" : node.online ? "待应用" : "节点离线";
    item("bandwidth-usage").textContent = `当前转发 ${rate} Mbit/s · ${live}`;
  }

  function closeOptions(restore = false) {
    options.hidden = true;
    trigger.setAttribute("aria-expanded", "false");
    if (restore) trigger.focus();
  }

  function openOptions(last = false) {
    if (!options.children.length) return;
    options.hidden = false;
    trigger.setAttribute("aria-expanded", "true");
    const chosen = options.querySelector('[aria-selected="true"]');
    (chosen ?? (last ? options.lastElementChild : options.firstElementChild)).focus();
  }

  trigger.onclick = () => options.hidden ? openOptions() : closeOptions();
  trigger.onkeydown = event => {
    if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
    event.preventDefault();
    openOptions(event.key === "ArrowUp");
  };
  options.onkeydown = event => {
    const from = event.target;
    const destinations = { ArrowDown: from.nextElementSibling ?? options.firstElementChild,
      ArrowUp: from.previousElementSibling ?? options.lastElementChild,
      Home: options.firstElementChild, End: options.lastElementChild };
    if (event.key === "Escape") {
      event.preventDefault();
      closeOptions(true);
    } else if (event.key === "Tab") {
      closeOptions(true);
    } else if (destinations[event.key]) {
      event.preventDefault();
      destinations[event.key].focus();
    }
  };
  root.addEventListener("pointerdown", event => {
    if (!options.hidden && !combo.contains(event.target)) closeOptions();
  });

  async function loadBandwidth() {
    const response = await request("/api/bandwidth");
    const result = await response.json();
    nodes = result.nodes;
    const previous = nodePicker.value;
    closeOptions();
    nodePicker.replaceChildren(...nodes.map(node => new Option(node.name, node.id)));
    options.replaceChildren(...nodes.map(node => {
      const option = document.createElement("button");
      option.className = "combo-option";
      option.type = "button";
      option.tabIndex = -1;
      option.dataset.id = node.id;
      option.setAttribute("role", "option");
      option.textContent = node.name;
      option.onclick = () => {
        nodePicker.value = node.id;
        showBandwidth();
        closeOptions(true);
      };
      return option;
    }));
    if (nodes.some(node => node.id === previous)) nodePicker.value = previous;
    item("queue-count").textContent = `当前排队连接 ${result.queueCount}`;
    showBandwidth();
  }

  async function loadConfig() {
    const { fields } = await (await request("/api/config")).json();
    const container = item("config-fields");
    configInputs = fields.map(field => {
      const label = document.createElement("label");
      const input = document.createElement("input");
      label.textContent = field.label;
      const boolean = field.kind === "boolean";
      const numeric = field.kind === "integer" || field.kind === "port";
      input.type = boolean ? "checkbox" : numeric ? "number" : field.kind === "secret" ? "password" : "text";
      if (boolean) {
        input.checked = field.value;
        label.className = "config-toggle";
      } else if (numeric) {
        input.value = field.value;
        input.min = field.kind === "port" ? 1 : 0;
        input.max = field.kind === "port" ? 65535 : 1000000;
        input.required = true;
      } else {
        input.value = field.value ?? "";
        input.maxLength = 512;
        input.autocomplete = "off";
      }
      label.append(input);
      if (field.kind === "secret" && field.configured) {
        input.placeholder = "已配置";
        const clear = document.createElement("input");
        clear.type = "checkbox";
        const clearLabel = document.createElement("label");
        clearLabel.className = "config-toggle";
        clearLabel.textContent = "清除已保存值";
        clearLabel.append(clear);
        const wrapper = document.createElement("div");
        wrapper.append(label, clearLabel);
        return { field, input, label: wrapper, clear };
      }
      return { field, input, label };
    });
    container.replaceChildren(...configInputs.map(entry => entry.label));
    configForm.hidden = false;
  }

  async function post(path, input = {}) {
    const response = await request("/api/" + path, {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(input)
    });
    return response.json();
  }

  async function perform(button, operation) {
    button.disabled = true;
    notify("");
    try {
      await operation();
    } catch (error) {
      if (error.message === "AP-401") exit();
      else notify(`错误码 ${/^AP-\d{3}$/.test(error?.message) ? error.message : "AP-000"}`, true);
    } finally {
      button.disabled = false;
    }
  }

  accountLink.onclick = event => { event.preventDefault(); choose("accounts"); };
  tokenLink.onclick = event => { event.preventDefault(); choose("access"); };
  bandwidthLink.onclick = event => {
    event.preventDefault();
    choose("bandwidth");
    const refresh = item("bandwidth-refresh");
    if (!refresh.disabled) void perform(refresh, loadBandwidth);
  };
  item("bandwidth-refresh").onclick = event => void perform(event.currentTarget, loadBandwidth);
  bandwidthForm.onsubmit = event => {
    event.preventDefault();
    const id = nodePicker.value;
    const uploadLimitMbps = bandwidthForm.elements.uploadLimitMbps.valueAsNumber;
    const downloadLimitMbps = bandwidthForm.elements.downloadLimitMbps.valueAsNumber;
    void perform(event.submitter, async () => {
      await post("bandwidth", { id, uploadLimitMbps, downloadLimitMbps });
      await loadBandwidth();
      notify("带宽设置已保存");
    });
  };
  configLink.onclick = event => {
    event.preventDefault();
    choose("config");
    if (!configForm.hidden) return;
    void perform(configLink, loadConfig);
  };
  configForm.onsubmit = event => {
    event.preventDefault();
    const key = item("config-key");
    const verificationKey = key.value;
    key.value = "";
    const values = {};
    for (const { field, input, clear } of configInputs) {
      if (field.kind === "secret" && !input.value && !clear?.checked) continue;
      const value = field.kind === "boolean" ? input.checked :
        input.type === "number" ? input.valueAsNumber : clear?.checked ? "" : input.value;
      if (String(value) !== String(field.value)) values[field.key] = value;
    }
    void perform(event.submitter, async () => {
      await post("config", { values, verificationKey });
      await loadConfig();
      notify("配置已保存并生效");
    });
  };
  item("rotate").onclick = event => void perform(event.currentTarget, async () => {
    clearToken();
    const data = await post("rotate");
    needsRotation = false;
    choose("access");
    token.value = data.token;
    item("new-token").hidden = false;
  });
  item("copy").onclick = event => void perform(event.currentTarget, async () => {
    await navigator.clipboard.writeText(token.value);
    notify("令牌已复制");
  });
  item("dismiss").onclick = clearToken;
  item("create-form").onsubmit = event => {
    event.preventDefault();
    const form = event.currentTarget;
    const input = Object.fromEntries(new FormData(form));
    void perform(event.submitter, async () => {
      form.elements.password.value = "";
      const { email } = await post("contributors", input);
      form.reset();
      notify(`已创建 ${email}`);
    });
  };
  announcementImportant.onchange = () => {
    announcementDelayWrap.hidden = !announcementImportant.checked;
  };
  async function loadAnnouncements() {
    const { announcements } = await (await request("/api/announcements")).json();
    if (!announcements.length) {
      const empty = document.createElement("p");
      empty.className = "muted";
      empty.textContent = "暂无已发布公告。";
      announcementList.replaceChildren(empty);
      return;
    }
    announcementList.replaceChildren(...announcements.map(ann => {
      const card = document.createElement("div");
      card.className = "announcement-item";
      const header = document.createElement("div");
      header.className = "announcement-meta";
      const title = document.createElement("strong");
      title.textContent = ann.title;
      const badge = document.createElement("span");
      badge.className = "announcement-badge";
      badge.textContent = ann.important ? `重要公告 · 等待 ${ann.closeDelaySec}s` : "普通公告";
      const stateBadge = document.createElement("span");
      stateBadge.textContent = ann.enabled ? "生效中" : "已停用";
      header.append(title, badge, stateBadge);
      const body = document.createElement("p");
      body.className = "announcement-body";
      body.textContent = ann.content;
      const actions = document.createElement("div");
      actions.className = "actions";
      const toggleBtn = document.createElement("button");
      toggleBtn.type = "button";
      toggleBtn.textContent = ann.enabled ? "停用" : "启用并推送";
      toggleBtn.onclick = () => void perform(toggleBtn, async () => {
        await post("announcements", { action: "toggle", id: ann.id, enabled: !ann.enabled });
        await loadAnnouncements();
        notify(ann.enabled ? "公告已停用" : "公告已重新启用并推送");
      });
      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.textContent = "删除";
      delBtn.onclick = () => void perform(delBtn, async () => {
        await post("announcements", { action: "delete", id: ann.id });
        await loadAnnouncements();
        notify("公告已删除");
      });
      actions.append(toggleBtn, delBtn);
      card.append(header, body, actions);
      return card;
    }));
  }
  announcementsLink.onclick = event => {
    event.preventDefault();
    choose("announcements");
    void perform(item("announcements-refresh"), loadAnnouncements);
  };
  item("announcements-refresh").onclick = event => void perform(event.currentTarget, loadAnnouncements);
  announcementForm.onsubmit = event => {
    event.preventDefault();
    const title = announcementForm.elements.title.value.trim();
    const content = announcementForm.elements.content.value.trim();
    const important = announcementImportant.checked;
    const closeDelaySec = important ? Math.max(1, Math.min(60, announcementForm.elements.closeDelaySec.valueAsNumber || 5)) : 0;
    void perform(event.submitter, async () => {
      const res = await post("announcements", { action: "create", title, content, important, closeDelaySec });
      announcementForm.reset();
      announcementDelayWrap.hidden = true;
      await loadAnnouncements();
      notify(`公告已发布，已实时推送给 ${res.pushed ?? 0} 台在线设备`);
    });
  };
  item("logout").onclick = event => void perform(event.currentTarget, async () => {
    await post("logout");
    clearToken();
    exit();
  });
  choose(needsRotation ? "access" : "accounts");
}
