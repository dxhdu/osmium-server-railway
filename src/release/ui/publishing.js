import { button, element, field, notice } from "./common.js";
import { check, displayDate, form, section, select, textarea } from "./forms.js";

const platforms = [["windows", "Windows"], ["android", "Android"], ["macos", "macOS"]];
const platformNames = Object.fromEntries(platforms);
export const kinds = { version: "版本更新", limits: "版本限制", routes: "版本路由", announcement: "推送公告", upload: "R2上传" };
const versionPattern = "[0-9]+\\.[0-9]+\\.[0-9]+(?:\\.[0-9]+)?";
const limitedVersionPattern = "(?:0|[1-9][0-9]{0,8})(?:\\.(?:0|[1-9][0-9]{0,8})){2,3}";
const maxBlockedVersions = 64;

function versionInputs(platform, release = {}) {
  const types = platform === "windows" ? [["installer", "安装包"], ["portable", "免安装包"]] :
    platform === "macos" ? [["dmg", "DMG下载链接"], ["pkg", "PKG下载链接"]] : [["apk", "APK下载链接"]];
  const downloadFields = [];
  for (const [name, title] of types) {
    downloadFields.push(field(platform === "windows" ? `x64${title}链接` : title, name,
      { type: "url", maxlength: 4096, value: release.downloads?.[name] ?? "" }));
    if (platform === "windows") downloadFields.push(field(`ARM64${title}链接`, "arm_" + name,
      { type: "url", maxlength: 4096, value: release.arm64?.downloads?.[name] ?? "" }));
  }
  const numberFields = [field("版本号", "version", { required: true, pattern: versionPattern, value: release.version ?? "" })];
  if (platform === "android") numberFields.push(field("Android构建号", "versionCode",
    { type: "number", min: 1, max: 2147483647, step: 1, value: release.versionCode ?? "", required: true }));
  return [element("div", { className: "field-grid" }, numberFields), element("div", { className: "field-grid" }, downloadFields),
    textarea("中文更新说明", "notes_zh", release.notes?.["zh-CN"], { maxlength: 12000 }),
    textarea("英文更新说明", "notes_en", release.notes?.["en-US"], { maxlength: 12000 })];
}

function releaseFrom(platform, values) {
  const output = { version: values.get("version"), notes: { "zh-CN": values.get("notes_zh"), "en-US": values.get("notes_en") }, downloads: {} };
  for (const name of ["installer", "portable", "apk", "dmg", "pkg"]) {
    if (values.get(name)?.trim()) output.downloads[name] = values.get(name).trim();
  }
  if (platform === "android") output.versionCode = Number(values.get("versionCode"));
  if (platform === "windows") {
    output.arm64 = { downloads: {} };
    for (const name of ["installer", "portable"]) {
      if (values.get("arm_" + name)?.trim()) output.arm64.downloads[name] = values.get("arm_" + name).trim();
    }
  }
  return output;
}

export function versionPage(state, action, submit, artifact) {
  const platformField = select("客户端平台", "platform", platforms, artifact?.platform);
  const picker = platformField.querySelector("select");
  platformField.classList.add("narrow");
  const editor = element("div");
  function edit() {
    const platform = picker.value;
    const record = state.manifests[platform];
    let release = record.value ?? {};
    const uploaded = artifact?.platform === platform ? artifact : null;
    if (uploaded) {
      const current = release.version === uploaded.version ? release : {};
      release = { ...current, version: uploaded.version, downloads: { ...current.downloads, [uploaded.kind]: uploaded.urls[0] } };
    }
    const controls = versionInputs(platform, release);
    const editorForm = form(controls, "提交版本更新", (_, values) =>
      submit({ kind: "version", platform, revision: record.revision, value: releaseFrom(platform, values) }), action);
    if (uploaded?.urls.length > 1) {
      const source = select("已审批文件的公开下载地址", "publishedUrl", uploaded.urls.map(url => [url, url]));
      source.querySelector("select").onchange = event => { editorForm.elements.namedItem(uploaded.kind).value = event.target.value; };
      editorForm.prepend(source);
    }
    editor.replaceChildren(editorForm);
  }
  picker.onchange = edit;
  edit();
  return section("下载与版本说明", platformField, editor);
}

function compareVersionNumbers(left, right) {
  const a = left.split(".").map(Number);
  const b = right.split(".").map(Number);
  for (let index = 0; index < 4; index++) {
    const difference = (a[index] ?? 0) - (b[index] ?? 0);
    if (difference !== 0) return difference;
  }
  return 0;
}

function blockedVersionLabel(rule) {
  return rule.split(/\s*\|\|\s*/).map(branch => {
    const text = branch.trim();
    const bounds = /^>=\s*([vV]?[0-9.]+)\s+<=\s*([vV]?[0-9.]+)$/.exec(text)
      ?? /^([vV]?[0-9.]+)\s+-\s+([vV]?[0-9.]+)$/.exec(text);
    if (bounds) return `${bounds[1]}至${bounds[2]}（含首尾）`;
    return text.replace(/(>=|<=|!=|==|>|<|=|\^|~)\s+/g, "$1").split(/\s+/).map(term => {
      if (/^[x*]$/i.test(term)) return "所有版本";
      const family = /^([vV]?\d+(?:\.\d+){0,2})(?:\.[x*])+$/i.exec(term);
      if (family) return `${family[1]}系列`;
      const comparison = /^(>=|<=|!=|==|>|<|=)([vV]?\d+(?:\.\d+){0,3})$/.exec(term);
      if (!comparison) return term;
      const [, operator, version] = comparison;
      return {
        ">=": `${version}及以上`, "<=": `${version}及以下`, "!=": `除${version}外的版本`,
        ">": `高于${version}`, "<": `低于${version}`, "=": version, "==": version
      }[operator];
    }).join("且");
  }).join("，或");
}

export function limitsPage(state, action, submit) {
  const { value, revision } = state.limits;
  const blocked = [...value.blocked];
  const fieldOptions = { pattern: limitedVersionPattern, maxlength: 39, autocomplete: "off" };
  const type = select("禁止类型", "type", [["single", "单个版本"], ["range", "版本范围"]]);
  const picker = type.querySelector("select");
  const exact = field("版本号", "exact", { ...fieldOptions, required: true, placeholder: "例如1.3.0.0" });
  const from = field("起始版本", "from", fieldOptions);
  const through = field("结束版本", "through", fieldOptions);
  const inputs = [exact, from, through].map(node => node.querySelector("input"));
  const [exactInput, fromInput, throughInput] = inputs;
  const hint = element("p", { className: "muted" }, "范围包含起始和结束版本。只填一端时，另一端不限。");
  const feedback = element("p", { className: "message", role: "status" });
  const rules = element("ul", { className: "version-limit-list", "aria-label": "禁止连接的版本" });
  const empty = element("p", { className: "muted" }, "暂无禁止规则。");

  function draw() {
    empty.hidden = blocked.length > 0;
    rules.replaceChildren(...blocked.map((rule, index) => element("li", { className: "row row-title" },
      element("strong", {}, blockedVersionLabel(rule)), button("移除", () => {
        blocked.splice(index, 1);
        notice(feedback);
        draw();
      }, { className: "danger" }))));
  }

  const add = form([element("div", { className: "field-grid" }, type, exact, from, through), hint, feedback],
    "添加规则", (_, values) => {
      const start = String(values.get("from") ?? "");
      const end = String(values.get("through") ?? "");
      let rule = String(values.get("exact") ?? "");
      if (picker.value === "range") {
        if (!start && !end) return notice(feedback, "请填写起始版本或结束版本。", true);
        const order = start && end ? compareVersionNumbers(start, end) : null;
        if (order > 0) return notice(feedback, "结束版本不能低于起始版本。", true);
        rule = order === 0 ? start : [start && `>=${start}`, end && `<=${end}`].filter(Boolean).join(" ");
      }
      if (blocked.includes(rule)) return notice(feedback, "这条规则已添加。", true);
      if (blocked.length >= maxBlockedVersions) return notice(feedback, "最多可添加64条规则。", true);
      blocked.push(rule);
      for (const input of inputs) input.value = "";
      notice(feedback);
      draw();
    }, action);
  add.querySelector("button").classList.remove("primary");

  function updateFields() {
    const range = picker.value === "range";
    exact.hidden = range;
    from.hidden = through.hidden = hint.hidden = !range;
    exactInput.disabled = range;
    fromInput.disabled = throughInput.disabled = !range;
    notice(feedback);
  }

  const save = form([], "提交版本限制", (_, values) => {
    const unfinished = inputs.find(input => !input.disabled && input.value);
    if (unfinished) {
      notice(feedback, "请先添加正在填写的规则。", true);
      unfinished.focus();
      return;
    }
    return submit({ kind: "limits", revision, value: { minimum: values.get("minimum"), blocked: [...blocked] } });
  }, action);
  save.id = "version-limits-save";
  const minimum = field("最低支持版本", "minimum", { ...fieldOptions, value: value.minimum,
    required: true, form: save.id });
  minimum.classList.add("narrow");
  picker.onchange = updateFields;
  updateFields();
  draw();
  return section("连接版本限制", minimum, element("h3", {}, "禁止连接的版本"), add, empty, rules, save);
}

export function routePage(state, action, submit) {
  const routes = structuredClone(state.routes.value);
  const rows = element("div", { className: "rows" });
  const editor = element("div");
  const save = button("提交路由变更", event => void action(event.currentTarget, () =>
    submit({ kind: "routes", revision: state.routes.revision, value: routes })), { className: "primary" });
  function edit(index = -1, platform = routes[index]?.platform || "windows") {
    const selected = routes[index];
    const matching = selected?.platform === platform ? selected : null;
    const platformField = select("客户端平台", "platform", platforms, platform);
    platformField.querySelector("select").onchange = event => edit(index, event.target.value);
    const arches = platform === "windows" ? [["any", "全部"], ["x64", "x64"], ["arm64", "ARM64"]] : [["any", "全部"]];
    editor.replaceChildren(element("h3", {}, index < 0 ? "新增规则" : "编辑规则"), form([
      element("div", { className: "field-grid" }, platformField, select("架构", "arch", arches, matching?.arch),
        field("起始版本", "from", { pattern: versionPattern, value: matching?.from ?? "" }),
        field("结束版本", "through", { pattern: versionPattern, value: matching?.through ?? "" })),
      ...versionInputs(platform, matching?.release ?? state.manifests[platform].value ?? {})
    ], "保存到当前规则列表", (_, values) => {
      const next = { platform, arch: values.get("arch"), from: values.get("from"), through: values.get("through"), release: releaseFrom(platform, values) };
      if (index < 0) routes.push(next);
      else routes[index] = next;
      editor.replaceChildren();
      draw();
    }, action), button("取消编辑", () => editor.replaceChildren()));
  }
  function draw() {
    rows.replaceChildren(...routes.map((rule, index) => element("div", { className: "row" },
      element("div", { className: "row-title" }, element("strong", {}, `${platformNames[rule.platform]} / ${rule.arch}`),
        element("span", {}, `${rule.from || "不限"} 至 ${rule.through || "不限"} → ${rule.release.version}`)),
      element("div", { className: "actions" }, button("编辑", () => edit(index)),
        button("上移", () => {
          [routes[index - 1], routes[index]] = [routes[index], routes[index - 1]];
          editor.replaceChildren();
          draw();
        }, { disabled: index === 0 }), button("移除", () => {
          routes.splice(index, 1);
          editor.replaceChildren();
          draw();
        }, { className: "danger" })))));
    if (!routes.length) rows.append(element("p", { className: "muted" }, "暂无路由规则。"));
    add.disabled = routes.length >= 16;
  }
  const add = button("新增规则", () => edit());
  draw();
  return section("客户端版本路由", element("p", { className: "muted" }, "按列表顺序使用首条匹配规则。留空表示该端版本不限。"),
    rows, element("div", { className: "actions" }, add, save), editor);
}

export function announcementPage(state, action, submit) {
  const create = form([field("标题", "title", { required: true, maxlength: 120 }),
    textarea("正文", "content", "", { required: true, maxlength: 8000 }), check("重要公告", "important"),
    field("重要公告关闭等待秒数", "closeDelaySec", { type: "number", min: 1, max: 60, value: 5, required: true })],
  "提交公告", (_, values) => submit({ kind: "announcement", value: { action: "create", title: values.get("title"),
    content: values.get("content"), important: values.has("important"), closeDelaySec: Number(values.get("closeDelaySec")) } }), action);
  const rows = state.announcements.map(item => element("div", { className: "row" },
    element("div", { className: "row-title" }, element("strong", {}, item.title), element("span", {}, displayDate(item.createdAt))),
    element("p", {}, item.content), element("div", { className: "actions" },
      button(item.enabled ? "下线公告" : "启用公告", event => void action(event.currentTarget, () =>
        submit({ kind: "announcement", value: { action: "toggle", id: item.id, enabled: !item.enabled } }))))));
  return [section("新公告", create), section("近期公告", rows.length ? rows : element("p", { className: "muted" }, "暂无公告。"))];
}
