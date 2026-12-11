import { button, element, label } from "./common.js";

export function section(title, ...children) {
  return element("section", { className: "section" }, element("h2", {}, title), children);
}

export function select(title, name, choices, value) {
  const control = element("select", { name }, choices.map(([code, text]) => element("option", { value: code }, text)));
  if (value !== undefined) control.value = value;
  return label(title, control);
}

export function textarea(title, name, value = "", options = {}) {
  const control = element("textarea", { name, rows: 4, ...options });
  control.value = value;
  return label(title, control);
}

export function check(title, name, checked = false) {
  return element("label", { className: "check" }, element("input", { type: "checkbox", name, checked }), title);
}

export function form(controls, text, run, action) {
  const submit = button(text, null, { className: "primary", type: "submit" });
  const node = element("form", { className: "form-stack", method: "post" }, controls,
    element("div", { className: "actions" }, submit));
  node.onsubmit = event => {
    event.preventDefault();
    void action(submit, () => run(node, new FormData(node)));
  };
  return node;
}

export function lines(value) {
  return String(value ?? "").split(/\r?\n/).map(text => text.trim()).filter(Boolean);
}

export function details(summary, data) {
  return element("details", {}, element("summary", {}, summary), element("pre", {}, JSON.stringify(data, null, 2)));
}

export function displayDate(time) {
  return new Date(time).toLocaleString("zh-CN");
}
