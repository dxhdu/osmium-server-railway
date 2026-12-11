import { api, button, byId, element, errorCode, notice } from "./common.js";

const text = { published: "已通过", rejected: "已打回" };
const dates = new Intl.DateTimeFormat("zh-CN", { dateStyle: "short", timeStyle: "short", timeZone: "Asia/Shanghai" });
const message = byId("message");
const dialog = byId("detail");
const targetMessage = byId("detail-message");
const filter = byId("filter");
const panes = {
  queue: { cursor: null, revision: 0, endpoint: "queue", list: byId("items"), next: byId("queue-next"), draw: listingRow },
  people: { cursor: null, revision: 0, endpoint: "collaborators", list: byId("collaborators"), next: byId("people-next"), draw: personRow }
};
let session, detail, opening = 0;

function fail(error, node = message) {
  if (errorCode(error) === "RP-401") location.replace("./");
  else notice(node, errorCode(error), true);
}

function listingRow(item) {
  const created = new Date(item.createdAt);
  return element("li", { className: "heading" },
    element("div", { className: "item" },
      element("strong", {}, item.name),
      element("p", {}, item.game),
      element("p", { className: "muted" }, item.description),
      element("time", { datetime: created.toISOString() }, dates.format(created))),
    element("span", {}, text[item.status]),
    button("查看", () => openItem(item.id)));
}

function personRow(person) {
  const control = button(person.canReview ? "撤销审核权限" : "授予审核权限", async () => {
    control.disabled = true;
    try {
      await api("permission", { id: person.id, allowed: !person.canReview });
      await load("people", false);
    } catch (error) {
      fail(error);
      control.disabled = false;
    }
  }, { disabled: Boolean(person.disabled && !person.canReview) });
  return element("li", { className: "heading" },
    element("div", { className: "item" }, element("strong", {}, person.email),
      element("p", { className: "muted" }, person.disabled ? "账户已禁用" : person.canReview ? "可审核" : "只读")),
    control);
}

async function load(key, more) {
  const pane = panes[key];
  const query = new URLSearchParams();
  if (more && pane.cursor) query.set("cursor", pane.cursor);
  if (key === "queue" && filter.value) query.set("status", filter.value);
  const attempt = ++pane.revision;
  pane.next.disabled = true;
  notice(message);
  try {
    const result = await api(pane.endpoint + "?" + query);
    if (pane.revision !== attempt) return;
    if (!more) pane.list.replaceChildren();
    pane.list.append(...result.items.map(pane.draw));
    if (!pane.list.children.length) pane.list.append(element("li", { className: "muted" }, "暂无记录"));
    pane.cursor = result.next;
    pane.next.hidden = !result.next;
  } catch (error) {
    if (pane.revision === attempt) fail(error);
  } finally {
    if (pane.revision === attempt) pane.next.disabled = false;
  }
}

function show(key) {
  for (const name of Object.keys(panes)) {
    byId(name).hidden = name !== key;
    byId(name + "-tab").setAttribute("aria-pressed", String(name === key));
  }
  void load(key, false);
}

function buttonLabel(key) {
  return key.label || key.keyLabel || key.comboLabels.join("+") || key.stickLabels.join(" ") || String(key.mouseButton);
}

function drawLayout(layout) {
  const canvas = byId("preview");
  const pen = canvas.getContext("2d");
  pen.clearRect(0, 0, canvas.width, canvas.height);
  pen.fillStyle = "#161c24";
  pen.fillRect(0, 0, canvas.width, canvas.height);
  pen.textAlign = "center";
  pen.textBaseline = "middle";
  const mappings = [];
  for (const key of layout.buttons) {
    const width = key.size * canvas.height;
    const x = Math.min(canvas.width - width / 2, Math.max(width / 2, key.x * canvas.width));
    const y = Math.min(canvas.height - width / 2, Math.max(width / 2, key.y * canvas.height));
    pen.globalAlpha = key.opacity;
    pen.fillStyle = "#386895";
    pen.beginPath();
    pen.arc(x, y, width / 2, 0, Math.PI * 2);
    pen.fill();
    pen.globalAlpha = 1;
    pen.fillStyle = "#fff";
    pen.font = "600 " + Math.max(9, Math.min(23, Math.round(width / 3))) + "px sans-serif";
    pen.fillText(buttonLabel(key), x, y, width * 0.82);
    const bound = [key.keyLabel, ...key.comboLabels, ...key.stickLabels].filter(Boolean).join(" / ");
    mappings.push(element("li", {}, element("strong", {}, buttonLabel(key)),
      element("p", { className: "muted" }, bound || (key.mouseButton ? "鼠标键" + key.mouseButton : ""))));
  }
  byId("mappings").replaceChildren(...mappings);
}

async function openItem(id) {
  const generation = ++opening;
  try {
    const item = await api("item?id=" + encodeURIComponent(id));
    if (generation !== opening) return;
    detail = item;
    byId("detail-title").textContent = item.name;
    byId("game").textContent = item.game;
    byId("description").textContent = item.description;
    const icon = byId("icon");
    icon.removeAttribute("src");
    icon.hidden = !item.icon;
    if (item.icon) icon.src = "data:image/png;base64," + item.icon;
    drawLayout(item.layout);
    byId("decisions").hidden = !session.canReview;
    notice(targetMessage, text[item.status]);
    if (!dialog.open) dialog.showModal();
  } catch (error) {
    fail(error);
  }
}

async function decide(status) {
  if (!detail || !session.canReview) return;
  byId("reject").disabled = byId("approve").disabled = true;
  try {
    await api("decision", { id: detail.id, revision: detail.revision, status });
    dialog.close();
    await load("queue", false);
  } catch (error) {
    if (errorCode(error) === "RP-409") await openItem(detail.id);
    fail(error, targetMessage);
  } finally {
    byId("reject").disabled = byId("approve").disabled = false;
  }
}

byId("approve").onclick = () => decide("published");
byId("reject").onclick = () => decide("rejected");
byId("queue-tab").onclick = () => show("queue");
byId("people-tab").onclick = () => show("people");
byId("queue-next").onclick = () => load("queue", true);
byId("people-next").onclick = () => load("people", true);
filter.onchange = () => load("queue", false);
byId("logout").onclick = async () => {
  try { await api("auth/logout", {}); location.replace("./"); }
  catch (error) { fail(error); }
};

try {
  session = await api("workspace");
  byId("account").textContent = session.account.email;
  byId("people-tab").hidden = session.account.role !== "admin";
  show("queue");
} catch (error) {
  fail(error);
}
