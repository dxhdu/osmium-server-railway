const refreshNodeMap = (() => {
  const element = id => document.getElementById(id);
  const canvas = element("map-canvas");
  const context = canvas.getContext("2d");
  const status = element("map-status");
  const domestic = new Set(["CN", "HK", "MO", "TW"]);
  const boundaries = new Map();
  const frames = { china: [71, 137, 15, 55], world: [-180, 180, -65, 83] };
  let mode = "", shapes = [], nodes = [], signature = "";
  let zoom = 1, shiftX = 0, shiftY = 0, width = 1, height = 1;
  let selected = "", drag = null, loadError = false;

  function mercator(lat) {
    const radians = Math.max(-85, Math.min(85, lat)) * Math.PI / 180;
    return Math.log(Math.tan(Math.PI / 4 + radians / 2)) * 180 / Math.PI;
  }

  function project(lon, lat) {
    const [left, right, bottom, top] = frames[mode || "china"];
    const low = mercator(bottom), high = mercator(top);
    const scale = Math.min((width - 16) / (right - left), (height - 16) / (high - low)) * zoom;
    return [width / 2 + shiftX + (lon - (left + right) / 2) * scale,
      height / 2 + shiftY - (mercator(lat) - (low + high) / 2) * scale];
  }

  function draw() {
    if (!context) return;
    const ratio = Math.min(2, window.devicePixelRatio || 1);
    width = canvas.clientWidth;
    height = canvas.clientHeight;
    if (width < 24 || height < 24) return;
    if (canvas.width !== Math.round(width * ratio)) canvas.width = Math.round(width * ratio);
    if (canvas.height !== Math.round(height * ratio)) canvas.height = Math.round(height * ratio);
    context.setTransform(ratio, 0, 0, ratio, 0, 0);
    context.clearRect(0, 0, width, height);
    const styles = getComputedStyle(canvas);
    context.fillStyle = styles.getPropertyValue("--map-land").trim();
    context.strokeStyle = styles.getPropertyValue("--map-border").trim();
    context.lineWidth = 0.8;
    for (const multi of shapes) {
      context.beginPath();
      for (const polygon of multi) for (const ring of polygon) {
        ring.forEach(([lon, lat], index) => {
          const [x, y] = project(lon, lat);
          if (index === 0) context.moveTo(x, y);
          else context.lineTo(x, y);
        });
        context.closePath();
      }
      context.fill("evenodd");
      context.stroke();
    }
    for (const node of nodes) {
      const location = node.location;
      if (!positioned(location)) continue;
      const [x, y] = markerPosition(node);
      context.beginPath();
      if (node.total) {
        const markerWidth = 14 + String(node.total).length * 6;
        context.roundRect(x - markerWidth / 2, y - 9, markerWidth, 18, 5);
      } else {
        context.arc(x, y, node.id === selected ? 7 : 5, 0, Math.PI * 2);
      }
      context.fillStyle = node.available ? (node.total ? "#137865" : "#007dd4") : "#586777";
      context.strokeStyle = "#fff";
      context.lineWidth = node.id === selected ? 2.5 : 1.5;
      context.fill();
      context.stroke();
      if (node.total) {
        context.fillStyle = "#fff";
        context.font = "600 11px system-ui";
        context.textAlign = "center";
        context.textBaseline = "middle";
        context.fillText(String(node.total), x, y);
      }
    }
  }

  function markerPosition(node) {
    const [x, y] = project(node.location.longitude, node.location.latitude);
    return [x, y - (node.total ? 12 : 0)];
  }

  function positioned(location) {
    return Number.isFinite(location?.latitude) && Number.isFinite(location?.longitude);
  }

  function setZoom(factor, x = width / 2, y = height / 2) {
    const next = Math.max(1, Math.min(32, zoom * factor));
    const ratio = next / zoom;
    shiftX = (shiftX + width / 2 - x) * ratio + x - width / 2;
    shiftY = (shiftY + height / 2 - y) * ratio + y - height / 2;
    zoom = next;
    draw();
  }

  function reset() {
    zoom = 1;
    shiftX = shiftY = 0;
    draw();
  }

  function placeName(location) {
    return [...new Set([location?.region, location?.city].filter(Boolean))].join(" · ");
  }

  function describe(node) {
    const g = node.location;
    const position = positioned(g);
    if (node.total) {
      return `${node.name} · 共 ${node.total} 个 · 可用 ${node.available} 个 · 不可用 ${node.total - node.available} 个${position ? "" : " · 暂无坐标"}`;
    }
    const place = placeName(g);
    const accuracy = position && g.accuracyKm != null ? ` · 估算半径 ${g.accuracyKm} 公里` : "";
    return `${node.name}${place ? ` · ${place}` : ""}${accuracy}${position ? "" : " · 暂无坐标"} · ${node.available ? "可用" : "不可用"}`;
  }

  function focus(node, center) {
    selected = node.id;
    status.textContent = describe(node);
    if (center && positioned(node.location)) {
      zoom = Math.max(zoom, mode === "china" ? 4 : 6);
      const [x, y] = markerPosition(node);
      shiftX += width / 2 - x;
      shiftY += height / 2 - y;
    }
    draw();
  }

  canvas.addEventListener("wheel", event => {
    event.preventDefault();
    setZoom(Math.exp(-Math.max(-250, Math.min(250, event.deltaY)) * .003), event.offsetX, event.offsetY);
  }, { passive: false });
  canvas.addEventListener("pointerdown", event => {
    canvas.setPointerCapture(event.pointerId);
    drag = { x: event.offsetX, y: event.offsetY, moved: 0 };
  });
  canvas.addEventListener("pointermove", event => {
    if (!drag) return;
    const dx = event.offsetX - drag.x, dy = event.offsetY - drag.y;
    drag.moved += Math.abs(dx) + Math.abs(dy);
    shiftX += dx;
    shiftY += dy;
    drag.x = event.offsetX;
    drag.y = event.offsetY;
    draw();
  });
  canvas.addEventListener("pointerup", event => {
    if (drag?.moved < 5) {
      const point = nodes.map(node => {
        if (!positioned(node.location)) return { node, distance: Infinity };
        const [x, y] = markerPosition(node);
        return { node, distance: Math.hypot(event.offsetX - x, event.offsetY - y) };
      }).sort((a, b) => a.distance - b.distance)[0];
      if (point?.distance <= 12) focus(point.node, false);
    }
    drag = null;
  });
  canvas.addEventListener("pointercancel", () => { drag = null; });
  canvas.addEventListener("keydown", event => {
    const delta = { ArrowLeft: [24, 0], ArrowRight: [-24, 0], ArrowUp: [0, 24], ArrowDown: [0, -24] }[event.key];
    if (delta) {
      shiftX += delta[0];
      shiftY += delta[1];
      draw();
    } else if (event.key === "+" || event.key === "=") setZoom(1.4);
    else if (event.key === "-") setZoom(1 / 1.4);
    else return;
    event.preventDefault();
  });
  element("map-plus").onclick = () => setZoom(1.4);
  element("map-minus").onclick = () => setZoom(1 / 1.4);
  element("map-reset").onclick = reset;
  new ResizeObserver(draw).observe(canvas);
  matchMedia("(prefers-color-scheme: dark)").addEventListener("change", draw);

  return (ownNodes, mapGroups = []) => {
    const groups = mapGroups.map(group => {
      const { country, region, city } = group.location;
      const name = placeName(group.location) || country || "位置未知";
      return { ...group, id: JSON.stringify([country, region, city]), name };
    });
    nodes = [...groups, ...ownNodes];
    const nextMode = nodes.some(node => node.location?.country && !domestic.has(node.location.country)) ? "world" : "china";
    if (nextMode !== mode || loadError) {
      mode = nextMode;
      loadError = false;
      shapes = [];
      reset();
      if (!boundaries.has(nextMode)) {
        boundaries.set(nextMode, fetch(`/map/${nextMode}.json`).then(response => {
          if (!response.ok) throw new Error();
          return response.json();
        }));
      }
      boundaries.get(nextMode).then(data => {
        if (mode === nextMode) { shapes = data; draw(); }
      }).catch(() => {
        boundaries.delete(nextMode);
        if (mode === nextMode) { loadError = true; status.textContent = "错误码 CP-000"; }
      });
    }
    const nextSignature = JSON.stringify(nodes.map(node => [node.id, node.name, node.location, node.total, node.available]));
    if (signature === nextSignature) return;
    signature = nextSignature;
    element("node-locations").replaceChildren(...[...ownNodes, ...groups].map(node => {
      const item = document.createElement("li");
      const button = document.createElement("button");
      button.type = "button";
      button.textContent = node.total ? `${node.name} · ${node.total} 个` : node.name;
      button.onclick = () => focus(node, true);
      item.append(button);
      return item;
    }));
    const current = nodes.find(node => node.id === selected);
    if (!current) selected = "";
    status.textContent = current ? describe(current) : nodes.length ? "" : "暂无节点";
    draw();
  };
})();
