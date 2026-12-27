import type { NodeDetail } from "./GraphView";
import type { LayoutMode, Positions } from "./graphLayout.worker";

type Point = { x: number; y: number };
type GraphData = {
  nodes: NodeDetail[];
  edges: { from: number; to: number; count: number; label: string }[];
};
export type GraphCanvas = ReturnType<typeof createGraphCanvas>;

// The graph library handles layout in a worker. Draw only the visible
// geometry here, once per frame even during wheel and pointer bursts.
export function createGraphCanvas(
  canvas: HTMLCanvasElement,
  { nodes, edges }: GraphData,
  colors: Record<string, string>,
  select: (value: NodeDetail | null) => void,
  status: (state: "loading" | "ready" | "error") => void,
) {
  const ctx = canvas.getContext("2d")!;
  // Restore coordinates only when all node identities and links still match.
  const topology = JSON.stringify([
    nodes.map((n) => [n.type, n.label]),
    edges.map((e) => [e.from, e.to, e.label]),
  ]);
  let ready = false;
  const cols = Math.max(1, Math.ceil(Math.sqrt(nodes.length * 1.6)));
  let points = nodes.map((_, i) => ({
    x: (i % cols) * 90,
    y: Math.floor(i / cols) * 90,
  }));
  let width = 0,
    height = 0,
    scale = 1,
    left = 0,
    top = 0;
  let selected = -1,
    selectedEdge = -1;
  const neighbors = new Set<number>();
  let labels = false;
  let frame = 0;
  let worker: Worker | null = null;
  let drag: {
    origin: Point;
    last: Point;
    node: number;
    moved: boolean;
  } | null = null;
  const cache = new Map<LayoutMode, Point[]>();

  function schedule() {
    if (!frame) frame = requestAnimationFrame(draw);
  }
  function draw() {
    frame = 0;
    ctx.clearRect(0, 0, width, height);
    const radius = Math.max(2.5, 15 * scale);
    const visible = points.map((p) => ({
      x: left + p.x * scale,
      y: top + p.y * scale,
    }));
    ctx.textAlign = "center";
    ctx.font = "12px Consolas, monospace";
    edges.forEach((edge, i) => {
      const a = visible[edge.from],
        b = visible[edge.to];
      if (
        Math.max(a.x, b.x) < 0 ||
        Math.max(a.y, b.y) < 0 ||
        Math.min(a.x, b.x) > width ||
        Math.min(a.y, b.y) > height
      )
        return;
      const focused = selected === edge.from || selected === edge.to || selectedEdge === i;
      ctx.globalAlpha = focused ? 1 : selected < 0 ? 0.64 : 0.1;
      ctx.strokeStyle = ctx.fillStyle = focused ? "#b4a0f7" : "#637087";
      ctx.lineWidth = Math.max(0.85, Math.min(4.5, 1 + edge.count * 0.035) * scale);
      ctx.beginPath();
      ctx.moveTo(a.x, a.y);
      ctx.lineTo(b.x, b.y);
      ctx.stroke();
      const dx = b.x - a.x,
        dy = b.y - a.y;
      const length = Math.hypot(dx, dy);
      if (scale > 0.3 && length > radius * 2 + 8) {
        const ux = dx / length,
          uy = dy / length;
        const x = b.x - ux * radius,
          y = b.y - uy * radius;
        ctx.beginPath();
        ctx.moveTo(x, y);
        ctx.lineTo(x - ux * 7 - uy * 3, y - uy * 7 + ux * 3);
        ctx.lineTo(x - ux * 7 + uy * 3, y - uy * 7 - ux * 3);
        ctx.fill();
      }
      if ((labels && (scale > 0.42 || nodes.length < 60 || focused)) || selectedEdge === i) {
        ctx.fillStyle = "#c7c1e1";
        ctx.fillText(edge.label, (a.x + b.x) / 2, (a.y + b.y) / 2 - 3);
      }
    });
    const occupied = new Set<string>();
    visible.forEach(({ x, y }, i) => {
      if (x < -120 || y < -60 || x > width + 120 || y > height + 60) return;
      const { type, label } = nodes[i];
      const focused = i === selected;
      const r = focused ? Math.max(6, radius * 1.2) : radius;
      ctx.globalAlpha = selected < 0 || focused || neighbors.has(i) ? 1 : 0.17;
      ctx.fillStyle = colors[type] ?? "#8aa0ad";
      ctx.beginPath();
      if (type === "process") {
        ctx.moveTo(x, y - r);
        ctx.lineTo(x + r, y);
        ctx.lineTo(x, y + r);
        ctx.lineTo(x - r, y);
        ctx.closePath();
      } else if (type === "host" || type === "path") {
        ctx.roundRect(x - r, y - r * 0.78, 2 * r, r * 1.56, r * 0.32);
      } else {
        ctx.arc(x, y, r, 0, Math.PI * 2);
      }
      ctx.fill();
      if (focused || neighbors.has(i)) {
        ctx.strokeStyle = focused ? "#fff" : "#dbd5ef";
        ctx.lineWidth = focused ? 2 : 1;
        ctx.stroke();
      }
      const col = Math.floor(x / 100),
        row = Math.floor(y / 18);
      const cells = [col + ":" + row, col + 1 + ":" + row, col + ":" + (row + 1), col + 1 + ":" + (row + 1)];
      if (
        focused ||
        ((scale > 0.5 || nodes.length < 25 || neighbors.has(i)) &&
          (selected < 0 || neighbors.has(i)) &&
          !cells.some((k) => occupied.has(k)))
      ) {
        cells.forEach((k) => occupied.add(k));
        ctx.fillStyle = "#dce5eb";
        ctx.fillText(label.length > 27 ? label.slice(0, 24) + "…" : label, x, y + r + 14);
      }
    });
    ctx.globalAlpha = 1;
  }
  function clear() {
    selected = selectedEdge = -1;
    neighbors.clear();
    select(null);
    schedule();
  }
  function fit() {
    const xs = points.map((p) => p.x),
      ys = points.map((p) => p.y);
    const x = Math.min(...xs),
      y = Math.min(...ys);
    const w = Math.max(...xs) - x,
      h = Math.max(...ys) - y;
    scale = Math.max(0.01, Math.min(1.5, (width - 100) / (w + 32), (height - 110) / (h + 32)));
    left = (width - w * scale) / 2 - x * scale;
    top = (height - h * scale) / 2 - y * scale;
    schedule();
  }
  function focus(index: number, center = false) {
    clear();
    if (index < 0) return;
    selected = index;
    for (const { from, to } of edges) {
      if (index === from) neighbors.add(to);
      if (index === to) neighbors.add(from);
    }
    select(nodes[index]);
    if (center) {
      scale = Math.max(1.15, scale);
      left = width * 0.4 - points[index].x * scale;
      top = height / 2 - points[index].y * scale;
    }
  }
  function zoom(factor: number, x = width / 2, y = height / 2) {
    const next = Math.max(0.01, Math.min(3.4, scale * factor));
    left = x - ((x - left) * next) / scale;
    top = y - ((y - top) * next) / scale;
    scale = next;
    schedule();
  }
  function resize() {
    const ratio = Math.min(window.devicePixelRatio, 2);
    const oldWidth = width,
      oldHeight = height;
    width = canvas.clientWidth;
    height = canvas.clientHeight;
    canvas.width = Math.round(width * ratio);
    canvas.height = Math.round(height * ratio);
    ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
    if (oldWidth && oldHeight && points.length) {
      left += (width - oldWidth) / 2;
      top += (height - oldHeight) / 2;
      schedule();
    } else fit();
  }
  function hit(x: number, y: number) {
    const radius = Math.max(5, 16 * scale);
    return points.findIndex((p) => Math.hypot(x - left - p.x * scale, y - top - p.y * scale) <= radius);
  }
  function hitEdge(x: number, y: number) {
    return edges.findIndex(({ from, to }) => {
      const a = points[from],
        b = points[to];
      const dx = b.x - a.x,
        dy = b.y - a.y;
      const px = (x - left) / scale - a.x,
        py = (y - top) / scale - a.y;
      const t = (px * dx + py * dy) / (dx * dx + dy * dy);
      return t >= 0 && t <= 1 && Math.hypot(px - dx * t, py - dy * t) * scale < 4;
    });
  }
  const controller = new AbortController();
  const { signal } = controller;
  canvas.addEventListener(
    "wheel",
    (e) => {
      e.preventDefault();
      zoom(Math.exp(-e.deltaY * 0.0015), e.offsetX, e.offsetY);
    },
    { passive: false, signal },
  );
  canvas.addEventListener(
    "pointerdown",
    (e) => {
      if (e.button !== 0) return;
      const origin = { x: e.offsetX, y: e.offsetY };
      drag = {
        origin,
        last: origin,
        node: hit(origin.x, origin.y),
        moved: false,
      };
      canvas.setPointerCapture(e.pointerId);
    },
    { signal },
  );
  canvas.addEventListener(
    "pointermove",
    (e) => {
      const x = e.offsetX,
        y = e.offsetY;
      if (!drag) {
        canvas.style.cursor = hit(x, y) >= 0 || hitEdge(x, y) >= 0 ? "pointer" : "grab";
        return;
      }
      if (!drag.moved && Math.hypot(x - drag.origin.x, y - drag.origin.y) < 3) return;
      drag.moved = true;
      if (drag.node < 0) {
        left += x - drag.last.x;
        top += y - drag.last.y;
      } else {
        points[drag.node] = { x: (x - left) / scale, y: (y - top) / scale };
      }
      drag.last = { x, y };
      schedule();
    },
    { signal },
  );
  canvas.addEventListener(
    "pointerup",
    (e) => {
      if (drag && !drag.moved) {
        focus(drag.node);
        if (drag.node < 0) {
          const edge = hitEdge(e.offsetX, e.offsetY);
          if (edge >= 0) focus(edges[edge].from);
          selectedEdge = edge;
        }
      }
      drag = null;
    },
    { signal },
  );
  canvas.addEventListener(
    "lostpointercapture",
    () => {
      drag = null;
    },
    { signal },
  );
  canvas.addEventListener("dblclick", (e) => focus(hit(e.offsetX, e.offsetY), true), { signal });
  const observer = new ResizeObserver(resize);
  observer.observe(canvas);
  resize();

  function layout(mode: LayoutMode, refresh = false, saved?: { topology?: string; positions?: Point[] }) {
    ready = false;
    if (
      saved?.topology === topology &&
      saved.positions?.length === nodes.length &&
      saved.positions.every((p) => p && Number.isFinite(p.x) && Number.isFinite(p.y))
    ) {
      cache.set(mode, saved.positions);
    }
    clear();
    worker?.terminate();
    worker = null;
    const previous = cache.get(mode);
    if (previous && !refresh) {
      ready = true;
      points = previous.slice();
      fit();
      status("ready");
      return;
    }
    status("loading");
    const fallback = () => {
      worker?.terminate();
      worker = null;
      status("error");
    };
    try {
      const task = new Worker(new URL("./graphLayout.worker.ts", import.meta.url), { type: "module" });
      worker = task;
      task.onmessage = ({ data }: MessageEvent<Positions>) => {
        if (worker !== task) return;
        const next = nodes.map((_, i) => data["n" + i]);
        if (next.some((p) => !p || !Number.isFinite(p.x) || !Number.isFinite(p.y))) return fallback();
        ready = true;
        points = next;
        cache.set(mode, points.slice());
        if (selected >= 0) focus(selected, true);
        else fit();
        task.terminate();
        worker = null;
        status("ready");
      };
      task.onerror = (e) => {
        e.preventDefault();
        if (worker === task) fallback();
      };
      task.postMessage({
        mode,
        nodes: nodes.map((_, i) => "n" + i),
        edges: edges.map(({ from, to }) => ["n" + from, "n" + to]),
      });
    } catch {
      fallback();
    }
  }
  return {
    snapshot: () => ({
      topology: ready ? topology : undefined,
      positions: ready ? points.slice() : undefined,
      scale,
      left,
      top,
      selected,
      width,
      height,
      entity: selected >= 0 ? { type: nodes[selected].type, label: nodes[selected].label } : undefined,
    }),
    restore: (value: {
      scale: number;
      left: number;
      top: number;
      selected: number;
      topology?: string;
      width?: number;
      height?: number;
      entity?: { type: string; label: string };
    }) => {
      const i = value.entity
        ? nodes.findIndex((n) => n.type === value.entity!.type && n.label === value.entity!.label)
        : value.selected;
      if (value.topology !== topology) {
        if (value.entity && i >= 0) focus(i, true);
        return;
      }
      if (i >= 0 && i < nodes.length) focus(i);
      else if (value.entity) return;
      scale = value.scale;
      left = value.left + (width - (value.width || width)) / 2;
      top = value.top + (height - (value.height || height)) / 2;
      schedule();
    },
    clear,
    layout,
    zoom,
    fit: () => {
      clear();
      fit();
    },
    labels: (value: boolean) => {
      labels = value;
      schedule();
    },
    find: (query: string) => {
      const term = query.trim().toLowerCase();
      const index = nodes.findIndex((n) => n.label.toLowerCase().includes(term));
      if (term && index >= 0) focus(index, true);
    },
    destroy: () => {
      worker?.terminate();
      worker = null;
      observer.disconnect();
      controller.abort();
      cancelAnimationFrame(frame);
    },
  };
}
