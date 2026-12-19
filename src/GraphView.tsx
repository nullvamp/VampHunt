import { useEffect, useMemo, useRef, useState } from "react";
import { createGraphCanvas, type GraphCanvas } from "./graphCanvas";
import {
  Focus,
  LoaderCircle,
  Maximize2,
  RefreshCw,
  Search,
  Tags,
  ZoomIn,
  ZoomOut,
} from "lucide-react";
import type { LayoutMode } from "./graphLayout.worker";

type Relationship = {
  source_type: string;
  source_value: string;
  target_type: string;
  target_value: string;
  relation: string;
  event_count: number;
  first_seen: string | null;
  last_seen: string | null;
};

export type NodeDetail = {
  type: string;
  label: string;
  connections: number;
  events: number;
};

const colors: Record<string, string> = {
  user: "#f1bd63",
  host: "#7aa2f7",
  process: "#a99af8",
  path: "#78a9ff",
};

const prettyType = (type: string) =>
  type ? type.charAt(0).toUpperCase() + type.slice(1) : "Entity";

export type GraphState = {
  query: string;
  labels: boolean;
  mode: LayoutMode;
  camera?: ReturnType<GraphCanvas["snapshot"]>;
};
export function GraphView({
  relationships,
  snapshot,
  initial,
}: {
  relationships: Relationship[];
  snapshot?: React.MutableRefObject<(() => GraphState) | null>;
  initial?: GraphState;
}) {
  const host = useRef<HTMLCanvasElement>(null);
  const graphRef = useRef<GraphCanvas | null>(null);
  const [selected, setSelected] = useState<NodeDetail | null>(null);
  const [query, setQuery] = useState(initial?.query ?? "");
  const [showRelations, setShowRelations] = useState(initial?.labels ?? false);
  const [layoutMode, setLayoutMode] = useState<LayoutMode>(
    initial?.mode ?? "organic",
  );
  const pendingCamera = useRef(initial?.camera);
  const [layoutState, setLayoutState] = useState<"loading" | "ready" | "error">(
    "loading",
  );
  const arranging = layoutState === "loading";
  useEffect(() => {
    if (!snapshot) return;
    snapshot.current = () => ({
      query,
      labels: showRelations,
      mode: layoutMode,
      camera: graphRef.current?.snapshot(),
    });
    return () => {
      snapshot.current = null;
    };
  }, [snapshot, query, showRelations, layoutMode]);
  useEffect(() => {
    if (layoutState === "ready" && pendingCamera.current) {
      graphRef.current?.restore(pendingCamera.current);
      pendingCamera.current = undefined;
    }
  }, [layoutState]);
  const layoutError = layoutState === "error";

  const graphData = useMemo(() => {
    const ids = new Map<string, number>();
    const nodes: NodeDetail[] = [];
    const counts = new Map<string, number>();
    function node(type: string, label: string, events: number) {
      const key = `${type}:${label.toLowerCase()}`;
      const id = ids.get(key) ?? nodes.length;
      if (!ids.has(key)) {
        ids.set(key, id);
        counts.set(type, (counts.get(type) ?? 0) + 1);
        nodes.push({ type, label, connections: 0, events: 0 });
      }
      nodes[id].connections++;
      nodes[id].events += events;
      return id;
    }
    const edges = relationships.map((edge) => ({
      from: node(edge.source_type, edge.source_value, edge.event_count),
      to: node(edge.target_type, edge.target_value, edge.event_count),
      count: edge.event_count,
      label: edge.relation.replaceAll("_", " "),
    }));
    const entityCounts = Array.from(counts, ([type, count]) => ({
      type,
      count,
    })).sort((a, b) => b.count - a.count);
    return { nodes, edges, entityCounts };
  }, [relationships]);
  const { entityCounts } = graphData;

  useEffect(() => {
    const graph = createGraphCanvas(
      host.current!,
      graphData,
      colors,
      setSelected,
      setLayoutState,
    );
    graphRef.current = graph;
    return () => {
      graphRef.current = null;
      graph.destroy();
    };
  }, [graphData]);
  useEffect(() => {
    graphRef.current?.layout(layoutMode);
  }, [layoutMode, graphData]);
  useEffect(() => {
    graphRef.current?.labels(showRelations);
  }, [showRelations, graphData]);
  const searchGraph = () => graphRef.current?.find(query);

  return (
    <div className="graph-shell">
      <div className="graph-toolbar">
        <div className="graph-search">
          <Search size={14} />
          <input
            aria-label="Find entity"
            placeholder="Find user, host, process, path…"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            onKeyDown={(event) => {
              if (event.key === "Enter") searchGraph();
            }}
          />
          <button type="button" onClick={searchGraph}>
            Find
          </button>
        </div>
        <div className="graph-tools">
          <div className="graph-segmented" aria-label="Graph layout">
            <button
              type="button"
              className={layoutMode === "organic" ? "active" : ""}
              onClick={() => setLayoutMode("organic")}
            >
              Organic
            </button>
            <button
              type="button"
              className={layoutMode === "radial" ? "active" : ""}
              onClick={() => setLayoutMode("radial")}
            >
              Radial
            </button>
          </div>
          <button
            type="button"
            className={showRelations ? "active" : ""}
            title="Toggle relation labels"
            onClick={() => setShowRelations((value) => !value)}
          >
            <Tags size={14} />
            Labels
          </button>
          <button
            type="button"
            title="Zoom out"
            onClick={() => graphRef.current?.zoom(0.82)}
          >
            <ZoomOut size={15} />
          </button>
          <button
            type="button"
            title="Zoom in"
            onClick={() => graphRef.current?.zoom(1.22)}
          >
            <ZoomIn size={15} />
          </button>
          <button
            type="button"
            title="Fit graph"
            onClick={() => graphRef.current?.fit()}
          >
            <Maximize2 size={15} />
          </button>
          <button
            type="button"
            title="Re-layout graph"
            onClick={() => graphRef.current?.layout(layoutMode, true)}
          >
            <RefreshCw size={15} />
          </button>
        </div>
      </div>

      <div className="graph-stage">
        <canvas
          ref={host}
          className="graph-canvas"
          aria-label="Relationship map"
        />
        {arranging && (
          <div className="load-status" role="status">
            <LoaderCircle size={14} /> Arranging relationships…
          </div>
        )}
        {layoutError && (
          <div className="load-status" role="alert">
            Layout unavailable. Showing grid.
          </div>
        )}

        <div className="graph-legend">
          {entityCounts.map(({ type, count }) => (
            <span key={type}>
              <i style={{ background: colors[type] ?? "#8aa0ad" }} />
              {prettyType(type)}
              <b>{count}</b>
            </span>
          ))}
        </div>

        {!selected && (
          <div className="graph-hint">
            <Focus size={13} />
            {showRelations
              ? "Zoom in or select a node to read labels"
              : "Click a node to isolate its neighborhood · double-click to inspect"}
          </div>
        )}

        {selected && (
          <aside className="graph-inspector">
            <div className="graph-inspector-head">
              <span
                style={{ background: colors[selected.type] ?? "#8aa0ad" }}
              />
              <div>
                <small>{prettyType(selected.type)}</small>
                <strong>{selected.label}</strong>
              </div>
              <button type="button" onClick={() => graphRef.current?.clear()}>
                ×
              </button>
            </div>
            <dl>
              <div>
                <dt>Relationships</dt>
                <dd>{selected.connections.toLocaleString()}</dd>
              </div>
              <div>
                <dt>Linked events</dt>
                <dd>{selected.events.toLocaleString()}</dd>
              </div>
            </dl>
          </aside>
        )}
      </div>
    </div>
  );
}
