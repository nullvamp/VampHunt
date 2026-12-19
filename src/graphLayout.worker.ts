import cytoscape from "cytoscape";

export type LayoutMode = "organic" | "radial";
export type Positions = Record<string, { x: number; y: number }>;
type Graph = { mode: LayoutMode; nodes: string[]; edges: [string, string][] };

// Both of these Cytoscape layouts run synchronously. Compute them in a
// headless graph so no iteration blocks the WebView or its input handlers.
self.onmessage = ({ data }: MessageEvent<Graph>) => {
  const graph = cytoscape({
    headless: true,
    styleEnabled: true,
    elements: [
      ...data.nodes.map((id) => ({
        data: { id },
        position: { x: Math.random() * 800, y: Math.random() * 600 },
      })),
      ...data.edges.map(([source, target], i) => ({
        data: { id: `e${i}`, source, target },
      })),
    ],
    layout: { name: "preset", fit: false },
  });
  const layout: cytoscape.LayoutOptions =
    data.mode === "radial"
      ? {
          name: "concentric",
          animate: false,
          fit: false,
          minNodeSpacing: 28,
          levelWidth: () => 1,
          concentric: (node) => node.degree(false),
        }
      : {
          name: "cose",
          animate: false,
          fit: false,
          randomize: false,
          nodeRepulsion: () => 13500,
          idealEdgeLength: () => 105,
          gravity: 0.22,
          numIter: data.nodes.length > 250 ? 160 : 420,
        };
  graph.layout(layout).run();
  const positions: Positions = {};
  graph.nodes().forEach((node) => {
    positions[node.id()] = node.position();
  });
  graph.destroy();
  self.postMessage(positions);
};
