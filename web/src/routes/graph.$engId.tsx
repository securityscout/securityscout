import { useQuery } from "@tanstack/react-query";
import { createRoute, Link } from "@tanstack/react-router";

import { apiRequest } from "../api";
import { chainHops, findingsForEngagement } from "../fixtures";
import {
  asApiError,
  Empty,
  ErrorAlert,
  PageHeader,
  Panel,
  plural,
} from "../ui";
import { rootRoute } from "./__root";

type GraphNode = { id: string; kind: string; label: string };

type GraphHop = {
  id: string;
  from_id: string;
  to_id: string;
  kind: string;
  evidence_uri: string;
};

type Graph = { engagement_id: string; nodes: GraphNode[]; hops: GraphHop[] };

const NODE_LINK =
  "rounded-sm border border-hairline-strong bg-raised px-2 py-1 text-ink no-underline hover:border-signal hover:text-signal";

function fixtureGraph(engId: string): Graph {
  const nodes = findingsForEngagement(engId).map((finding) => ({
    id: finding.id,
    kind: "finding",
    label: `${finding.file}:${finding.line}`,
  }));
  const known = new Set(nodes.map((node) => node.id));
  const hops = chainHops
    .filter((hop) => known.has(hop.from_id) && known.has(hop.to_id))
    .map((hop) => ({
      id: `${hop.from_id}-${hop.to_id}`,
      from_id: hop.from_id,
      to_id: hop.to_id,
      kind: hop.kind,
      evidence_uri: "",
    }));
  const endpoints = new Set(hops.flatMap((hop) => [hop.from_id, hop.to_id]));
  return {
    engagement_id: engId,
    nodes: nodes.filter((node) => endpoints.has(node.id)),
    hops,
  };
}

export function GraphPage() {
  const { engId } = graphRoute.useParams();
  const {
    data: graph,
    error,
    isError,
  } = useQuery({
    queryKey: ["graph", engId],
    queryFn: () => apiRequest<Graph>(`/engagements/${engId}/graph`),
    initialData: () => fixtureGraph(engId),
    staleTime: 0,
  });
  const labels = new Map(graph.nodes.map((node) => [node.id, node.label]));

  return (
    <>
      <PageHeader
        title={`Graph ${engId}`}
        meta={`${plural(graph.nodes.length, "node")} · ${plural(graph.hops.length, "chain hop")}`}
      />
      {isError ? <ErrorAlert error={asApiError(error)} /> : null}
      <Panel label="Attack graph" bodyClassName="flex flex-col gap-5 py-4">
        <div>
          <p className="mono mb-2 text-ink-subtle">Nodes</p>
          {/* role kept explicit: list-style: none drops it in Safari/VO */}
          <ul
            role="list"
            aria-label="Nodes"
            className="mono m-0 flex list-none flex-wrap gap-1.5 p-0"
          >
            {graph.nodes.map((node) => (
              <li
                key={node.id}
                className="rounded-sm border border-hairline bg-inset px-2 py-1"
              >
                {node.label}
              </li>
            ))}
          </ul>
        </div>
        <div>
          <p className="mono mb-2 text-ink-subtle">Chain hops</p>
          {graph.hops.length === 0 ? (
            <Empty>
              No chain hops yet. A hunt records one when it reaches a finding
              from another.
            </Empty>
          ) : null}
          <ol className="m-0 flex list-none flex-col gap-2 p-0">
            {graph.hops.map((hop) => (
              <li key={hop.id} className="mono flex flex-wrap items-center gap-2">
                <Link
                  to="/findings/$findingId"
                  params={{ findingId: hop.from_id }}
                  className={NODE_LINK}
                >
                  {labels.get(hop.from_id) ?? hop.from_id}
                </Link>
                <span className="text-ink-subtle"> {hop.kind} → </span>
                <Link
                  to="/findings/$findingId"
                  params={{ findingId: hop.to_id }}
                  className={NODE_LINK}
                >
                  {labels.get(hop.to_id) ?? hop.to_id}
                </Link>
              </li>
            ))}
          </ol>
        </div>
      </Panel>
    </>
  );
}

export const graphRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/graph/$engId",
  component: GraphPage,
});
