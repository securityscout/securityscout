import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { createRoute } from "@tanstack/react-router";
import { useState } from "react";

import { type ApiError, apiRequest } from "../api";
import { run as runFixture } from "../fixtures";
import {
  asApiError,
  Button,
  cx,
  Empty,
  ErrorAlert,
  fieldLabel,
  PageHeader,
  Panel,
  statusTone,
  toneText,
} from "../ui";
import { rootRoute } from "./__root";

type Span = {
  id: string;
  agent: string | null;
  tool: string | null;
  args_hash: string | null;
  result_sha256: string | null;
  t: string | null;
};

type Run = {
  id: string;
  engagement_id: string;
  status: string;
  playbook?: string;
  mode?: string;
  budget_spent_usd?: number;
  budget_limit_usd?: number | null;
  spans?: Span[];
};

const TERMINAL = ["cancelled", "done", "error"];

function steps(status: string): string[] {
  return ["queued", "running", TERMINAL.includes(status) ? status : "done"];
}

function short(hash: string | null): string {
  return (hash ?? "").slice(0, 8);
}

function agentOf(span: Span): string {
  return span.agent ?? "unknown";
}

function agentCounts(spans: Span[]): { agent: string; count: number }[] {
  const counts: { agent: string; count: number }[] = [];
  for (const span of spans) {
    const agent = agentOf(span);
    const seen = counts.find((entry) => entry.agent === agent);
    if (seen) {
      seen.count += 1;
    } else {
      counts.push({ agent, count: 1 });
    }
  }
  return counts;
}

function handoffs(spans: Span[]): string[] {
  const edges: string[] = [];
  for (let i = 1; i < spans.length; i += 1) {
    const from = agentOf(spans[i - 1]);
    const to = agentOf(spans[i]);
    const edge = `${from} → ${to}`;
    if (from !== to && !edges.includes(edge)) {
      edges.push(edge);
    }
  }
  return edges;
}

export function RunPage() {
  const { engId, runId } = runRoute.useParams();
  const queryClient = useQueryClient();
  const [killError, setKillError] = useState<ApiError | null>(null);
  const [steerOpen, setSteerOpen] = useState(false);
  const { data: run, error } = useQuery({
    queryKey: ["run", runId],
    queryFn: () => apiRequest<Run>(`/runs/${runId}`),
    initialData: runId === runFixture.id ? runFixture : undefined,
    staleTime: 0,
    refetchOnWindowFocus: true,
    refetchInterval: (query) =>
      query.state.data?.status === "running" ? 1000 : false,
  });
  const status = run?.status ?? "";
  const spans = run?.spans ?? [];
  const spent = run?.budget_spent_usd ?? 0;
  const limit = run?.budget_limit_usd ?? null;
  const edges = handoffs(spans);

  const kill = useMutation({
    mutationFn: () =>
      apiRequest<{ id: string; status: string }>(`/runs/${runId}/cancel`, {
        method: "POST",
      }),
    onMutate: () => setKillError(null),
    onSuccess: () =>
      queryClient.invalidateQueries({ queryKey: ["run", runId] }),
    onError: (err: unknown) => setKillError(asApiError(err)),
  });

  const shown = killError ?? (error ? asApiError(error) : null);

  return (
    <div>
      <PageHeader
        eyebrow={`Engagement ${engId}`}
        title={`Run ${runId}`}
        meta="No worker is attached. Pause and steer land with the hunt playbook."
        actions={
          <>
            <Button
              variant="danger"
              onClick={() => kill.mutate()}
              disabled={TERMINAL.includes(status) || kill.isPending}
            >
              Kill run
            </Button>
            <Button disabled>Pause</Button>
            <Button onClick={() => setSteerOpen((open) => !open)}>Steer</Button>
          </>
        }
      />
      {shown ? <ErrorAlert error={shown} /> : null}

      <div className="mb-4 grid grid-cols-3 divide-x divide-hairline rounded-sm border border-hairline bg-surface">
        <div className="px-4 py-3">
          <p className="mono mb-1.5 text-ink-subtle">Status</p>
          <p
            role="status"
            data-live={status === "running" ? "true" : undefined}
            className={cx(
              "m-0 flex items-center gap-2 text-lg font-semibold",
              toneText(statusTone(status)),
            )}
          >
            <span
              aria-hidden="true"
              className="live-dot size-2 rounded-full bg-current"
            />
            {status}
          </p>
        </div>
        <div className="px-4 py-3">
          <p className="mono mb-1.5 text-ink-subtle">Budget</p>
          <div className="flex items-center gap-3">
            <progress
              aria-label="Budget"
              value={limit === null ? undefined : spent}
              max={limit === null ? undefined : limit}
            />
            <span className="mono tabular-nums">
              {spent.toFixed(2)} USD spent
              {limit === null ? null : (
                <span className="text-ink-subtle"> / {limit.toFixed(2)}</span>
              )}
            </span>
          </div>
        </div>
        <div className="px-4 py-3">
          <p className="mono mb-1.5 text-ink-subtle">Tool spans</p>
          <p className="m-0 text-lg font-semibold tabular-nums">
            {spans.length}
          </p>
        </div>
      </div>

      <div className="console grid grid-cols-[15rem_minmax(0,1fr)_17rem] items-start gap-4">
        <Panel label="Playbook steps" title="Playbook">
          <p className="mono mb-3 text-ink-muted">
            {run?.playbook ?? ""} {run?.mode ?? ""}
          </p>
          <ol className="m-0 flex list-none flex-col gap-2.5 p-0">
            {steps(status).map((step) => (
              <li
                key={step}
                aria-current={step === status ? "step" : undefined}
                className="flex items-center gap-2.5 text-ink-muted before:size-2 before:rounded-full before:border before:border-hairline-strong aria-[current=step]:font-medium aria-[current=step]:text-ink aria-[current=step]:before:border-signal aria-[current=step]:before:bg-signal"
              >
                {step}
              </li>
            ))}
          </ol>
        </Panel>

        <Panel label="Evidence timeline" title="Evidence" bodyClassName="p-0!">
          {spans.length === 0 ? (
            <div className="px-4 py-3">
              <Empty>No tool spans yet. The gateway writes one per call.</Empty>
            </div>
          ) : (
            <ol className="m-0 list-none divide-y divide-hairline p-0">
              {spans.map((span) => (
                <li
                  key={span.id}
                  className="grid grid-cols-[max-content_6rem_minmax(0,1fr)_auto] items-center gap-3 px-4 py-2"
                >
                  <time
                    className="mono whitespace-nowrap text-ink-subtle"
                    dateTime={span.t ?? undefined}
                  >
                    {span.t ?? ""}
                  </time>{" "}
                  <span className="truncate font-medium">{agentOf(span)}</span>{" "}
                  <span className="mono truncate">
                    {span.tool ?? "unknown"}
                  </span>{" "}
                  <code className="text-ink-muted">
                    {short(span.args_hash)} → {short(span.result_sha256)}
                  </code>
                </li>
              ))}
            </ol>
          )}
        </Panel>

        <Panel label="Agent graph" title="Agent graph">
          {spans.length === 0 ? (
            <Empty>No agents have run.</Empty>
          ) : (
            <>
              <ul
                aria-label="Agents"
                className="m-0 mb-3 flex list-none flex-col gap-1.5 p-0"
              >
                {agentCounts(spans).map((entry) => (
                  <li
                    key={entry.agent}
                    className="flex items-center justify-between font-medium"
                  >
                    {entry.agent}
                    <span className="mono font-normal text-ink-subtle">
                      ×{entry.count}
                    </span>
                  </li>
                ))}
              </ul>
              {edges.length === 0 ? (
                <Empty>One agent so far — no handoffs.</Empty>
              ) : (
                <ul
                  aria-label="Handoffs"
                  className="mono m-0 flex list-none flex-col gap-1.5 border-t border-hairline p-0 pt-3 text-ink-muted"
                >
                  {edges.map((edge) => (
                    <li key={edge}>{edge}</li>
                  ))}
                </ul>
              )}
            </>
          )}
        </Panel>
      </div>

      {steerOpen ? (
        <div
          role="dialog"
          aria-label="Steer"
          className="fixed right-6 bottom-6 z-20 flex w-96 flex-col gap-4 rounded-sm border border-hairline-strong bg-surface p-5 shadow-[0_16px_48px_-12px_rgb(0_0_0/0.6)]"
        >
          <h2 className="m-0 text-lg font-semibold">Steer</h2>
          <label className={fieldLabel}>
            Instruction
            <textarea rows={5} className="resize-y" />
          </label>
          <div className="flex gap-2">
            <Button variant="primary" disabled>
              Send
            </Button>
            <Button variant="ghost" onClick={() => setSteerOpen(false)}>
              Close
            </Button>
          </div>
        </div>
      ) : null}
    </div>
  );
}

export const runRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/engagements/$engId/runs/$runId",
  component: RunPage,
});
