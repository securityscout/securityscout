import { useMutation, useQuery } from "@tanstack/react-query";
import { createRoute, Link } from "@tanstack/react-router";
import { useEffect, useState } from "react";

import { type ApiError, apiRequest } from "../api";
import { chainHops, findingById } from "../fixtures";
import {
  asApiError,
  Badge,
  Button,
  Empty,
  ErrorAlert,
  Panel,
  severityTone,
  SlotPanel,
  statusTone,
} from "../ui";
import { rootRoute } from "./__root";

type ReviewAction = "accept" | "reject" | "accept_risk";

type Ticket = {
  id: string;
  sink: string;
  external_id: string;
  url: string;
  published_at: string;
};

const DL = "m-0 grid grid-cols-[6rem_minmax(0,1fr)] gap-x-3 gap-y-2.5";

const GITHUB_REPO =
  /^https:\/\/github\.com\/([A-Za-z0-9._-]+)\/([A-Za-z0-9._-]+?)(?:\.git)?\/?$/;
const COMMIT_SHA = /^[0-9a-f]{7,64}$/;

/**
 * Permalink to one line of a file at a commit on github.com, or null when
 * any input is not a plain GitHub https repo, hex sha, relative path, or
 * positive line. These fields will come from the API, so nothing is trusted.
 */
export function githubBlobUrl(
  repoUrl: string,
  sha: string,
  file: string,
  line: number,
): string | null {
  const repo = GITHUB_REPO.exec(repoUrl);
  if (!repo) {
    return null;
  }
  const [, owner, name] = repo;
  if ([owner, name].some((part) => part === "." || part === "..")) {
    return null;
  }
  if (!COMMIT_SHA.test(sha)) {
    return null;
  }
  const segments = file.split("/");
  if (segments.some((part) => part === "" || part === "." || part === "..")) {
    return null;
  }
  if (!Number.isSafeInteger(line) || line < 1) {
    return null;
  }
  let path: string;
  try {
    path = segments.map(encodeURIComponent).join("/");
  } catch {
    // A lone surrogate (a non-UTF-8 git path) throws URIError.
    return null;
  }
  return `https://github.com/${owner}/${name}/blob/${sha}/${path}#L${line}`;
}

function SourceFrame({
  repoUrl,
  sha,
  file,
  line,
}: {
  repoUrl: string;
  sha: string;
  file: string;
  line: number;
}) {
  const permalink = githubBlobUrl(repoUrl, sha, file, line);
  return (
    <div className="mb-4 min-w-0 overflow-hidden rounded-sm border border-hairline">
      <div className="mono flex flex-wrap items-center gap-x-3 gap-y-1 border-b border-hairline px-3 py-2">
        <span className="min-w-0 break-all text-ink">{file}</span>
        <span className="text-ink-muted">L{line}</span>
        <span className="text-ink-subtle">{sha.slice(0, 7)}</span>
        {permalink ? (
          <a
            href={permalink}
            target="_blank"
            rel="noreferrer"
            className="ml-auto text-signal no-underline hover:underline"
          >
            View on GitHub
          </a>
        ) : null}
      </div>
      <div className="flex min-w-0 gap-3 bg-inset px-3 py-2">
        <span aria-hidden="true" className="mono select-none text-ink-subtle">
          {line}
        </span>
        <span className="min-w-0 text-ink-muted">
          Source text is not available yet.
        </span>
      </div>
    </div>
  );
}

function ChainEnd({ findingId, endId }: { findingId: string; endId: string }) {
  if (endId === findingId) {
    return <span className="text-ink">{endId}</span>;
  }
  return (
    <Link
      to="/findings/$findingId"
      params={{ findingId: endId }}
      className="text-signal no-underline hover:underline"
    >
      {endId}
    </Link>
  );
}

export function FindingPage() {
  const { findingId } = findingRoute.useParams();
  const { data: finding } = useQuery({
    queryKey: ["finding", findingId],
    queryFn: () => findingById(findingId),
    initialData: () => findingById(findingId),
  });
  const [reviewById, setReviewById] = useState<{
    id: string;
    status: string;
  } | null>(null);
  const [errorById, setErrorById] = useState<{
    id: string;
    error: ApiError;
  } | null>(null);
  const [replayById, setReplayById] = useState<{
    id: string;
    status: string;
  } | null>(null);
  const [ticketsById, setTicketsById] = useState<{
    id: string;
    tickets: Ticket[];
  } | null>(null);
  const status =
    reviewById !== null && reviewById.id === findingId
      ? reviewById.status
      : (finding?.status ?? "");
  const error =
    errorById !== null && errorById.id === findingId ? errorById.error : null;
  const replayStatus =
    replayById !== null && replayById.id === findingId
      ? replayById.status
      : null;
  const hops = chainHops.filter(
    (hop) => hop.from_id === findingId || hop.to_id === findingId,
  );
  const findingTickets =
    ticketsById !== null && ticketsById.id === findingId
      ? ticketsById.tickets
      : [];

  const review = useMutation({
    mutationFn: (action: ReviewAction) =>
      apiRequest<{ id: string; status: string; tickets?: Ticket[] }>(
        `/findings/${findingId}/review`,
        { method: "POST", body: { action } },
      ),
    onMutate: () => {
      setErrorById(null);
      setReplayById(null);
    },
    onSuccess: (data) => {
      setReviewById({ id: findingId, status: data.status });
      setTicketsById({ id: findingId, tickets: data.tickets ?? [] });
    },
    onError: (err: unknown) => {
      setErrorById({ id: findingId, error: asApiError(err) });
    },
  });

  const replay = useMutation({
    mutationFn: () =>
      apiRequest<{ finding_id: string; replay_status: string }>(
        `/findings/${findingId}/replay`,
        { method: "POST" },
      ),
    onMutate: () => {
      setErrorById(null);
      setReplayById(null);
    },
    onSuccess: (data) => {
      setReplayById({ id: findingId, status: data.replay_status });
    },
    onError: (err: unknown) => {
      setErrorById({ id: findingId, error: asApiError(err) });
    },
  });

  const replayMutate = replay.mutate;
  useEffect(() => {
    function onKeyDown(event: KeyboardEvent) {
      if (event.metaKey || event.ctrlKey || event.altKey) {
        return;
      }
      if (event.key !== "r") {
        return;
      }
      if (document.querySelector('[role="dialog"]')) {
        return;
      }
      const target = event.target;
      if (
        target instanceof HTMLElement &&
        target.closest("input, textarea, select, [contenteditable='true']")
      ) {
        return;
      }
      event.preventDefault();
      replayMutate();
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [replayMutate]);

  if (!finding) {
    return <p className="text-ink-muted">Finding {findingId}</p>;
  }

  return (
    <div>
      <header
        role="banner"
        className="mb-5 flex flex-wrap items-end justify-between gap-4 border-b border-hairline pb-4"
      >
        <div className="min-w-0">
          <p className="mono mb-1.5 text-ink-subtle">
            Case file · {finding.run_id}
          </p>
          <h1 className="page-title">Finding {finding.id}</h1>
          <div className="mt-2.5 flex flex-wrap items-center gap-2">
            <Badge tone={severityTone(finding.severity)}>{finding.severity}</Badge>
            <Badge>{finding.vuln_class}</Badge>
            <Badge tone={statusTone(status)}>{status}</Badge>
            <span className="mono text-ink-subtle">{finding.sha}</span>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <kbd
            aria-hidden="true"
            className="rounded-xs border border-hairline px-1 text-ink-subtle"
          >
            r
          </kbd>
          <Button variant="primary" onClick={() => replay.mutate()}>
            Replay
          </Button>
          <span aria-hidden="true" className="mx-1 h-5 w-px bg-hairline" />
          <Button onClick={() => review.mutate("accept")}>Accept</Button>
          <Button onClick={() => review.mutate("reject")}>Reject</Button>
          <Button onClick={() => review.mutate("accept_risk")}>
            Accept risk
          </Button>
        </div>
      </header>
      {error ? <ErrorAlert error={error} /> : null}
      {replayStatus ? (
        <p
          role="status"
          className="mb-4 flex items-center gap-2 rounded-sm border border-hairline bg-surface px-3 py-2"
        >
          <span className="text-ink-muted">Replay</span>
          <Badge tone={statusTone(replayStatus)}>{replayStatus}</Badge>
        </p>
      ) : null}
      <div className="case-file grid grid-cols-2 gap-4">
        <Panel label="Source" title="Source">
          <SourceFrame
            repoUrl={finding.repo_url}
            sha={finding.sha}
            file={finding.file}
            line={finding.line}
          />
          <dl className={DL}>
            <dt className="text-ink-subtle">Location</dt>
            <dd className="mono m-0 break-all">
              {finding.file}:{finding.line}
            </dd>
            <dt className="text-ink-subtle">Rule</dt>
            <dd className="mono m-0">{finding.rule_id}</dd>
            <dt className="text-ink-subtle">Repository</dt>
            <dd className="mono m-0 break-all text-ink-muted">
              {finding.repo_url}
            </dd>
          </dl>
        </Panel>
        <Panel label="Proof" title="Proof">
          <dl className={DL}>
            <dt className="text-ink-subtle">Kind</dt>
            <dd className="m-0">{finding.proof.kind}</dd>
            <dt className="text-ink-subtle">Artifact</dt>
            <dd className="mono m-0 break-all">{finding.proof.artifact_uri}</dd>
            <dt className="text-ink-subtle">Replay</dt>
            <dd className="m-0">
              <code className="block rounded-sm border border-hairline bg-inset px-2 py-1.5">
                {finding.proof.replay.command}
              </code>
            </dd>
          </dl>
        </Panel>
        <Panel label="Chain" title="Chain" className="col-span-full">
          {hops.length === 0 ? (
            <Empty>No chain hops touch this finding.</Empty>
          ) : (
            <ol className="m-0 flex list-none flex-col gap-2 p-0">
              {hops.map((hop) => (
                <li
                  key={`${hop.from_id}-${hop.to_id}`}
                  className="mono flex items-center gap-2"
                >
                  <ChainEnd findingId={findingId} endId={hop.from_id} />
                  <span className="text-ink-subtle"> {hop.kind} → </span>
                  <ChainEnd findingId={findingId} endId={hop.to_id} />
                </li>
              ))}
            </ol>
          )}
        </Panel>
        <SlotPanel
          label="Knowledge"
          empty="No sources cited for this finding."
          className="col-span-full"
        />
        <SlotPanel
          label="Ticket"
          empty="No ticket published."
          className="col-span-full"
        >
          {findingTickets.map((ticket) => (
            <a
              key={ticket.id}
              href={ticket.url}
              className="mono block text-signal no-underline hover:underline"
            >
              {ticket.url}
            </a>
          ))}
        </SlotPanel>
      </div>
    </div>
  );
}

export const findingRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/findings/$findingId",
  component: FindingPage,
});
