import { useForm } from "@tanstack/react-form";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { createRoute, Link } from "@tanstack/react-router";
import { useState } from "react";

import { apiRequest } from "../api";
import { engagement } from "../fixtures";
import { asApiError, Badge, Button, ErrorAlert, fieldLabel, statusTone } from "../ui";
import { rootRoute } from "./__root";

type LastRun = { id: string; status: string; started_at: string | null };

// Only GET /engagements carries the summary fields; the fixture row and rows
// added from a POST response have neither until the next list fetch.
type EngagementRow = {
  id: string;
  name: string;
  org: string;
  last_run?: LastRun | null;
  finding_count?: number;
};

type EngagementResponse = EngagementRow & {
  policy_json: Record<string, unknown>;
  created_at: string;
};

type ImportResponse = EngagementResponse & { repos: unknown[] };

type FormError = { error: string; detail: string };

const REPO_URL_RE =
  /^(?:https?:\/\/(?:www\.)?github\.com\/)?([^/\s]+)\/([^/\s]+?)(?:\.git)?\/?$/;

function parseRepoUrl(input: string): { name: string; org: string } | null {
  const match = REPO_URL_RE.exec(input.trim());
  if (!match) {
    return null;
  }
  return { org: match[1], name: match[2] };
}

async function fetchEngagements(): Promise<EngagementRow[]> {
  const data = await apiRequest<{ engagements: EngagementRow[] }>("/engagements");
  return data.engagements;
}

export function EngagementsPage() {
  const queryClient = useQueryClient();
  const [invalidUrlError, setInvalidUrlError] = useState<FormError | null>(null);

  const {
    data: rows,
    error: listError,
    isError: isListError,
  } = useQuery({
    queryKey: ["engagements"],
    queryFn: fetchEngagements,
    initialData: [engagement],
    staleTime: 0,
  });

  function addRow(row: EngagementRow) {
    queryClient.setQueryData<EngagementRow[]>(["engagements"], (old) => [
      ...(old ?? []),
      row,
    ]);
  }

  const importMutation = useMutation({
    mutationFn: (org: string) =>
      apiRequest<ImportResponse>("/engagements/import", {
        method: "POST",
        body: { org },
      }),
    onSuccess: (body) => addRow({ id: body.id, name: body.name, org: body.org }),
  });

  const createMutation = useMutation({
    mutationFn: (body: {
      name: string;
      org: string;
      policy_json: Record<string, unknown>;
    }) => apiRequest<EngagementResponse>("/engagements", { method: "POST", body }),
    onSuccess: (body) => addRow({ id: body.id, name: body.name, org: body.org }),
  });

  const form = useForm({
    defaultValues: { org: "", repoUrl: "" },
    onSubmit: async ({ value, formApi }) => {
      importMutation.reset();
      createMutation.reset();
      const repoUrl = value.repoUrl.trim();
      const org = value.org.trim();
      if (repoUrl) {
        const parsed = parseRepoUrl(repoUrl);
        if (!parsed) {
          setInvalidUrlError({
            error: "invalid_url",
            detail: "enter a github.com repo URL or owner/name",
          });
          return;
        }
        setInvalidUrlError(null);
        try {
          await createMutation.mutateAsync({
            name: parsed.name,
            org: parsed.org,
            policy_json: {},
          });
          formApi.reset();
        } catch {
          // surfaced via createMutation.isError / .error
        }
        return;
      }
      if (org) {
        setInvalidUrlError(null);
        try {
          await importMutation.mutateAsync(org);
          formApi.reset();
        } catch {
          // surfaced via importMutation.isError / .error
        }
      }
    },
  });

  const alert = isListError
    ? asApiError(listError)
    : importMutation.isError
      ? asApiError(importMutation.error)
      : createMutation.isError
        ? asApiError(createMutation.error)
        : invalidUrlError;

  return (
    <div>
      <h1 className="page-title">Engagements</h1>
      <p className="mt-1.5 text-ink-muted">
        Repositories and GitHub orgs under assessment.
      </p>
      <div className="mt-4 border-t border-hairline pt-5">
        {alert ? <ErrorAlert error={alert} /> : null}
        <form
          className="mb-4 flex flex-wrap items-end gap-3 rounded-sm border border-hairline bg-surface px-4 py-3"
          onSubmit={(event) => {
            event.preventDefault();
            event.stopPropagation();
            void form.handleSubmit();
          }}
        >
          <form.Field name="org">
            {(field) => (
              <label className={fieldLabel}>
                Org
                <input
                  className="w-56"
                  value={field.state.value}
                  onChange={(event) => field.handleChange(event.target.value)}
                />
              </label>
            )}
          </form.Field>
          <span aria-hidden="true" className="mono pb-1.5 text-ink-subtle">
            or
          </span>
          <form.Field name="repoUrl">
            {(field) => (
              <label className={fieldLabel}>
                Repo URL
                <input
                  className="w-80"
                  placeholder="owner/name"
                  value={field.state.value}
                  onChange={(event) => field.handleChange(event.target.value)}
                />
              </label>
            )}
          </form.Field>
          <Button type="submit" variant="primary">
            Add
          </Button>
        </form>
        <div className="overflow-hidden rounded-sm border border-hairline bg-surface">
          <table className="data-table">
            <thead>
              <tr>
                <th>ID</th>
                <th>Name</th>
                <th>Org</th>
                <th>Last run</th>
                <th className="text-right">Findings</th>
              </tr>
            </thead>
            <tbody>
              {rows.length === 0 ? (
                <tr>
                  <td colSpan={5} className="py-8 text-center text-ink-muted">
                    No GitHub token. Paste a fine-scoped PAT or run{" "}
                    <code className="text-ink">gh auth login</code>.
                  </td>
                </tr>
              ) : (
                rows.map((row) => (
                  <tr key={row.id}>
                    <td className="mono">
                      <Link
                        to="/engagements/$engId"
                        params={{ engId: row.id }}
                        className="text-signal no-underline hover:underline"
                      >
                        {row.id}
                      </Link>
                    </td>
                    <td className="font-medium">{row.name}</td>
                    <td className="text-ink-muted">{row.org}</td>
                    <td>
                      {row.last_run ? (
                        <span className="inline-flex flex-wrap items-center gap-2">
                          <Badge tone={statusTone(row.last_run.status)}>
                            {row.last_run.status}
                          </Badge>
                          {/* Always underlined: it shares the cell with badge text, and
                              signal on ink alone fails axe link-in-text-block. */}
                          <Link
                            to="/engagements/$engId/runs/$runId"
                            params={{ engId: row.id, runId: row.last_run.id }}
                            className="mono text-signal underline break-all"
                          >
                            {row.last_run.id}
                          </Link>
                        </span>
                      ) : (
                        <span className="text-ink-muted">
                          {row.last_run === null ? "No runs" : "—"}
                        </span>
                      )}
                    </td>
                    <td className="mono tabular-nums text-right">
                      {typeof row.finding_count === "number"
                        ? String(row.finding_count)
                        : "—"}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

export const indexRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/",
  component: EngagementsPage,
});
