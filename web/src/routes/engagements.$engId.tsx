import { useQuery } from "@tanstack/react-query";
import { createRoute, Link, useNavigate } from "@tanstack/react-router";
import {
  createColumnHelper,
  flexRender,
  getCoreRowModel,
  useReactTable,
  type Row as TableRow,
} from "@tanstack/react-table";
import {
  type CSSProperties,
  Fragment,
  useEffect,
  useMemo,
  useState,
} from "react";

import { apiRequest } from "../api";
import { findingById, findingsForEngagement } from "../fixtures";
import {
  asApiError,
  Badge,
  Empty,
  ErrorAlert,
  PageHeader,
  Panel,
  plural,
  severityVar,
  statusTone,
} from "../ui";
import { rootRoute } from "./__root";

type KernelFinding = {
  id: string;
  repo_url: string;
  sha: string;
  rule_id: string;
  file: string;
  line: number;
  status: string;
  run_id: string;
  source_kind: string;
};

type Row = KernelFinding & { severity: string; vuln_class: string };

function toRow(kernel: KernelFinding): Row {
  const fixture = findingById(kernel.id);
  return {
    ...kernel,
    severity: fixture?.severity ?? "",
    vuln_class: fixture?.vuln_class ?? "",
  };
}

async function fetchFindings(engId: string): Promise<Row[]> {
  const data = await apiRequest<{ findings: KernelFinding[] }>(
    `/findings?engagement_id=${encodeURIComponent(engId)}`,
  );
  return data.findings.map(toRow);
}

const columnHelper = createColumnHelper<Row>();

const columns = [
  columnHelper.accessor("id", { header: "ID" }),
  columnHelper.accessor("severity", { header: "Severity" }),
  columnHelper.accessor("vuln_class", { header: "Class" }),
  columnHelper.display({
    id: "location",
    header: "Location",
    cell: (info) => `${info.row.original.file}:${info.row.original.line}`,
  }),
  columnHelper.accessor("status", { header: "Status" }),
  columnHelper.accessor("rule_id", { header: "Rule" }),
];

const CELL_CLASS: Record<string, string> = {
  id: "mono",
  vuln_class: "mono",
  location: "mono text-ink-muted",
  rule_id: "mono text-ink-subtle",
};

type RuleGroup = { ruleId: string; rows: TableRow<Row>[] };

function groupByRule(rows: TableRow<Row>[]): RuleGroup[] {
  const groups: RuleGroup[] = [];
  for (const row of rows) {
    const group = groups.find((each) => each.ruleId === row.original.rule_id);
    if (group) {
      group.rows.push(row);
    } else {
      groups.push({ ruleId: row.original.rule_id, rows: [row] });
    }
  }
  return groups;
}

export function EngagementPage() {
  const { engId } = engagementRoute.useParams();
  const navigate = useNavigate();
  const {
    data: rows,
    error,
    isError,
  } = useQuery({
    queryKey: ["findings", engId],
    queryFn: () => fetchFindings(engId),
    initialData: () => findingsForEngagement(engId).map(toRow),
    staleTime: 0,
  });
  const [selectedId, setSelectedId] = useState(rows[0]?.id ?? "");
  if (rows.length > 0 && !rows.some((row) => row.id === selectedId)) {
    setSelectedId(rows[0].id);
  }

  const table = useReactTable({
    data: rows,
    columns,
    getCoreRowModel: getCoreRowModel(),
  });

  const groups = useMemo(
    () => groupByRule(table.getRowModel().rows),
    [table, rows],
  );
  const orderedIds = useMemo(
    () => groups.flatMap((group) => group.rows.map((row) => row.original.id)),
    [groups],
  );
  const selected = rows.find((row) => row.id === selectedId);

  useEffect(() => {
    function onKeyDown(event: KeyboardEvent) {
      if (event.metaKey || event.ctrlKey || event.altKey) {
        return;
      }
      if (event.key !== "j" && event.key !== "k" && event.key !== "Enter") {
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
      if (event.key === "Enter") {
        if (selectedId) {
          navigate({
            to: "/findings/$findingId",
            params: { findingId: selectedId },
          });
        }
        return;
      }
      setSelectedId((current) => {
        const index = orderedIds.indexOf(current);
        const next =
          event.key === "j"
            ? Math.min(index + 1, orderedIds.length - 1)
            : Math.max(index - 1, 0);
        return orderedIds[next] ?? current;
      });
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [orderedIds, selectedId, navigate]);

  return (
    <>
      {isError ? <ErrorAlert error={asApiError(error)} /> : null}
      <PageHeader
        eyebrow={`Engagement ${engId}`}
        title="Findings"
        meta={`${plural(rows.length, "finding")} across ${plural(groups.length, "rule")}`}
        actions={
          <label className="flex h-7 cursor-default items-center gap-2 rounded-sm border border-hairline bg-surface px-2.5 text-sm text-ink-muted">
            <input type="checkbox" checked disabled />
            Group by rule
          </label>
        }
      />
      <div className="grid grid-cols-[minmax(0,1fr)_18rem] items-start gap-4">
        <div className="overflow-hidden rounded-sm border border-hairline bg-surface">
          <table className="data-table">
            <thead>
              {table.getHeaderGroups().map((group) => (
                <tr key={group.id}>
                  {group.headers.map((header) => (
                    <th key={header.id}>
                      {flexRender(
                        header.column.columnDef.header,
                        header.getContext(),
                      )}
                    </th>
                  ))}
                </tr>
              ))}
            </thead>
            <tbody>
              {groups.map((group) => (
                <Fragment key={group.ruleId}>
                  <tr>
                    <th
                      scope="colgroup"
                      colSpan={columns.length}
                      className="h-7! border-t border-hairline bg-page! text-signal!"
                    >
                      {group.ruleId}{" "}
                      <span className="ml-1.5 text-ink-subtle">
                        {group.rows.length}
                      </span>
                    </th>
                  </tr>
                  {group.rows.map((row) => (
                    <tr
                      key={row.id}
                      aria-selected={row.original.id === selectedId}
                      onClick={() => setSelectedId(row.original.id)}
                      className="cursor-default"
                    >
                      {row.getVisibleCells().map((cell) => (
                        <td
                          key={cell.id}
                          className={CELL_CLASS[cell.column.id]}
                          style={
                            cell.column.id === "severity"
                              ? ({
                                  "--sev": `var(${severityVar(row.original.severity)})`,
                                } as CSSProperties)
                              : undefined
                          }
                        >
                          {cell.column.id === "id" ? (
                            <Link
                              to="/findings/$findingId"
                              params={{ findingId: row.original.id }}
                              className="text-signal no-underline hover:underline"
                            >
                              {row.original.id}
                            </Link>
                          ) : cell.column.id === "severity" ? (
                            <span className="inline-flex items-center gap-1.5 font-medium">
                              <span
                                aria-hidden="true"
                                className="size-1.5 rounded-full bg-(--sev)"
                              />
                              {row.original.severity}
                            </span>
                          ) : cell.column.id === "status" ? (
                            <Badge tone={statusTone(row.original.status)}>
                              {row.original.status}
                            </Badge>
                          ) : (
                            flexRender(
                              cell.column.columnDef.cell,
                              cell.getContext(),
                            )
                          )}
                        </td>
                      ))}
                    </tr>
                  ))}
                </Fragment>
              ))}
            </tbody>
          </table>
        </div>
        <Panel label="Detail" title="Detail" className="sticky top-16">
          {selected ? (
            <>
              <dl className="grid grid-cols-[5rem_minmax(0,1fr)] gap-x-3 gap-y-2.5">
                <dt className="text-ink-subtle">Location</dt>
                <dd className="mono m-0 break-all">
                  {selected.file}:{selected.line}
                </dd>
                <dt className="text-ink-subtle">Status</dt>
                <dd className="m-0">
                  <Badge tone={statusTone(selected.status)}>
                    {selected.status}
                  </Badge>
                </dd>
                <dt className="text-ink-subtle">Class</dt>
                <dd className="mono m-0">{selected.vuln_class}</dd>
                <dt className="text-ink-subtle">Rule</dt>
                <dd className="mono m-0 break-all">{selected.rule_id}</dd>
              </dl>
              <p className="mono mt-4 mb-0 border-t border-hairline pt-3 text-ink-subtle">
                j / k to move · Enter to open
              </p>
            </>
          ) : (
            <Empty>No finding selected.</Empty>
          )}
        </Panel>
      </div>
    </>
  );
}

export const engagementRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/engagements/$engId",
  component: EngagementPage,
});
