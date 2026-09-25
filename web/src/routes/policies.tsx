import { useMutation, useQuery } from "@tanstack/react-query";
import { createRoute } from "@tanstack/react-router";
import { type ReactNode, useId, useState } from "react";

import { apiRequest } from "../api";
import { asApiError, Button, ErrorAlert, PageHeader } from "../ui";
import { rootRoute } from "./__root";

const BLAST_RADII = ["safe", "intrusive", "destructive"] as const;

type BlastRadius = (typeof BLAST_RADII)[number];

type Policies = {
  scope: Record<string, unknown>;
  blast_radius: BlastRadius;
  budget: Record<string, unknown>;
  models: Record<string, unknown>;
  auto_publish: boolean;
};

type Alert = { error: string; detail: string };

const JSON_FIELDS = [
  { key: "scope", label: "Scope" },
  { key: "budget", label: "Budget" },
  { key: "models", label: "Models" },
] as const;

function pretty(value: unknown): string {
  return JSON.stringify(value, null, 2);
}

function parseObject(source: string): Record<string, unknown> | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(source);
  } catch {
    return null;
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    return null;
  }
  return parsed as Record<string, unknown>;
}

const FIELDSET = "m-0 min-w-0 rounded-sm border border-hairline bg-surface p-0";

const LEGEND =
  "float-left flex h-10 w-full items-center border-b border-hairline px-4 text-lg font-semibold";

function SettingRow({
  label,
  help,
  children,
}: {
  label: string;
  help: string;
  children: (id: string, helpId: string) => ReactNode;
}) {
  const id = useId();
  const helpId = `${id}-help`;
  return (
    <div className="clear-both grid grid-cols-[13rem_minmax(0,1fr)] items-start gap-6 border-b border-hairline px-4 py-3.5 last:border-b-0">
      <div>
        <label htmlFor={id} className="font-medium">
          {label}
        </label>
        <p id={helpId} className="mt-0.5 mb-0 text-sm text-ink-subtle">
          {help}
        </p>
      </div>
      <div className="flex min-h-7 items-center">{children(id, helpId)}</div>
    </div>
  );
}

function PoliciesForm({ loaded }: { loaded: Policies }) {
  const [text, setText] = useState({
    scope: pretty(loaded.scope),
    budget: pretty(loaded.budget),
    models: pretty(loaded.models),
  });
  const [blastRadius, setBlastRadius] = useState<BlastRadius>(
    loaded.blast_radius,
  );
  const [autoPublish, setAutoPublish] = useState(loaded.auto_publish);
  const [invalid, setInvalid] = useState<Alert | null>(null);

  const save = useMutation({
    mutationFn: (body: Policies) =>
      apiRequest<Policies>("/policies", { method: "PUT", body }),
  });

  function submit() {
    save.reset();
    const parsed = JSON_FIELDS.map((field) => parseObject(text[field.key]));
    const badIndex = parsed.findIndex((value) => value === null);
    if (badIndex !== -1) {
      setInvalid({
        error: "invalid_request",
        detail: `${JSON_FIELDS[badIndex].label} is not a JSON object`,
      });
      return;
    }
    setInvalid(null);
    const [scope, budget, models] = parsed as Record<string, unknown>[];
    save.mutate({
      scope,
      blast_radius: blastRadius,
      budget,
      models,
      auto_publish: autoPublish,
    });
  }

  const alert = invalid ?? (save.isError ? asApiError(save.error) : null);

  return (
    <>
      {alert ? <ErrorAlert error={alert} /> : null}
      <form
        className="policy-form flex max-w-4xl flex-col gap-4"
        onChange={() => {
          if (save.isSuccess) {
            save.reset();
          }
        }}
        onSubmit={(event) => {
          event.preventDefault();
          submit();
        }}
      >
        <fieldset className={FIELDSET}>
          <legend className={LEGEND}>Execution</legend>
          <SettingRow label="Blast radius" help="Most intrusive action a run may take.">
            {(id, helpId) => (
              <select
                id={id}
                aria-describedby={helpId}
                className="w-48"
                value={blastRadius}
                onChange={(event) =>
                  setBlastRadius(event.target.value as BlastRadius)
                }
              >
                {BLAST_RADII.map((radius) => (
                  <option key={radius} value={radius}>
                    {radius}
                  </option>
                ))}
              </select>
            )}
          </SettingRow>
        </fieldset>
        <fieldset className={FIELDSET}>
          <legend className={LEGEND}>Automation</legend>
          <SettingRow
            label="Auto-publish"
            help="Publish tickets without a manual review step."
          >
            {(id, helpId) => (
              <input
                id={id}
                aria-describedby={helpId}
                type="checkbox"
                checked={autoPublish}
                onChange={(event) => setAutoPublish(event.target.checked)}
              />
            )}
          </SettingRow>
        </fieldset>
        <fieldset className={FIELDSET}>
          <legend className={LEGEND}>Configuration</legend>
          {JSON_FIELDS.map((field) => (
            <SettingRow key={field.key} label={field.label} help="JSON object.">
              {(id, helpId) => (
                <textarea
                  id={id}
                  aria-describedby={helpId}
                  spellCheck={false}
                  className="mono min-h-28 w-full resize-y leading-relaxed"
                  value={text[field.key]}
                  onChange={(event) =>
                    setText((old) => ({ ...old, [field.key]: event.target.value }))
                  }
                />
              )}
            </SettingRow>
          ))}
        </fieldset>
        <div className="flex items-center gap-3">
          <Button type="submit" variant="primary" disabled={save.isPending}>
            Save
          </Button>
          {save.isSuccess ? <span className="text-ok">Saved.</span> : null}
        </div>
      </form>
    </>
  );
}

export function PoliciesPage() {
  const { data, error, isError } = useQuery({
    queryKey: ["policies"],
    queryFn: () => apiRequest<Policies>("/policies"),
    staleTime: 0,
  });

  return (
    <>
      <PageHeader
        title="Policies"
        meta="Guardrails every run is held to."
      />
      {isError ? <ErrorAlert error={asApiError(error)} /> : null}
      {data ? <PoliciesForm loaded={data} /> : null}
    </>
  );
}

export const policiesRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/policies",
  component: PoliciesPage,
});
