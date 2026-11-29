import { cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, expect, test, vi } from "vitest";

import { App } from "./app";

function jsonResponse(status: number, body: unknown): Promise<Response> {
  return Promise.resolve(
    new Response(JSON.stringify(body), {
      status,
      headers: { "Content-Type": "application/json" },
    }),
  );
}

const fetchMock = vi.fn();

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const betaRow = {
  id: "eng_7",
  name: "beta-app",
  org: "beta",
  policy_json: {},
  created_at: "2026-01-01T00:00:00Z",
  last_run: { id: "run_9", status: "running", started_at: "2026-01-02T03:04:05Z" },
  finding_count: 3,
};

async function cellsOf(name: RegExp): Promise<HTMLElement[]> {
  const row = await screen.findByRole("row", { name });
  return within(row).getAllByRole("cell");
}

function isMuted(cell: HTMLElement, text: string): boolean {
  return (
    cell.classList.contains("text-ink-muted") ||
    within(cell).getByText(text).classList.contains("text-ink-muted")
  );
}

test("headers are ID, Name, Org, Last run, Findings with Findings right-aligned", async () => {
  fetchMock.mockReturnValueOnce(jsonResponse(200, { engagements: [] }));
  render(<App initialPath="/" />);

  await screen.findByRole("row", { name: /No GitHub token/i });
  const headers = screen.getAllByRole("columnheader");
  expect(headers.map((cell) => cell.textContent)).toEqual([
    "ID",
    "Name",
    "Org",
    "Last run",
    "Findings",
  ]);
  expect(headers[4]).toHaveClass("text-right");
});

test("empty state cell spans five columns", async () => {
  fetchMock.mockReturnValueOnce(jsonResponse(200, { engagements: [] }));
  render(<App initialPath="/" />);

  const row = await screen.findByRole("row", { name: /No GitHub token/i });
  const cells = within(row).getAllByRole("cell");
  expect(cells).toHaveLength(1);
  expect(cells[0]).toHaveAttribute("colspan", "5");
});

test("last run shows a status badge and an underlined run link; findings shows the count", async () => {
  fetchMock.mockReturnValueOnce(jsonResponse(200, { engagements: [betaRow] }));
  render(<App initialPath="/" />);

  const cells = await cellsOf(/beta-app/);
  expect(cells).toHaveLength(5);

  const link = within(cells[3]).getByRole("link", { name: "run_9" });
  expect(link).toHaveAttribute("href", "/engagements/eng_7/runs/run_9");
  expect(link).toHaveClass("underline", "break-all", "mono");

  const status = within(cells[3]).getByText("running");
  expect(status).toHaveClass("text-signal");
  expect(status.closest("a")).toBeNull();

  expect(cells[3].textContent).toBe("runningrun_9");
  expect(cells[3].textContent).not.toContain("2026");
  expect(cells[3].hasAttribute("title")).toBe(false);
  expect(cells[3].querySelector("[title]")).toBeNull();

  expect(cells[4].textContent).toBe("3");
  expect(cells[4]).toHaveClass("tabular-nums", "text-right");
});

test("last_run null shows a muted No runs; a zero count shows 0 in default ink", async () => {
  fetchMock.mockReturnValueOnce(
    jsonResponse(200, {
      engagements: [{ ...betaRow, last_run: null, finding_count: 0 }],
    }),
  );
  render(<App initialPath="/" />);

  const cells = await cellsOf(/beta-app/);
  expect(cells[3].textContent).toBe("No runs");
  expect(within(cells[3]).queryByRole("link")).toBeNull();
  expect(isMuted(cells[3], "No runs")).toBe(true);
  expect(cells[4].textContent).toBe("0");
  expect(cells[4]).not.toHaveClass("text-ink-muted");
});

test("a large count is not grouped", async () => {
  fetchMock.mockReturnValueOnce(
    jsonResponse(200, { engagements: [{ ...betaRow, finding_count: 1234 }] }),
  );
  render(<App initialPath="/" />);

  await screen.findByRole("link", { name: "run_9" });
  const cells = await cellsOf(/beta-app/);
  expect(cells[4].textContent).toBe("1234");
});

test("a row without summary fields shows placeholders", async () => {
  fetchMock.mockReturnValueOnce(
    jsonResponse(200, {
      engagements: [{ id: "eng_8", name: "gamma-app", org: "gamma" }],
    }),
  );
  render(<App initialPath="/" />);

  const cells = await cellsOf(/gamma-app/);
  expect(cells[3].textContent).toBe("—");
  expect(within(cells[3]).queryByRole("link")).toBeNull();
  expect(isMuted(cells[3], "—")).toBe(true);
  expect(cells[4].textContent).toBe("—");
});

test("last run and findings cells decide independently", async () => {
  fetchMock.mockReturnValueOnce(
    jsonResponse(200, {
      engagements: [
        {
          id: "eng_4",
          name: "delta-app",
          org: "delta",
          last_run: { id: "run_4", status: "done", started_at: null },
        },
        { id: "eng_5", name: "omega-app", org: "omega", finding_count: 5 },
      ],
    }),
  );
  render(<App initialPath="/" />);

  const delta = await cellsOf(/delta-app/);
  expect(within(delta[3]).getByRole("link", { name: "run_4" })).toBeInTheDocument();
  expect(delta[4].textContent).toBe("—");

  const omega = await cellsOf(/omega-app/);
  expect(omega[3].textContent).toBe("—");
  expect(omega[4].textContent).toBe("5");
});

test("the fixture row shows placeholders before the list loads", async () => {
  fetchMock.mockReturnValueOnce(new Promise(() => {}));
  render(<App initialPath="/" />);

  const cells = await cellsOf(/acme-web/);
  expect(cells).toHaveLength(5);
  expect(cells[3].textContent).toBe("—");
  expect(cells[4].textContent).toBe("—");
});

test("GET /engagements is the only fetch on the page", async () => {
  fetchMock.mockReturnValueOnce(jsonResponse(200, { engagements: [betaRow] }));
  render(<App initialPath="/" />);

  await screen.findByRole("link", { name: "run_9" });
  expect(fetchMock).toHaveBeenCalledTimes(1);
  expect(fetchMock.mock.calls[0][0]).toBe("/engagements");
  expect(fetchMock.mock.calls[0][1]).toMatchObject({ method: "GET" });
});

test("a row added from POST shows placeholders and the list is not refetched", async () => {
  const user = userEvent.setup();
  fetchMock.mockReturnValueOnce(jsonResponse(200, { engagements: [] }));
  render(<App initialPath="/" />);
  await screen.findByRole("row", { name: /No GitHub token/i });

  fetchMock.mockReturnValueOnce(
    jsonResponse(201, {
      id: "eng_3",
      name: "app",
      org: "acme",
      policy_json: {},
      created_at: "2026-01-01T00:00:00Z",
    }),
  );
  await user.type(screen.getByLabelText("Repo URL"), "acme/app");
  await user.click(screen.getByRole("button", { name: /^add$/i }));

  const cells = await cellsOf(/eng_3/);
  expect(cells[3].textContent).toBe("—");
  expect(cells[4].textContent).toBe("—");
  expect(fetchMock).toHaveBeenCalledTimes(2);
  expect(fetchMock.mock.calls[0][0]).toBe("/engagements");
  expect(fetchMock.mock.calls[0][1]).toMatchObject({ method: "GET" });
  expect(fetchMock.mock.calls[1][0]).toBe("/engagements");
  expect(fetchMock.mock.calls[1][1]).toMatchObject({ method: "POST" });
});
