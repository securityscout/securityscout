import { cleanup, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";

import { App } from "./app";
import { githubBlobUrl } from "./routes/findings.$findingId";

const SHA = "deadbeefcafebabedeadbeefcafebabe";
const REPO = "https://github.com/acme/app.git";
const BLOB = `https://github.com/acme/app/blob/${SHA}`;

const fetchMock = vi.fn();

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("githubBlobUrl", () => {
  test("builds a line permalink from a .git or bare github url", () => {
    expect(githubBlobUrl(REPO, SHA, "src/a.py", 1)).toBe(
      `${BLOB}/src/a.py#L1`,
    );
    expect(githubBlobUrl("https://github.com/acme/app", SHA, "src/a.py", 1)).toBe(
      `${BLOB}/src/a.py#L1`,
    );
  });

  test("rejects other hosts, ssh remotes and empty inputs", () => {
    expect(githubBlobUrl("https://gitlab.com/acme/app.git", SHA, "src/a.py", 1)).toBeNull();
    expect(githubBlobUrl("git@github.com:acme/app.git", SHA, "src/a.py", 1)).toBeNull();
    expect(githubBlobUrl("", SHA, "src/a.py", 1)).toBeNull();
    expect(githubBlobUrl(REPO, "", "src/a.py", 1)).toBeNull();
  });

  test("rejects a query or fragment and dot owner or repo", () => {
    expect(githubBlobUrl("https://github.com/acme/app?x#y", SHA, "src/a.py", 1)).toBeNull();
    expect(githubBlobUrl("https://github.com/../..", SHA, "src/a.py", 1)).toBeNull();
    expect(githubBlobUrl("https://github.com/acme/..", SHA, "src/a.py", 1)).toBeNull();
    expect(githubBlobUrl("https://github.com/acme/..git", SHA, "src/a.py", 1)).toBeNull();
  });

  test("rejects a sha that is not lowercase hex", () => {
    expect(githubBlobUrl(REPO, "../..", "src/a.py", 1)).toBeNull();
    expect(githubBlobUrl(REPO, "DEADBEEF!", "src/a.py", 1)).toBeNull();
  });

  test("rejects empty or dot file segments", () => {
    for (const file of ["../x", "src//a.py", "", "./a.py"]) {
      expect(githubBlobUrl(REPO, SHA, file, 1)).toBeNull();
    }
  });

  test("rejects a line that is not a positive integer", () => {
    for (const line of [0, -1, 1.5, 1e21]) {
      expect(githubBlobUrl(REPO, SHA, "src/a.py", line)).toBeNull();
    }
  });

  test("encodes each path segment", () => {
    expect(githubBlobUrl(REPO, SHA, "src/my file#?.py", 3)).toBe(
      `${BLOB}/src/my%20file%23%3F.py#L3`,
    );
  });

  test("returns null for a path that cannot be encoded", () => {
    expect(githubBlobUrl(REPO, SHA, "src/a\ud800.py", 1)).toBeNull();
  });
});

test("the source pane frames the flagged line with a github permalink", () => {
  render(<App initialPath="/findings/f1" />);

  const source = screen.getByRole("region", { name: /^source$/i });
  expect(within(source).getByText("src/a.py")).toBeInTheDocument();
  expect(within(source).getByText("L1")).toBeInTheDocument();
  expect(within(source).getByText("deadbee")).toBeInTheDocument();
  expect(
    within(source).getByText("Source text is not available yet."),
  ).toBeInTheDocument();
  expect(within(source).getByText("1")).toHaveAttribute("aria-hidden", "true");

  const link = within(source).getByRole("link", { name: /view on github/i });
  expect(link).toHaveAttribute("href", `${BLOB}/src/a.py#L1`);
  expect(link).toHaveAttribute("target", "_blank");
  expect(link).toHaveAttribute("rel", "noreferrer");

  expect(source).toHaveTextContent("src/a.py:1");
  expect(screen.getByRole("region", { name: /^knowledge$/i })).toBeEmptyDOMElement();
  expect(screen.getAllByRole("button", { name: /^replay$/i })).toHaveLength(1);
  expect(fetchMock).not.toHaveBeenCalled();
});

test("the permalink follows the finding", () => {
  render(<App initialPath="/findings/f2" />);

  const source = screen.getByRole("region", { name: /^source$/i });
  const link = within(source).getByRole("link", { name: /view on github/i });
  expect(link.getAttribute("href")).toMatch(/\/src\/b\.py#L2$/);
  expect(fetchMock).not.toHaveBeenCalled();
});
