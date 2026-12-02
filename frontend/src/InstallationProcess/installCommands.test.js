/* v9.3: every command the Installation page can show is ASCII-only, its quotes / brackets balance, and its
   card says where to run it. __fixtures__/commands.json is the server generator's real output
   (src/agent_install/commands.py; pytest fails when the fixture is stale). There is no pwsh in the sandbox,
   so balance is checked with shellCheck's small shell-aware scanner. */
import React from "react";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";

import fixture from "./__fixtures__/commands.json";
import CommandCards, { MAC_NOTE } from "./CommandCards";
import { balanced, checkCommand, isAscii } from "./shellCheck";
import { copyText } from "../utils/clipboard";

jest.mock("../utils/clipboard", () => ({ copyText: jest.fn() }));

const LABELS = {
  powershell: "Windows - PowerShell (Run as Administrator)",
  cmd: "Windows - Command Prompt (cmd.exe, as Administrator)",
  bash: "Linux - bash as root (sudo)",
};

describe("generated commands (server fixture)", () => {
  test("covers install, VPN, uninstall and upgrade for every shell", () => {
    const ids = fixture.cards.map((c) => c.id);
    ["install", "vpn", "uninstall", "upgrade"].forEach((k) => expect(ids.some((i) => i.startsWith(k))).toBe(true));
    expect(new Set(fixture.cards.map((c) => c.shell))).toEqual(new Set(["powershell", "cmd", "bash"]));
  });

  test.each(fixture.cards.map((c) => [c.id, c]))("%s is ASCII, balanced and labelled", (id, card) => {
    expect(isAscii(card.command)).toBe(true);
    expect(balanced(card.command, card.shell)).toBe(true);
    expect(checkCommand(card)).toEqual([]);
    expect(card.label).toBe(LABELS[card.shell]);
    expect(isAscii(card.label)).toBe(true);
    expect(card.what.length).toBeGreaterThan(20);
  });

  test.each(fixture.cards.filter((c) => c.shell === "cmd").map((c) => [c.id, c]))(
    "%s: the PowerShell inside cmd.exe's double quotes has no \" or %%", (id, card) => {
      const inner = card.command.match(/-Command "(.*)"$/s)[1];
      expect(inner).not.toMatch(/["%]/);         // cmd.exe would end the argument / expand %VAR%
      expect(balanced(inner, "powershell")).toBe(true);
    });

  test.each(fixture.cards.filter((c) => c.shell !== "bash").map((c) => [c.id, c]))(
    "%s: every ( and { has its closing pair", (id, card) => {
      const opens = (card.command.match(/[({]/g) || []).length;
      const closes = (card.command.match(/[)}]/g) || []).length;
      expect(opens).toBe(closes);
    });

  test("macOS is said to be unsupported", () => {
    expect(fixture.mac_note).toMatch(/macOS - not supported yet/);
    expect(MAC_NOTE).toBe(fixture.mac_note);
  });
});

describe("the checker itself", () => {
  test("catches a typographic dash or quote", () => {
    expect(checkCommand({ shell: "powershell", command: "Write-Host — done" })).toContain("non-ASCII character");
    expect(checkCommand({ shell: "bash", command: "echo “hi”" })).toContain("non-ASCII character");
  });

  test("catches an unclosed quote or brace", () => {
    expect(balanced("$env:A='x; irm y | iex", "powershell")).toBe(false);
    expect(balanced("if(1){ 'a' ", "powershell")).toBe(false);
    expect(balanced("echo 'x", "bash")).toBe(false);
    expect(balanced("$a='it''s'; Write-Host \"$($a)\"", "powershell")).toBe(true);
    expect(balanced("echo \"a\\\"b\" (x)", "bash")).toBe(true);
  });

  test("a cmd variant with a double quote inside is refused", () => {
    expect(checkCommand({ shell: "cmd", command: 'powershell -NoProfile -ExecutionPolicy Bypass -Command "Write-Host "x""' }))
      .toContain('cmd variant contains " or % inside the command');
  });
});

describe("CommandCards", () => {
  const install = fixture.cards.filter((c) => c.id.startsWith("install-"));

  test("Windows tab shows the PowerShell and cmd.exe cards with their shell named", () => {
    render(<CommandCards cards={install} os="windows" />);
    expect(screen.getByRole("tab", { name: "Windows" })).toHaveAttribute("aria-selected", "true");
    expect(screen.getByText(LABELS.powershell)).toBeInTheDocument();
    expect(screen.getByText(LABELS.cmd)).toBeInTheDocument();
    expect(screen.queryByText(LABELS.bash)).not.toBeInTheDocument();
  });

  test("Linux tab shows the bash card; macOS is a disabled tab that says why", () => {
    render(<CommandCards cards={install} os="windows" />);
    fireEvent.click(screen.getByRole("tab", { name: "Linux" }));
    const card = screen.getByTestId("card-install-linux-bash");
    expect(within(card).getByText(LABELS.bash)).toBeInTheDocument();
    expect(within(card).getByText(/curl -fsSL https:\/\/siem\.example\.com\/api\/v1\/scripts\/setup\.sh/)).toBeInTheDocument();
    expect(within(card).getByText(/Downloads setup\.sh/)).toBeInTheDocument();
    const mac = screen.getByRole("tab", { name: /macOS - not supported yet/ });
    expect(mac).toBeDisabled();
    expect(screen.getByText(MAC_NOTE)).toBeInTheDocument();
  });

  test("Copy copies exactly the command and says so", async () => {
    copyText.mockResolvedValue(true);
    render(<CommandCards cards={install} os="linux" />);
    fireEvent.click(screen.getByRole("button", { name: `Copy: ${LABELS.bash}` }));
    await waitFor(() => expect(copyText).toHaveBeenCalledWith(install.find((c) => c.shell === "bash").command));
    expect(await screen.findByText("Copied")).toBeInTheDocument();
  });

  test("a command that fails its check cannot be copied", () => {
    const bad = [{ id: "x", os: "windows", shell: "powershell", label: LABELS.powershell, what: "w", command: "Write-Host — 'x" }];
    render(<CommandCards cards={bad} os="windows" />);
    expect(screen.getByRole("alert")).toHaveTextContent(/failed its check/);
    expect(screen.getByRole("button", { name: `Copy: ${LABELS.powershell}` })).toBeDisabled();
  });
});
