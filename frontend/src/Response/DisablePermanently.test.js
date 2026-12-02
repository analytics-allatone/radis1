import React from "react";
import { render, screen, waitFor, fireEvent, within } from "@testing-library/react";
import DisablePermanently, { DisableButton } from "./DisablePermanently";
import api from "../api/api";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn() } }));

const PATH = "/home/applmgr/.ch7314/kafkaui-agent";
const SCAN = { success: true, path: PATH, private_dir: true, sources_checked: 41, remotes: ["139.99.69.109:10128"],
  processes: [{ pid: 475962, user: "applmgr", parents: [{ pid: 475960, name: "sh" }, { pid: 1201, name: "crond" }] }], launchers: [],
  findings: [{ id: "aaa111", kind: "cron", file: "/var/spool/cron/applmgr", line: 4, text: "* * * * * cd /home/applmgr/.ch7314 && ./kafkaui-agent -c app.conf", user: "applmgr", action: "comment the line out" },
    { id: "bbb222", kind: "shell", file: "/home/applmgr/.bashrc", line: 2, text: "(nohup ~/.ch7314/kafkaui-agent &)", user: "applmgr", action: "comment the line out" }] };
const reply = (r, message) => Promise.resolve({ data: { data: { reply: r }, message } });

beforeEach(() => { api.post.mockReset(); });

test("the button is offered for Linux paths only", () => {
  const { container, rerender } = render(<DisableButton agentName="pc" path={"C:\\\\Tools\\\\x.exe"} />);
  expect(container).toBeEmptyDOMElement();
  rerender(<DisableButton agentName="srv" path={PATH} />);
  expect(screen.getByRole("button", { name: /Disable permanently/ })).toBeInTheDocument();
});

test("scan shows who starts it, what restarts it and where it connects; apply sends only what is ticked", async () => {
  api.post.mockImplementation((url) => url.endsWith("/scan") ? reply(SCAN)
    : reply({ success: true, id: "048275d011", done: 4, failed: 0, still_running: [], remaining: [],
      steps: [{ step: "entry", ok: true, detail: "/var/spool/cron/applmgr line 4: commented out" }, { step: "kill", ok: true, detail: "kafkaui-agent (pid 475962): killed" }] }, "oracleebsprod2: 4 step(s) done"));
  const onMsg = jest.fn();
  render(<DisablePermanently agentName="oracleebsprod2" path={PATH} onClose={() => {}} onMsg={onMsg} />);
  expect(await screen.findByText(/started by sh \(475960\) ← crond \(1201\)/)).toBeInTheDocument();
  expect(screen.getByText("139.99.69.109:10128")).toBeInTheDocument();
  expect(screen.getByText("Scheduled job (cron)")).toBeInTheDocument();
  expect(api.post).toHaveBeenCalledTimes(1);                                   // only the scan so far
  fireEvent.click(screen.getAllByRole("checkbox")[1]);                          // untick the .bashrc line
  fireEvent.click(screen.getByRole("button", { name: "Disable permanently (1 entry)" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/response/software-disable/apply",
    { agent_name: "oracleebsprod2", path: PATH, items: ["aaa111"], kill: true, lock_file: true, reason: null }, expect.anything()));
  expect(await screen.findByText("All 4 steps done")).toBeInTheDocument();
  expect(screen.getByText(/commented out/)).toBeInTheDocument();
  expect(onMsg).toHaveBeenCalledWith("oracleebsprod2: 4 step(s) done");
});

test("a failed step, a program still running and a remaining entry are all shown; undo asks first", async () => {
  api.post.mockImplementation((url) => {
    if (url.endsWith("/scan")) return reply(SCAN);
    if (url.endsWith("/apply")) return reply({ success: true, id: "048275d011", done: 1, failed: 1, still_running: [{ pid: 9, name: "kafkaui-agent" }],
      remaining: [{ file: "/home/applmgr/.bashrc" }], steps: [{ step: "lock", ok: false, detail: "Operation not permitted" }] });
    return reply({ success: true, done: 2, failed: 0, steps: [{ step: "entry", ok: true, detail: "/var/spool/cron/applmgr: line put back" }] });
  });
  render(<DisablePermanently agentName="srv" path={PATH} onClose={() => {}} />);
  fireEvent.click(await screen.findByRole("button", { name: /Disable permanently \(2 entries\)/ }));
  expect(await screen.findByText("1 steps done, 1 failed")).toBeInTheDocument();
  expect(screen.getByText(/Failed · Operation not permitted/)).toBeInTheDocument();
  expect(screen.getByText(/Still running: kafkaui-agent \(pid 9\)/)).toBeInTheDocument();
  expect(screen.getByText(/1 start entry is still active/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: /Undo…/ }));
  expect(api.post).toHaveBeenCalledTimes(2);
  fireEvent.click(within(screen.getByRole("alertdialog")).getByRole("button", { name: "Undo" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/response/software-disable/undo", { agent_name: "srv", id: "048275d011" }, expect.anything()));
  expect(await screen.findByText(/line put back/)).toBeInTheDocument();
});

test("a refusal from the agent is shown and nothing can be applied", async () => {
  api.post.mockReturnValue(reply({ success: false, error: "refused: sshd is a system-critical program", result: "refused" }));
  render(<DisablePermanently agentName="srv" path="/usr/sbin/sshd" onClose={() => {}} />);
  expect(await screen.findByRole("alert")).toHaveTextContent("system-critical");
  expect(screen.queryByRole("button", { name: /^Disable permanently/ })).not.toBeInTheDocument();
});
