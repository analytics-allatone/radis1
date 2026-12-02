/**
 * v9.1 multi-line list editor: parsing (lines, tokens, Excel paste, comments), ranges →
 * CIDRs (IPv4 + IPv6), per-line validation with reasons, duplicates and overlaps, the
 * counter, .csv import (first column), export, and Save / Cancel semantics (the list
 * only changes on Save).
 */
import React from "react";
import { render, screen, fireEvent, within, waitFor } from "@testing-library/react";

import ListEditor, { MultiLineEditor, ListTextArea, expandRange, normAddr, parseText, findOverlaps, importText, statsLabel, normProgram, normDomain } from "./ListEditor";

describe("ranges and addresses", () => {
  test("IPv4 ranges expand to the minimal CIDR set", () => {
    expect(expandRange("10.0.0.1-10.0.0.50")).toEqual(["10.0.0.1", "10.0.0.2/31", "10.0.0.4/30", "10.0.0.8/29", "10.0.0.16/28", "10.0.0.32/28", "10.0.0.48/31", "10.0.0.50"]);
    expect(expandRange("10.0.0.0-10.0.0.255")).toEqual(["10.0.0.0/24"]);
    expect(expandRange("10.0.0.1-50")).toEqual(expandRange("10.0.0.1-10.0.0.50"));
    expect(expandRange("10.0.0.1 - 10.0.0.2")).toEqual(["10.0.0.1", "10.0.0.2"]);
    expect(expandRange("2001:db8::1-2001:db8::3")).toEqual(["2001:db8::1", "2001:db8::2/127"]);
    expect(expandRange("10.0.0.50-10.0.0.1")).toBeNull();
    expect(expandRange("10.0.0.1-2001:db8::1")).toBeNull();
    expect(expandRange("nope")).toBeNull();
  });
  test("IPv6 is canonical (compressed, lower case) like the server", () => {
    expect(normAddr("2001:0DB8:0000:0000:0000:0000:0000:0001")).toBe("2001:db8::1");
    expect(normAddr("::ffff:192.0.2.1")).toBe("::ffff:c000:201");
    expect(normAddr("10.0.0.9/24")).toBe("10.0.0.0/24");
    expect(normAddr("1:2:3:4:5:6:7:8:9")).toBeNull();
    expect(normAddr("1::2::3")).toBeNull();
  });
  test("overlaps: entries covered by a wider one", () => {
    const o = findOverlaps(["10.0.0.0/8", "10.1.0.0/16", "10.1.2.0/24", "192.168.1.1", "2001:db8::/32", "2001:db8::1", "10.0.0.0/8"]);
    expect([...o.entries()]).toEqual([["10.1.0.0/16", "10.0.0.0/8"], ["10.1.2.0/24", "10.1.0.0/16"], ["2001:db8::1", "2001:db8::/32"]]);
  });
  test("program and domain kinds", () => {
    expect(normProgram("anydesk.exe")).toBe("anydesk.exe");
    expect(normProgram('"C:\\Tools\\x.exe"')).toBe("C:\\Tools\\x.exe");
    expect(normProgram("A".repeat(64))).toBe("a".repeat(64));
    expect(normProgram("bad|name")).toBeNull();
    expect(normDomain("Example.COM.")).toBe("example.com");
    expect(normDomain("*.corp.io")).toBe("*.corp.io");
    expect(normDomain("not a domain")).toBeNull();
  });
});

describe("parseText", () => {
  test("one entry per line, tokens per line, Excel paste (tabs), comments, ranges, duplicates", () => {
    const txt = "203.0.113.7\t# office\n10.0.0.0/8, 10.0.0.1-10.0.0.3\n\nbogus\n203.0.113.7\n10.1.0.0/16";
    const p = parseText(txt, "ip");
    expect(p.values).toEqual(["203.0.113.7", "10.0.0.0/8", "10.0.0.1", "10.0.0.2/31", "10.1.0.0/16"]);
    expect(p.stats).toEqual({ entries: 5, invalid: 1, duplicates: 1, overlaps: 2, lines: 5 });
    expect(p.lines[3]).toMatchObject({ no: 4, bad: true });
    expect(p.lines[3].tokens[0].error).toMatch(/not a valid IP/);
    expect(p.lines[4]).toMatchObject({ no: 5, dup: true });
    expect(p.lines[5].tokens[0].overlap).toBe("10.0.0.0/8");
    expect(statsLabel(p.stats)).toBe("5 entries, 1 invalid, 1 duplicate, 2 overlaps");
  });
  test("countries and programs keep spaces inside an entry", () => {
    expect(parseText("United States; india\nkp", "country").values).toEqual(["US", "IN", "KP"]);
    expect(parseText("C:\\Program Files\\Tool\\tool.exe\nGoogle Chrome.exe", "program").values)
      .toEqual(["C:\\Program Files\\Tool\\tool.exe", "Google Chrome.exe"]);
  });
  test("10 000 lines parse quickly", () => {
    const txt = Array.from({ length: 10000 }, (_, i) => `10.${i >> 8}.${i & 255}.0/24`).join("\n") + "\n10.0.0.0/8";
    const t = Date.now();
    const p = parseText(txt, "ip");
    expect(Date.now() - t).toBeLessThan(4000);
    expect(p.stats.entries).toBe(10001);
    expect(p.stats.overlaps).toBe(10000);
  });
  test("import takes the first column of a csv and whole lines of a txt", () => {
    expect(importText("list.csv", "\uFEFFip,comment\n203.0.113.7,bad\n\"10.0.0.0/8\";x\n")).toBe("ip\n203.0.113.7\n10.0.0.0/8");
    expect(importText("list.txt", "a\nb")).toBe("a\nb");
  });
});

describe("MultiLineEditor", () => {
  test("validates live, highlights bad lines, blocks Save until fixed, sends the list on Save only", () => {
    const onSave = jest.fn(), onCancel = jest.fn();
    render(<MultiLineEditor kind="ip" label="Deny list" values={["203.0.113.7"]} onSave={onSave} onCancel={onCancel} />);
    const ta = screen.getByRole("textbox", { name: "Deny list" });
    expect(ta.value).toBe("203.0.113.7");
    expect(screen.getByTestId("lt-count").textContent).toBe("1 entry");
    fireEvent.change(ta, { target: { value: "203.0.113.7\nbogus\n10.0.0.1-10.0.0.2\n203.0.113.7" } });
    expect(screen.getByTestId("lt-count").textContent).toBe("3 entries, 1 invalid, 1 duplicate");
    const problems = screen.getByRole("region", { name: "Problems in the list" });
    expect(within(problems).getByText("bogus")).toBeInTheDocument();
    expect(within(problems).getByText(/not a valid IP address/)).toBeInTheDocument();
    expect(within(problems).getByText(/duplicate — already in the list/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /^Save/ })).toBeDisabled();
    expect(onSave).not.toHaveBeenCalled();
    // bad / duplicate lines are highlighted in the backdrop
    expect(screen.getByTestId("lt-back").querySelectorAll(".lt-line-bad")).toHaveLength(1); // eslint-disable-line testing-library/no-node-access
    expect(screen.getByTestId("lt-back").querySelectorAll(".lt-line-dup")).toHaveLength(1); // eslint-disable-line testing-library/no-node-access
    // one click removes the invalid lines; Save is enabled and sends the normalised list
    fireEvent.click(screen.getByRole("button", { name: "Remove invalid lines" }));
    expect(ta.value).toBe("203.0.113.7\n10.0.0.1-10.0.0.2\n203.0.113.7");
    const save = screen.getByRole("button", { name: "Save (3)" });
    expect(save).toBeEnabled();
    fireEvent.click(save);
    expect(onSave).toHaveBeenCalledWith(["203.0.113.7", "10.0.0.1", "10.0.0.2"]);
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(onCancel).toHaveBeenCalled();
  });
  test("jumping to a problem line selects it", () => {
    render(<MultiLineEditor kind="ip" label="L" values={[]} onSave={() => {}} onCancel={() => {}} />);
    const ta = screen.getByRole("textbox", { name: "L" });
    fireEvent.change(ta, { target: { value: "1.1.1.1\nbad line\n2.2.2.2" } });
    fireEvent.click(screen.getAllByRole("button", { name: "Go to line 2" })[0]);
    expect(ta.selectionStart).toBe(8);
    expect(ta.selectionEnd).toBe(16);
  });
  test("import file appends the first column of a csv", async () => {
    render(<MultiLineEditor kind="ip" label="L" values={["1.1.1.1"]} onSave={() => {}} onCancel={() => {}} />);
    const input = screen.getByLabelText("L import file");
    const file = new File(["ip,who\n2.2.2.2,x\n3.3.3.3,y\n"], "block.csv", { type: "text/csv" });
    fireEvent.change(input, { target: { files: [file] } });
    await waitFor(() => expect(screen.getByRole("textbox", { name: "L" }).value).toBe("1.1.1.1\nip\n2.2.2.2\n3.3.3.3"));
    expect(screen.getByTestId("lt-count").textContent).toBe("3 entries, 1 invalid");
  });
});

describe("ListEditor chips ↔ text", () => {
  function Harness({ kind, start = [] }) {
    const [v, setV] = React.useState(start);
    return <><ListEditor kind={kind} label="Entries" values={v} onChange={setV} /><output data-testid="out">{v.join("|")}</output></>;
  }
  test("Edit as text opens the editor, Cancel keeps the list, Save replaces it", () => {
    render(<Harness kind="ip" start={["203.0.113.7"]} />);
    fireEvent.click(screen.getByRole("button", { name: "Edit as text" }));
    const ta = screen.getByRole("textbox", { name: "Entries" });
    fireEvent.change(ta, { target: { value: "10.0.0.0/8\n10.0.0.1-10.0.0.2" } });
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.getByTestId("out").textContent).toBe("203.0.113.7");
    fireEvent.click(screen.getByRole("button", { name: "Edit as text" }));
    fireEvent.change(screen.getByRole("textbox", { name: "Entries" }), { target: { value: "10.0.0.0/8\n10.0.0.1-10.0.0.2" } });
    fireEvent.click(screen.getByRole("button", { name: "Save (3)" }));
    expect(screen.getByTestId("out").textContent).toBe("10.0.0.0/8|10.0.0.1|10.0.0.2");
    // back in chip mode, a range typed in the quick box also expands
    const box = screen.getByRole("textbox", { name: /Entries/ });
    fireEvent.change(box, { target: { value: "192.168.0.1-192.168.0.2" } });
    fireEvent.keyDown(box, { key: "Enter" });
    expect(screen.getByTestId("out").textContent).toBe("10.0.0.0/8|10.0.0.1|10.0.0.2|192.168.0.1|192.168.0.2");
  });
  test("a long list shows the first 60 chips and points to the text editor", () => {
    const many = Array.from({ length: 70 }, (_, i) => `10.0.${i >> 8}.${i & 255}`);
    render(<Harness kind="ip" start={many} />);
    expect(screen.getAllByRole("button", { name: /^Remove / })).toHaveLength(60);
    expect(screen.getByText(/and 10 more/)).toBeInTheDocument();
  });
});

describe("ListTextArea on its own (dialogs)", () => {
  test("reports the parse to its parent", () => {
    function H() {
      const [t, setT] = React.useState("");
      const [p, setP] = React.useState(null);
      return <><ListTextArea kind="program" label="Programs" text={t} onText={setT} onParsed={setP} />
        <output data-testid="n">{p ? p.values.join("|") : ""}</output></>;
    }
    render(<H />);
    fireEvent.change(screen.getByRole("textbox", { name: "Programs" }), { target: { value: "anydesk.exe\nbad|x\n/usr/bin/nc" } });
    expect(screen.getByTestId("n").textContent).toBe("anydesk.exe|/usr/bin/nc");
    expect(screen.getByTestId("lt-count").textContent).toBe("2 entries, 1 invalid");
  });
});
