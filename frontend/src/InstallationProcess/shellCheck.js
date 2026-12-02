/* Checks for the commands the Installation page shows (v9.3).

   The server generates every command (src/agent_install/commands.py) and refuses to hand out one that is
   not ASCII or whose quotes / brackets do not balance. The page runs the same checks again before showing a
   command, so a broken one is flagged in the card instead of being pasted into a customer's terminal, and
   the Jest test runs them on the generator's output (__fixtures__/commands.json).

   Why ASCII: Windows PowerShell 5.1 reads a UTF-8 file without BOM as ANSI, and a pasted typographic dash or
   quote is a different character to every shell parser.

   `balanced` is a deliberately small stand-in for a parser (there is no pwsh in the build sandbox): it follows
   each shell's quoting rules and checks (), {}, [] outside literals —
     PowerShell  '...' literal ('' escapes '), "..." expandable (` escapes; $( ) inside must balance)
     bash        '...' literal, "..." (\ escapes), \ escapes outside quotes
     cmd         "..." toggles; nothing else is special for this check */

export function isAscii(s) {
  for (let i = 0; i < String(s).length; i += 1) {
    if (String(s).charCodeAt(i) > 127) return false;
  }
  return true;
}

const PAIRS = { ")": "(", "}": "{", "]": "[" };

export function balanced(s, shell) {
  const str = String(s);
  const stack = [];
  let quote = null;
  for (let i = 0; i < str.length; i += 1) {
    const ch = str[i];
    if (quote === "'") {
      if (ch === "'") {
        if (shell === "powershell" && str[i + 1] === "'") { i += 1; continue; }
        quote = null;
      }
      continue;
    }
    if (quote === '"') {
      const esc = shell === "powershell" ? "`" : shell === "bash" ? "\\" : null;
      if (esc && ch === esc) { i += 1; continue; }
      if (ch === '"') { quote = null; continue; }
      if (shell !== "cmd") {
        if ("({[".includes(ch)) stack.push(ch);
        else if (")}]".includes(ch) && stack.pop() !== PAIRS[ch]) return false;
      }
      continue;
    }
    if (ch === "'" && shell !== "cmd") { quote = "'"; continue; }
    if (ch === '"') { quote = '"'; continue; }
    if (shell === "bash" && ch === "\\") { i += 1; continue; }
    if (shell === "powershell" && ch === "`") { i += 1; continue; }
    if ("({[".includes(ch)) stack.push(ch);
    else if (")}]".includes(ch) && stack.pop() !== PAIRS[ch]) return false;
  }
  return quote === null && stack.length === 0;
}

const CMD_RE = /^powershell -NoProfile -ExecutionPolicy Bypass -Command "(.*)"$/s;

/** Problems with one command card ([] = fine). Same rules as commands.check() on the server. */
export function checkCommand(card) {
  const probs = [];
  const cmd = String(card.command || "");
  if (!isAscii(cmd)) probs.push("non-ASCII character");
  if (!balanced(cmd, card.shell)) probs.push("unbalanced quotes or brackets");
  if (card.shell === "cmd") {
    const m = cmd.match(CMD_RE);
    if (!m) probs.push('cmd variant is not powershell -Command "..."');
    else if (m[1].includes('"') || cmd.includes("%")) probs.push('cmd variant contains " or % inside the command');
    else if (!balanced(m[1], "powershell")) probs.push("inner PowerShell unbalanced");
  }
  return probs;
}
