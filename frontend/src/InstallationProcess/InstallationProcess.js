import React, { useState, useRef, useEffect } from "react";
import ReleaseNote from "../AgentUpdates/ReleaseNote";   // v9.1: current release + how installed agents are upgraded
import api from "../api/api";
import VpnEnrollOption from "../Vpn/VpnEnrollOption";   // v9.1.x: enroll the agent through the remote-access VPN
import useUrlFilters from "../hooks/useUrlFilters";
import CommandCards, { MAC_NOTE } from "./CommandCards";            // v9.3: shell-labelled commands, OS tabs
import ManualCommands from "./ManualCommands";                      // v9.3: uninstall / manual upgrade
import ServerAddressPicker from "./ServerAddressPicker";            // v9.3: server address dropdown
import "./InstallationProcess.css";

const InstallationProcess = () => {
  // States
  const [selectedOS, setSelectedOS] = useState("windows");
  const [selectedArchitecture, setSelectedArchitecture] = useState("x64");
  const [agentName, setAgentName] = useState("");
  // v9.3: the server address comes from the dropdown and lives in the URL (?server=)
  const [uf, setUf] = useUrlFilters({ server: "" });
  const serverIP = uf.server;
  const setServerIP = (v, opts) => setUf({ server: v || "" }, opts);
  // v9.3: every shell's command from one token: [{id, os, shell, label, command, what}] + server facts
  const [commandData, setCommandData] = useState(null);
  const [agentNameAvailable, setAgentNameAvailable] = useState(null);
  const [agentNameChecking, setAgentNameChecking] = useState(false);
  const [agentNameError, setAgentNameError] = useState("");
  const [installationCommand, setInstallationCommand] = useState("");
  const [startCommand, setStartCommand] = useState("");
  const [copied, setCopied] = useState("");

  // Groups (uses a string for the group name, not an id)
  const [groups, setGroups] = useState([]);
  const [selectedGroup, setSelectedGroup] = useState(""); // holds the typed/selected group name
  const [groupsLoading, setGroupsLoading] = useState(false);
  const [groupsError, setGroupsError] = useState("");
  const [groupDropdownOpen, setGroupDropdownOpen] = useState(false);
  // Shown when a space is typed or pasted into the group name, and cleared
  // again a few seconds later so it does not sit there for the rest of the form.
  const [groupSpaceWarning, setGroupSpaceWarning] = useState(false);

  // Command generation state
  const [commandLoading, setCommandLoading] = useState(false);
  const [commandError, setCommandError] = useState("");
  const [notification, setNotification] = useState("");

  // Debounce timer ref
  const debounceTimer = useRef(null);

  // Group combobox refs
  const groupInputRef = useRef(null);
  const groupWrapperRef = useRef(null);

  // OS Architecture mapping (v9.3: no macOS agent exists, so macOS is shown disabled)
  const architectures = {
    windows: ["x64", "x86"],
    linux: ["x64", "x86", "arm64", "armv7l"],
  };

  /* ----------------------------- Helpers ----------------------------- */

  /**
   * Group names travel as a query parameter and end up in the install command,
   * so a space in one is a problem long before anyone sees the group. Typing or
   * pasting a space is refused and said out loud rather than silently dropped.
   */
  const handleGroupChange = (raw) => {
    const cleaned = raw.replace(/\s+/g, "");
    setSelectedGroup(cleaned);
    setGroupDropdownOpen(true);
    if (cleaned !== raw) setGroupSpaceWarning(true);
  };

  // Auto-dismiss the warning; typing on regardless also clears it.
  useEffect(() => {
    if (!groupSpaceWarning) return undefined;
    const t = setTimeout(() => setGroupSpaceWarning(false), 4000);
    return () => clearTimeout(t);
  }, [groupSpaceWarning]);

  // Normalize whatever /v1/existing-groups returns into [{ id, name }]
  const normalizeGroups = (data) => {
    const pickArray = (value) => {
      if (Array.isArray(value)) return value;
      if (!value || typeof value !== "object") return [];

      if (Array.isArray(value.groups)) return value.groups;
      if (Array.isArray(value.data)) return value.data;
      if (value.data && typeof value.data === "object") {
        if (Array.isArray(value.data.groups)) return value.data.groups;
        if (Array.isArray(value.data.items)) return value.data.items;
      }

      const arrKey = Object.keys(value).find((k) => Array.isArray(value[k]));
      return arrKey ? value[arrKey] : [];
    };

    const payload = data?.data?.groups
      ? data.data.groups
      : data?.groups
        ? data.groups
        : data;

    const raw = pickArray(payload);

    return raw.map((g, i) => {
      if (typeof g === "string") return { id: g, name: g };
      if (g && typeof g === "object") {
        const name =
          g.name ??
          g.group_name ??
          g.groupName ??
          g.title ??
          g.label ??
          String(g.id ?? i);
        const id = g.id ?? g._id ?? g.group_id ?? name;
        return { id: String(id), name: String(name) };
      }
      return { id: String(i), name: String(g) };
    });
  };

  // Interpret the validity response
  const parseValidity = (data) => {
    if (typeof data === "boolean") return data;
    if (data && typeof data === "object") {
      const keys = [
        "is_valid",
        "valid",
        "available",
        "is_available",
        "is_valid_agent_name",
      ];
      for (const k of keys) {
        if (typeof data[k] === "boolean") return data[k];
      }
    }
    return true;
  };

  /* --------------------------- Fetch groups --------------------------- */
  useEffect(() => {
    let cancelled = false;

    const fetchGroups = async () => {
      setGroupsLoading(true);
      setGroupsError("");
      try {
        const response = await api.get("/existing-groups");
        if (cancelled) return;
        setGroups(normalizeGroups(response.data));
      } catch (error) {
        if (cancelled) return;
        console.error("Error fetching groups:", error);
        setGroupsError("Couldn't load groups. Please try again.");
        setGroups([]);
      } finally {
        if (!cancelled) setGroupsLoading(false);
      }
    };

    fetchGroups();
    return () => {
      cancelled = true;
    };
  }, []);

  /* --------------- Debounced agent name validation -------------------- */
  useEffect(() => {
    if (debounceTimer.current) {
      clearTimeout(debounceTimer.current);
    }

    if (!agentName.trim()) {
      setAgentNameAvailable(null);
      setAgentNameError("");
      return;
    }

    if (!/^[a-zA-Z0-9_-]+$/.test(agentName)) {
      setAgentNameError(
        "Agent name can only contain letters, numbers, hyphens, and underscores",
      );
      setAgentNameAvailable(false);
      return;
    }

    if (agentName.length < 3) {
      setAgentNameError("Agent name must be at least 3 characters long");
      setAgentNameAvailable(false);
      return;
    }

    if (agentName.length > 50) {
      setAgentNameError("Agent name must be less than 50 characters");
      setAgentNameAvailable(false);
      return;
    }

    setAgentNameError("");
    setAgentNameChecking(true);

    debounceTimer.current = setTimeout(async () => {
      try {
        const response = await api.get(
          `/is-valid-agent-name?agent_name=${encodeURIComponent(agentName)}`,
        );

        // If backend returns an explicit error detail in a 200 response
        if (
          response &&
          response.data &&
          typeof response.data.detail === "string"
        ) {
          setAgentNameAvailable(false);
          setAgentNameError(response.data.detail);
          setNotification(response.data.detail);
          setTimeout(() => setNotification(""), 4000);
        } else {
          const valid = parseValidity(response.data);
          setAgentNameAvailable(valid);
          if (!valid) {
            setAgentNameError("This agent name is already taken");
          } else {
            setAgentNameError("");
          }
        }
      } catch (error) {
        console.error("Error checking agent name:", error);
        // If the server responded with an error payload like { detail: '...' }
        const serverDetail = error?.response?.data?.detail;
        if (serverDetail && typeof serverDetail === "string") {
          setAgentNameAvailable(false);
          setAgentNameError(serverDetail);
          setNotification(serverDetail);
          setTimeout(() => setNotification(""), 4000);
        } else {
          // Network or unexpected error: clear availability so user can't proceed
          setAgentNameAvailable(false);
          setAgentNameError("Error checking agent name");
        }
      } finally {
        setAgentNameChecking(false);
      }
    }, 1000);

    return () => {
      if (debounceTimer.current) {
        clearTimeout(debounceTimer.current);
      }
    };
  }, [agentName]);

  /* ------------------ Close group dropdown on outside click ----------- */
  useEffect(() => {
    const handleClickOutside = (e) => {
      if (
        groupWrapperRef.current &&
        !groupWrapperRef.current.contains(e.target)
      ) {
        setGroupDropdownOpen(false);
      }
    };
    document.addEventListener("mousedown", handleClickOutside);
    return () => document.removeEventListener("mousedown", handleClickOutside);
  }, []);

  // Clear notification when user edits the agent name.
  //
  // Written as a functional update so the effect reads nothing from the render
  // scope: listing `notification` as a dependency — which is what reading it
  // would require — makes the effect run the moment a notification is set, and
  // clear it again before anyone sees it.
  useEffect(() => {
    setNotification((current) => (current ? "" : current));
  }, [agentName]);

  /* ------------------- Fetch install/start commands ------------------- */
  const generateCommands = async () => {
    setCommandLoading(true);
    setCommandError("");
    try {
      const params = new URLSearchParams({
        os: selectedOS,
        arch: selectedArchitecture,
        agent_name: agentName,
        server: serverIP,
      });
      // Only add group if it's not empty
      // Works whether the user picked an existing group from the dropdown
      // or typed a brand-new group name that didn't match anything.
      if (selectedGroup.trim()) {
        params.append("group_name", selectedGroup.trim());
      }

      const response = await api.get(
        `/agent-installation-command?${params.toString()}`,
      );
      const data = response.data || {};
      const installCmd = data.data?.installation_command || "";
      const startCmd = data.data?.running_command || "";

      setInstallationCommand(installCmd);
      setStartCommand(startCmd);
      setCommandData(data.data || null);
    } catch (error) {
      console.error("Error generating commands:", error);
      const detail = error?.response?.data?.detail;
      setCommandError(
        typeof detail === "string" ? detail : "Couldn't generate the installation command. Please try again.",
      );
      setInstallationCommand("");
      setStartCommand("");
      setCommandData(null);
    } finally {
      setCommandLoading(false);
    }
  };

  // Called when "Done" is clicked
  const handleDone = () => {
    // All validations are already enforced by the disabled attribute,
    // but we double‑check here just in case.
    if (
      !agentName ||
      !serverIP ||
      !agentNameAvailable ||
      agentNameError ||
      !selectedGroup.trim()
    ) {
      return;
    }
    generateCommands();
  };

  // Copy to clipboard
  const copyToClipboard = async (text, type) => {
    let ok = false;
    // navigator.clipboard is only available in a secure context (HTTPS or
    // localhost). Over plain HTTP it's undefined, so fall back to the legacy
    // execCommand approach that works everywhere.
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
        ok = true;
      } else {
        const textarea = document.createElement("textarea");
        textarea.value = text;
        // keep it off-screen and non-disruptive
        textarea.style.position = "fixed";
        textarea.style.top = "-9999px";
        textarea.style.left = "-9999px";
        textarea.setAttribute("readonly", "");
        document.body.appendChild(textarea);
        textarea.select();
        textarea.setSelectionRange(0, text.length);
        ok = document.execCommand("copy");
        document.body.removeChild(textarea);
      }
    } catch (err) {
      console.error("[Copy] Failed to copy to clipboard:", err);
      ok = false;
    }

    if (ok) {
      setCopied(type);
      setTimeout(() => setCopied(""), 2000);
    } else {
      alert("Copy failed. Please select the command and copy it manually.");
    }
  };

  // Reset form
  const handleReset = () => {
    setSelectedOS("windows");
    setSelectedArchitecture("x64");
    setAgentName("");
    setSelectedGroup("");
    setGroupDropdownOpen(false);
    setAgentNameAvailable(null);
    setAgentNameError("");
    setInstallationCommand("");
    setStartCommand("");
    setCommandData(null);
    setCommandError("");
  };

  // A generated command carries the chosen address and a one-time token: a new choice needs a new command.
  useEffect(() => { setCommandData(null); setInstallationCommand(""); }, [serverIP, agentName, selectedGroup]);

  // Filtered groups shown in the dropdown based on what's currently typed
  const filteredGroups = (() => {
    const query = selectedGroup.trim().toLowerCase();
    if (!query) return groups;
    return groups.filter((g) => g.name.toLowerCase().includes(query));
  })();

  return (
    <>
      <div className="installation-container">
        <div className="installation-wrapper">
          {/* Header */}
          <div className="installation-header">
            <h1>Install an Agent</h1>
            <p>Set up and configure your agent</p>
            <ReleaseNote />
          </div>

          {notification && (
            <div
              className="notification error"
              style={{
                background: "var(--danger-soft)",
                border: "1px solid #ffc9c9",
                color: "var(--danger)",
                padding: "10px",
                borderRadius: "6px",
                margin: "12px 0",
              }}
            >
              {notification}
            </div>
          )}

          {/* Form Section */}
          <div className="installation-form">
            {/* Operating System Selection */}
            <div className="form-section">
              <label className="form-label">
                <span className="label-title">Operating System *</span>
                <span className="label-hint">
                  Which system will run the agent?
                </span>
              </label>
              <div className="os-grid">
                {["windows", "linux"].map((os) => (
                  <button
                    key={os}
                    className={`os-button ${selectedOS === os ? "active" : ""}`}
                    onClick={() => {
                      setSelectedOS(os);
                      setSelectedArchitecture(architectures[os][0]);
                    }}
                  >
                    <span className="os-icon">
                      {os === "windows" && (
                        <img
                          src="/windows.png"
                          height={40}
                          width={40}
                          alt="Windows"
                        />
                      )}
                      {os === "linux" && (
                        <img
                          src="/linux.png"
                          height={40}
                          width={40}
                          alt="Linux"
                        />
                      )}
                    </span>
                    <span className="os-name">
                      {os.charAt(0).toUpperCase() + os.slice(1)}
                    </span>
                  </button>
                ))}
                <button className="os-button os-button-off" disabled aria-disabled="true" title={MAC_NOTE}>
                  <span className="os-icon">
                    <img src="/mac-os-logo.png" height={40} width={40} alt="macOS" />
                  </span>
                  <span className="os-name">macOS</span>
                  <span className="os-off-note">not supported yet</span>
                </button>
              </div>
            </div>

            {/* Architecture Selection */}
            <div className="form-section">
              <label className="form-label">
                <span className="label-title">Architecture *</span>
                <span className="label-hint">
                  Pick the right one for your system
                </span>
              </label>
              <div className="architecture-grid">
                {architectures[selectedOS].map((arch) => (
                  <button
                    key={arch}
                    className={`arch-button ${selectedArchitecture === arch ? "active" : ""}`}
                    onClick={() => setSelectedArchitecture(arch)}
                  >
                    {arch}
                  </button>
                ))}
              </div>
            </div>

            {/* Agent Name Input */}
            <div className="form-section">
              <label className="form-label">
                <span className="label-title">Agent Name *</span>
                <span className="label-hint">
                  Give your agent a unique name
                </span>
              </label>
              <div className="input-wrapper">
                <input
                  type="text"
                  className={`form-input ${
                    agentName && agentNameError ? "error" : ""
                  } ${agentName && agentNameAvailable ? "success" : ""}`}
                  placeholder="e.g., my-agent-01"
                  value={agentName}
                  onChange={(e) => setAgentName(e.target.value)}
                />
                <div className="input-status">
                  {agentNameChecking && (
                    <span className="checking">
                      <span className="spinner"></span> Checking...
                    </span>
                  )}
                  {!agentNameChecking && agentName && agentNameAvailable && (
                    <span className="available">✓ Agents name is Valid</span>
                  )}
                  {!agentNameChecking && agentName && !agentNameAvailable && (
                    <span className="unavailable">
                      ✗ Agents name is not Valid
                    </span>
                  )}
                </div>
              </div>
              {agentNameError && (
                <div className="error-message">{agentNameError}</div>
              )}
            </div>

            {/* Group Selection (searchable combobox) */}
            <div className="form-section">
              <label className="form-label">
                <span className="label-title">Group *</span>
                <span className="label-hint">
                  Search an existing group or type a new one
                </span>
              </label>

              <div
                className="input-wrapper group-combobox"
                ref={groupWrapperRef}
              >
                <input
                  ref={groupInputRef}
                  type="text"
                  className={`form-input ${selectedGroup.trim() ? "success" : ""}`}
                  placeholder={
                    groupsLoading
                      ? "Loading groups..."
                      : "Search or type a new group"
                  }
                  value={selectedGroup}
                  disabled={groupsLoading}
                  autoComplete="off"
                  onChange={(e) => handleGroupChange(e.target.value)}
                  // Stop the space before it lands, so the caret does not jump
                  // over a character that was never inserted.
                  onKeyDown={(e) => {
                    if (e.key === " ") {
                      e.preventDefault();
                      setGroupSpaceWarning(true);
                    }
                  }}
                  onFocus={() => setGroupDropdownOpen(true)}
                  aria-describedby={groupSpaceWarning ? "group-space-warning" : undefined}
                />

                {groupDropdownOpen && !groupsLoading && (
                  <ul className="group-dropdown-list">
                    {groups.length === 0 && (
                      <li className="group-dropdown-empty">
                        No groups yet — type a name to create one
                      </li>
                    )}

                    {groups.length > 0 && filteredGroups.length === 0 && (
                      <li className="group-dropdown-empty">
                        No match — “{selectedGroup.trim()}” will be created as a
                        new group
                      </li>
                    )}

                    {filteredGroups.map((g) => (
                      <li
                        key={g.id}
                        className={`group-dropdown-item ${
                          g.name === selectedGroup ? "active" : ""
                        }`}
                        // onMouseDown (not onClick) so it fires before the
                        // input's onBlur/outside-click handler closes the list
                        onMouseDown={() => {
                          setSelectedGroup(g.name);
                          setGroupDropdownOpen(false);
                        }}
                      >
                        {g.name}
                      </li>
                    ))}
                  </ul>
                )}
              </div>

              {groupSpaceWarning && (
                <div
                  className="error-message"
                  id="group-space-warning"
                  role="alert"
                >
                  Spaces are not allowed in a group name — use a hyphen or an
                  underscore instead.
                </div>
              )}

              {groupsError && (
                <div className="error-message">{groupsError}</div>
              )}
            </div>

            {/* v9.3: server address dropdown (candidates + checks from the server) */}
            <ServerAddressPicker value={serverIP} onChange={setServerIP} />

            {/* Command loading / error */}
            {commandLoading && (
              <div className="form-section">
                <span className="checking">
                  <span className="spinner"></span> Generating commands...
                </span>
              </div>
            )}
            {commandError && (
              <div className="form-section">
                <div className="error-message">{commandError}</div>
              </div>
            )}

            <VpnEnrollOption os={selectedOS} agentName={agentName} groupName={selectedGroup} agentNameOk={!!agentNameAvailable && !agentNameError} serverAddress={serverIP} />

            {/* Action Buttons */}
            <div className="action-buttons">
              <button
                className="btn btn-primary"
                onClick={handleDone}
                disabled={
                  !agentName ||
                  !serverIP ||
                  !agentNameAvailable ||
                  !!agentNameError ||
                  !selectedGroup.trim() ||
                  commandLoading
                }
              >
                {commandLoading ? "Generating..." : "Done"}
              </button>
              <button className="btn btn-secondary" onClick={handleReset}>
                Reset
              </button>
            </div>

            {/* Installation commands (v9.3): one token, a card per shell, OS tabs */}
            {installationCommand && commandData && (
              <div className="form-section command-section">
                <label className="form-label">
                  <span className="label-title">Installation command</span>
                  <span className="label-hint">
                    Run ONE of these on the machine. The token inside is valid once, for
                    {" "}{commandData.expires_minutes || 60} minutes. Agents will reach RADIS at
                    {" "}<b>{commandData.server_url}</b> and MQTT at <b>{commandData.mqtt_host}:{commandData.mqtt_port}</b>.
                  </span>
                </label>
                {(commandData.warnings || []).map((w, i) => (
                  <div key={i} className="cs-msg cs-msg-warn" role="note">{w}</div>
                ))}
                <CommandCards testId="install-cards" os={selectedOS} cards={commandData.commands} />
              </div>
            )}

            {/* Start Command */}
            {false && startCommand && (
              <div className="form-section command-section">
                <label className="form-label">
                  <span className="label-title">Start Agent Command</span>
                  <span className="label-hint">
                    Run this after installation is done
                  </span>
                </label>
                <div className="command-box">
                  <code className="command-text">{startCommand}</code>
                  <button
                    className={`copy-button ${copied === "start" ? "copied" : ""}`}
                    onClick={() => copyToClipboard(startCommand, "start")}
                    title="Copy to clipboard"
                  >
                    {copied === "start" ? "✓ Copied!" : "📋 Copy"}
                  </button>
                </div>
              </div>
            )}
          </div>

          {/* v9.3: uninstall / manual upgrade for the same server address */}
          <ManualCommands server={serverIP} os={selectedOS} />

          {/* Info Section */}
          <div className="info-section">
            <div className="info-card">
              {/* <span className="info-icon">ℹ️</span> */}
              <div>
                <h3>Installation Tips</h3>
                <ul>
                  <li className="li">
                    Make sure you pick the right OS and architecture for your
                    machine
                  </li>
                  <li className="li">
                    Double-check that the server IP or domain is reachable
                  </li>
                  <li className="li">
                    Each agent needs a unique name so you can identify it later
                  </li>
                  <li className="li">
                    You might need admin/sudo privileges to run the installation
                  </li>
                </ul>
              </div>
            </div>
          </div>
        </div>
      </div>
    </>
  );
};

export default InstallationProcess;
