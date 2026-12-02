import React, { useEffect, useMemo, useState } from "react";
import { Link, useLocation } from "react-router-dom";
import { LuChevronDown, LuChevronRight, LuChevronsLeft, LuUserRound } from "react-icons/lu";

import TwoFactorToggle from "../TwoFactor/TwoFactorToggle";
import useMe, { roleLabel } from "../hooks/useMe";
import { ALWAYS_OPEN, canRead } from "../hooks/useCan";   // v9.3: menus the role cannot read are hidden
import { NAV_ITEMS, NAV_SECTIONS, activeItemId, groupOf } from "./navConfig";
import "./Sidebar.css";

const OPEN_GROUPS_KEY = "gl-nav-open-groups";

function readOpenGroups() {
  try {
    const v = JSON.parse(window.localStorage.getItem(OPEN_GROUPS_KEY));
    return v && typeof v === "object" ? v : {};
  } catch {
    return {};
  }
}

function NavLinkItem({ id, active, onNavigate, child = false }) {
  const item = NAV_ITEMS[id];
  const Icon = item.icon;
  const to = item.query
    ? { pathname: item.path, search: `?${new URLSearchParams(item.query).toString()}` }
    : item.path;
  return (
    <li>
      <Link
        to={to}
        className={`nav-item ${child ? "nav-child" : ""} ${active ? "active" : ""}`}
        aria-current={active ? "page" : undefined}
        onClick={onNavigate}
        data-nav-id={id}
      >
        <span className="nav-icon"><Icon aria-hidden="true" /></span>
        <span className="nav-label">{item.label}</span>
      </Link>
    </li>
  );
}

/**
 * The left navigation.
 *
 * Links are router links: the page changes without a reload, so filters,
 * open drawers and the sidebar's own state survive. Which entry is current is
 * worked out from the address on every render (see navConfig.activeItemId) —
 * it used to be a click-time variable that a full page load reset to
 * "Dashboard", which is why the highlight never moved.
 */
const Sidebar = ({ isOpen, onClose }) => {
  const { pathname, search } = useLocation();
  const activeId = activeItemId(pathname, search);
  const activeGroup = activeId ? groupOf(activeId) : null;
  const me = useMe();

  const [openGroups, setOpenGroups] = useState(readOpenGroups);

  // A group holding the current page opens itself.
  useEffect(() => {
    if (activeGroup && openGroups[activeGroup] === undefined) {
      setOpenGroups((g) => ({ ...g, [activeGroup]: true }));
    }
  }, [activeGroup, openGroups]);

  useEffect(() => {
    try {
      window.localStorage.setItem(OPEN_GROUPS_KEY, JSON.stringify(openGroups));
    } catch {
      /* private mode */
    }
  }, [openGroups]);

  // A drawer that covers the page has to be dismissable from the keyboard,
  // not only by finding the scrim with a pointer.
  useEffect(() => {
    if (!isOpen || !onClose) return undefined;
    const onKeyDown = (event) => {
      if (event.key === "Escape" && window.innerWidth <= 987) onClose();
    };
    document.addEventListener("keydown", onKeyDown);
    return () => document.removeEventListener("keydown", onKeyDown);
  }, [isOpen, onClose]);

  // On a phone the menu is a drawer: following a link closes it.
  const onNavigate = () => {
    if (window.innerWidth <= 987 && onClose) onClose();
  };

  const toggleGroup = (id) => setOpenGroups((g) => ({ ...g, [id]: !(g[id] ?? id === activeGroup) }));

  // v9.3: only modules the user can read (effective permissions from /me); everything while /me loads
  const sections = useMemo(() => {
    // v9.14: the agent list lives on "Agents and services", so the right to read agents shows that entry too
    const visible = (id) => {
      // v9.17.0: "Customer accounts" exists only on the operator's RADIS of a SaaS installation
      if (NAV_ITEMS[id] && NAV_ITEMS[id].saasOnly) return !!me && me.deployment?.mode === "saas" && !!me.is_super_admin;
      return !me || ALWAYS_OPEN.has(id) || canRead(me, id) || (id === "dashboard" && canRead(me, "agents"));
    };
    return NAV_SECTIONS.map((s) => ({
      ...s,
      items: s.items.filter((id) => {
        const it = NAV_ITEMS[id];
        if (it && it.children) return it.children.some(visible);
        return visible(id);
      }),
      hidden: (id) => !visible(id),
    })).filter((s) => s.items.length > 0);
  }, [me]);

  return (
    <>
      {/* Mobile overlay */}
      <div
        className={`sidebar-overlay ${isOpen ? "visible" : ""}`}
        onClick={onClose}
        role="presentation"
        aria-hidden="true"
      ></div>

      <aside className={`sidebar ${isOpen ? "open" : ""}`} inert={!isOpen}>
        <div className="sidebar-header">
          <Link to="/app/overview" className="sidebar-brand" onClick={onNavigate}>
            <div className="sidebar-brand-icon phi-wordmark-mark">R</div>
            <span className="sidebar-brand-name phi-wordmark">RADIS</span>
          </Link>

          <button type="button" className="sidebar-menu-toggle" onClick={onClose} aria-label="Close sidebar">
            ☰
          </button>
        </div>

        <nav className="sidebar-nav" aria-label="Main">
          {sections.map((section) => (
            <div className="nav-section" key={section.title}>
              <h2 className="nav-section-title">{section.title}</h2>

              <ul className="nav-menu">
                {section.items.map((id) => {
                  const item = NAV_ITEMS[id];
                  if (!item) return null;

                  if (item.children) {
                    const Icon = item.icon;
                    const expanded = openGroups[id] ?? id === activeGroup;
                    const holdsActive = id === activeGroup;
                    const listId = `nav-group-${id}`;
                    return (
                      <li key={id} className={`nav-group ${expanded ? "is-open" : ""}`}>
                        <button
                          type="button"
                          className={`nav-item nav-group-toggle ${holdsActive ? "has-active" : ""}`}
                          aria-expanded={expanded}
                          aria-controls={listId}
                          onClick={() => toggleGroup(id)}
                          data-nav-id={id}
                        >
                          <span className="nav-icon"><Icon aria-hidden="true" /></span>
                          <span className="nav-label">{item.label}</span>
                          <span className="nav-caret" aria-hidden="true">
                            {expanded ? <LuChevronDown /> : <LuChevronRight />}
                          </span>
                        </button>
                        <ul id={listId} className="nav-submenu" hidden={!expanded}>
                          {item.children.filter((cid) => !section.hidden(cid)).map((cid) => (
                            <NavLinkItem key={cid} id={cid} child active={activeId === cid} onNavigate={onNavigate} />
                          ))}
                        </ul>
                      </li>
                    );
                  }

                  return <NavLinkItem key={id} id={id} active={activeId === id} onNavigate={onNavigate} />;
                })}
              </ul>
            </div>
          ))}
        </nav>

        <div className="sidebar-bottom">
          <TwoFactorToggle />

          <Link to="/app/settings" className="sidebar-user-card" onClick={onNavigate}
            title="Your profile and preferences">
            <div className="sidebar-user-avatar">
              <LuUserRound aria-hidden="true" />
            </div>
            <div className="sidebar-user-info">
              <span className="sidebar-user-name">{me?.name || me?.email || "Signed in"}</span>
              <span className="sidebar-user-role">{me?.role_name || roleLabel(me?.role)}</span>
            </div>
            <span className="sidebar-user-arrow"><LuChevronRight aria-hidden="true" /></span>
          </Link>

          <button type="button" className="sidebar-collapse" onClick={onClose}>
            <span className="collapse-icon"><LuChevronsLeft aria-hidden="true" /></span>
            <span>Collapse</span>
          </button>
        </div>
      </aside>
    </>
  );
};

export default Sidebar;
