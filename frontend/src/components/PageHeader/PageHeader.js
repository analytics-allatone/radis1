import React from "react";

import BackButton from "./BackButton";
import "./PageHeader.css";

/**
 * The bar on top of a page that opens on its own (full-screen, drill-down,
 * component page): Back, the title, and the page's actions on the right.
 */
export default function PageHeader({ title, subtitle, actions, backTo, onBack, backLabel, className = "", children }) {
  return (
    <header className={`gl-page-head ${className}`}>
      <div className="gl-page-head-main">
        <BackButton to={backTo} onBack={onBack} label={backLabel} />
        {(title || subtitle) && (
          <div className="gl-page-head-titles">
            {title && <h1 className="gl-page-head-title">{title}</h1>}
            {subtitle && <p className="gl-page-head-sub">{subtitle}</p>}
          </div>
        )}
        {children}
      </div>
      {actions && <div className="gl-page-head-actions">{actions}</div>}
    </header>
  );
}
