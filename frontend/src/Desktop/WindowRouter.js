/**
 * A router scoped to one desktop window.
 *
 * The desktop itself lives under the console's BrowserRouter (/app/desktop),
 * and react-router refuses a second <Router> inside the first. A window needs
 * one all the same: the page inside reads its tab, filters and drill-downs
 * from "the address" through useLocation / useNavigate / useSearchParams /
 * <Link>, and several windows must each have their own. So this provides the
 * two contexts <Router> would — navigation and location — fed from a memory
 * history, and resets the route context so <Routes> inside match from the
 * root again. Everything a page does with the router happens in its window.
 */
import React, { useEffect, useMemo, useState } from "react";
import {
  UNSAFE_LocationContext as LocationContext,
  UNSAFE_NavigationContext as NavigationContext,
  UNSAFE_RouteContext as RouteContext,
} from "react-router-dom";

const ROOT_ROUTE = { outlet: null, matches: [], isDataRoute: false };

export default function WindowRouter({ history, children }) {
  const [state, setState] = useState(() => ({ action: history.action, location: history.location }));
  useEffect(() => history.listen(setState), [history]);

  const navigation = useMemo(() => ({
    basename: "/", navigator: history, static: false, future: { v7_relativeSplatPath: false },
  }), [history]);
  const location = useMemo(() => ({ location: state.location, navigationType: state.action }), [state]);

  return (
    <NavigationContext.Provider value={navigation}>
      <LocationContext.Provider value={location}>
        <RouteContext.Provider value={ROOT_ROUTE}>
          {children}
        </RouteContext.Provider>
      </LocationContext.Provider>
    </NavigationContext.Provider>
  );
}
