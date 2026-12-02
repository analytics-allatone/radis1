/**
 * The window manager: a pure reducer over the open app windows.
 *
 * state = {
 *   windows: { [appId]: { id, address, minimized, maximized, geometry: {x,y,w,h}, z } },
 *   order:   [appId]     launch order — the taskbar's order
 *   active:  appId|null  the focused window (null = the desktop)
 *   zTop:    number      the z of the last focused window
 * }
 * Windows stay mounted while minimized (their page keeps its state), so the
 * reducer never drops one except on close.
 */
export const initialWindows = { windows: {}, order: [], active: null, zTop: 1 };

export function visibleWindow(state) {
  const w = state.active ? state.windows[state.active] : null;
  return w && !w.minimized ? w.id : null;
}

/** Windows by stacking order, bottom first. */
export function stackOrder(state) {
  return state.order.slice().sort((a, b) => state.windows[a].z - state.windows[b].z);
}

function raise(state, id) {
  const z = state.zTop + 1;
  return {
    ...state, zTop: z, active: id,
    windows: { ...state.windows, [id]: { ...state.windows[id], z, minimized: false } },
  };
}

/** The top-most window that is not minimized, or null. */
function nextActive(state, except) {
  const open = state.order.filter((id) => id !== except && !state.windows[id].minimized);
  if (!open.length) return null;
  return open.sort((a, b) => state.windows[b].z - state.windows[a].z)[0];
}

export function windowsReducer(state, action) {
  const w = action.id ? state.windows[action.id] : null;
  switch (action.type) {
    case "open": {
      // already open: bring to front, and go to the asked address if any
      if (w) {
        const s = raise(state, action.id);
        if (action.address && action.address !== w.address) {
          s.windows[action.id] = { ...s.windows[action.id], address: action.address, navigateTo: action.address, nav: (w.nav || 0) + 1 };
        }
        return s;
      }
      const z = state.zTop + 1;
      return {
        ...state, zTop: z, active: action.id,
        order: [...state.order, action.id],
        windows: {
          ...state.windows,
          [action.id]: {
            id: action.id, address: action.address, minimized: false,
            maximized: !!action.maximized, geometry: action.geometry, z, nav: 0,
          },
        },
      };
    }
    case "focus":
      if (!action.id) return state.active === null ? state : { ...state, active: null };
      if (!w) return state;
      return raise(state, action.id);
    case "minimize": {
      if (!w) return state;
      const s = { ...state, windows: { ...state.windows, [action.id]: { ...w, minimized: true } } };
      s.active = state.active === action.id ? nextActive(s, action.id) : state.active;
      return s;
    }
    case "restore":
      if (!w) return state;
      return raise(state, action.id);
    case "toggleMaximize":
      if (!w) return state;
      return raise({ ...state, windows: { ...state.windows, [action.id]: { ...w, maximized: !w.maximized } } }, action.id);
    case "setMaximized":
      if (!w) return state;
      return { ...state, windows: { ...state.windows, [action.id]: { ...w, maximized: !!action.maximized } } };
    case "close": {
      if (!w) return state;
      const windows = { ...state.windows };
      delete windows[action.id];
      const s = { ...state, windows, order: state.order.filter((x) => x !== action.id) };
      s.active = state.active === action.id ? nextActive(s, action.id) : state.active;
      return s;
    }
    case "move":
      if (!w) return state;
      return { ...state, windows: { ...state.windows, [action.id]: { ...w, geometry: { ...w.geometry, x: action.x, y: action.y } } } };
    case "resize":
      if (!w) return state;
      return { ...state, windows: { ...state.windows, [action.id]: { ...w, geometry: { ...w.geometry, ...action.geometry } } } };
    case "setGeometry":
      if (!w) return state;
      return { ...state, windows: { ...state.windows, [action.id]: { ...w, geometry: action.geometry } } };
    case "locate":
      // the page inside navigated; remember where it is (title, persistence)
      if (!w || w.address === action.address) return state;
      return { ...state, windows: { ...state.windows, [action.id]: { ...w, address: action.address } } };
    case "showDesktop": {
      const windows = {};
      state.order.forEach((id) => { windows[id] = { ...state.windows[id], minimized: true }; });
      return { ...state, windows, active: null };
    }
    default:
      return state;
  }
}
