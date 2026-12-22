import { createContext, useContext } from "react";

// What GET /api/auth/me returned: { tenant_id, role, repo_ids, permissions }.
// The UI only hides what the caller can't do; the API enforces it.
export const AuthContext = createContext({ permissions: [] });

export const useAuth = () => {
  const me = useContext(AuthContext);
  return { ...me, can: (permission) => (me.permissions ?? []).includes(permission) };
};

/** Renders children only if the signed-in caller holds `permission`. */
export function Can({ permission, children, fallback = null }) {
  return useAuth().can(permission) ? children : fallback;
}
