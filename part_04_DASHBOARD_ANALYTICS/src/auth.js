import Keycloak from "keycloak-js";

const config = {
  url: import.meta.env.VITE_KEYCLOAK_URL,
  realm: import.meta.env.VITE_KEYCLOAK_REALM || "honeypot",
  clientId: import.meta.env.VITE_KEYCLOAK_CLIENT_ID || "honeypot-dashboard",
};

export async function initializeAuth() {
  if (!config.url) return null;
  const client = new Keycloak(config);
  await client.init({ onLoad: "login-required", pkceMethod: "S256", checkLoginIframe: false });
  const roles = client.tokenParsed?.realm_access?.roles || [];
  return {
    async token() {
      await client.updateToken(30);
      return client.token;
    },
    username: client.tokenParsed?.preferred_username || "analyst",
    roles,
    canExport: roles.some((role) => [
      "report-export", "honeypot-analyst", "honeypot-operator", "honeypot-admin",
    ].includes(role)),
    logout: () => client.logout({ redirectUri: window.location.origin + "/dashboard/" }),
  };
}
