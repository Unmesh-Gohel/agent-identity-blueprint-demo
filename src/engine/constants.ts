export const GATEWAY_ISSUER = "https://agent-gateway.acme.example";

/** Access tokens from the gateway live for one minute. Short on purpose. */
export const ACCESS_TOKEN_TTL_S = 60;

/** Anomaly rule: this many high-risk calls by one agent inside the window raises an alert. */
export const HIGH_RISK_BURST_LIMIT = 3;
export const HIGH_RISK_WINDOW_MS = 60_000;
