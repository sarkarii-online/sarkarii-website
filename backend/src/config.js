const path = require("path");

const isProduction = process.env.NODE_ENV === "production";

module.exports = {
  accessTokenTtlMs: 1000 * 60 * 15,
  authLimiterMax: 10,
  authLockoutMs: 1000 * 60 * 15,
  frontendPath: path.join(__dirname, "..", "..", "frontend"),
  generalLimiterMax: 200,
  isProduction,
  maxActiveSessionsPerUser: 5,
  refreshCookieName: "sarkarii_refresh",
  refreshTokenTtlMs: 1000 * 60 * 60 * 24 * 7,
  secureCookies: isProduction,
  trustProxy: process.env.TRUST_PROXY === "true"
};
