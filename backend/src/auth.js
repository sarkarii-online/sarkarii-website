const crypto = require("crypto");

const DEFAULT_SECRET = "replace-this-dev-secret-before-production";
const PASSWORD_PEPPER = process.env.PASSWORD_PEPPER || "";
const ACCESS_TOKEN_TTL_MS = 1000 * 60 * 15;
const TOKEN_ISSUER = "sarkarii-api";
const TOKEN_TYPE = "access";

function base64UrlEncode(value) {
  return Buffer.from(value)
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

function base64UrlDecode(value) {
  const padding = (4 - (value.length % 4)) % 4;
  const normalized = `${value}${"=".repeat(padding)}`
    .replace(/-/g, "+")
    .replace(/_/g, "/");

  return Buffer.from(normalized, "base64").toString("utf8");
}

function safeCompareStrings(left, right) {
  const leftBuffer = Buffer.from(left);
  const rightBuffer = Buffer.from(right);

  if (leftBuffer.length !== rightBuffer.length) {
    return false;
  }

  return crypto.timingSafeEqual(leftBuffer, rightBuffer);
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  const derivedKey = crypto
    .scryptSync(`${password}${PASSWORD_PEPPER}`, salt, 64)
    .toString("hex");
  return `${salt}:${derivedKey}`;
}

function verifyPassword(password, storedHash) {
  const [salt, key] = storedHash.split(":");

  if (!salt || !key) {
    return false;
  }

  const derivedKey = crypto.scryptSync(
    `${password}${PASSWORD_PEPPER}`,
    salt,
    64
  );
  const storedKey = Buffer.from(key, "hex");

  if (derivedKey.length !== storedKey.length) {
    return false;
  }

  return crypto.timingSafeEqual(derivedKey, storedKey);
}

function validatePasswordStrength(password) {
  const failures = [];

  if (typeof password !== "string" || password.length < 12) {
    failures.push("Use at least 12 characters.");
  }

  if (!/[a-z]/.test(password)) {
    failures.push("Include a lowercase letter.");
  }

  if (!/[A-Z]/.test(password)) {
    failures.push("Include an uppercase letter.");
  }

  if (!/[0-9]/.test(password)) {
    failures.push("Include a number.");
  }

  if (!/[^A-Za-z0-9]/.test(password)) {
    failures.push("Include a special character.");
  }

  return failures;
}

function signTokenContent(content) {
  const secret = process.env.AUTH_SECRET || DEFAULT_SECRET;
  return crypto
    .createHmac("sha256", secret)
    .update(content)
    .digest("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

function createAccessToken(payload) {
  const header = { alg: "HS256", typ: "JWT" };
  const body = {
    ...payload,
    iss: TOKEN_ISSUER,
    tokenType: TOKEN_TYPE,
    iat: Date.now(),
    exp: Date.now() + ACCESS_TOKEN_TTL_MS
  };

  const encodedHeader = base64UrlEncode(JSON.stringify(header));
  const encodedBody = base64UrlEncode(JSON.stringify(body));
  const signature = signTokenContent(`${encodedHeader}.${encodedBody}`);

  return `${encodedHeader}.${encodedBody}.${signature}`;
}

function verifyAccessToken(token) {
  const parts = token.split(".");

  if (parts.length !== 3) {
    throw new Error("Invalid token format");
  }

  const [encodedHeader, encodedBody, signature] = parts;
  const expectedSignature = signTokenContent(`${encodedHeader}.${encodedBody}`);

  if (!safeCompareStrings(signature, expectedSignature)) {
    throw new Error("Invalid token signature");
  }

  const payload = JSON.parse(base64UrlDecode(encodedBody));

  if (payload.iss !== TOKEN_ISSUER || payload.tokenType !== TOKEN_TYPE) {
    throw new Error("Invalid token payload");
  }

  if (payload.exp < Date.now()) {
    throw new Error("Token expired");
  }

  return payload;
}

function generateRefreshToken() {
  return crypto.randomBytes(48).toString("hex");
}

function hashOpaqueToken(token) {
  const secret = process.env.AUTH_SECRET || DEFAULT_SECRET;
  return crypto
    .createHash("sha256")
    .update(`${secret}:${token}`)
    .digest("hex");
}

module.exports = {
  createAccessToken,
  generateRefreshToken,
  hashOpaqueToken,
  hashPassword,
  validatePasswordStrength,
  verifyPassword,
  verifyAccessToken
};
