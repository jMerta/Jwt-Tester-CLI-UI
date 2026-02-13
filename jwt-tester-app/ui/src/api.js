/**
 * @typedef {Object} ApiError
 * @property {string} code - Machine-readable error code (e.g. INVALID_KEY, INVALID_TOKEN)
 * @property {string} message - Human-readable error description
 * @property {string} [hint] - Actionable suggestion for fixing the error
 * @property {Object} [details] - Additional structured error data
 */

/**
 * @typedef {Object} ApiResponse
 * @property {boolean} ok - Whether the request succeeded
 * @property {Object} [data] - Response payload (present when ok=true)
 * @property {ApiError} [error] - Error details (present when ok=false)
 */

/**
 * Custom error class for API failures that preserves structured error info.
 */
export class ApiRequestError extends Error {
  /**
   * @param {string} message - Error message
   * @param {string} [code] - Machine-readable error code
   * @param {string} [hint] - Actionable hint for the user
   * @param {number} [status] - HTTP status code
   */
  constructor(message, code, hint, status) {
    super(message);
    this.name = "ApiRequestError";
    /** @type {string|undefined} */
    this.code = code;
    /** @type {string|undefined} */
    this.hint = hint;
    /** @type {number|undefined} */
    this.status = status;
  }

  /**
   * Format a user-friendly display string including hint if available.
   * @returns {string}
   */
  toDisplayString() {
    let msg = this.message;
    if (this.hint) {
      msg += ` — ${this.hint}`;
    }
    return msg;
  }
}

/** @type {Promise<string>|null} */
let csrfPromise = null;
/** @type {string|null} */
let cachedCsrf = null;

/**
 * Retrieve the CSRF token from the page meta tag or API endpoint.
 * Caches the result after the first successful retrieval.
 * @returns {Promise<string>} The CSRF token
 */
export async function getCsrfToken() {
  if (cachedCsrf) return cachedCsrf;
  const meta = document.querySelector('meta[name="csrf-token"]');
  if (meta && meta.content) {
    cachedCsrf = meta.content;
    return cachedCsrf;
  }
  if (!csrfPromise) {
    csrfPromise = fetch("/api/csrf")
      .then((res) => res.json())
      .then((body) => {
        if (body && body.csrf) {
          cachedCsrf = body.csrf;
        } else {
          cachedCsrf = "";
        }
        return cachedCsrf;
      })
      .catch(() => "");
  }
  return csrfPromise;
}

/**
 * Make an authenticated API request with CSRF protection.
 *
 * @param {string} path - API endpoint path (e.g. "/api/vault/projects")
 * @param {RequestInit} [options={}] - Fetch options (method, body, headers, etc.)
 * @returns {Promise<ApiResponse>} Parsed JSON response
 * @throws {ApiRequestError} On non-2xx responses with structured error info
 */
export async function api(path, options = {}) {
  const csrf = await getCsrfToken();
  const headers = {
    "Content-Type": "application/json",
    "X-CSRF-Token": csrf,
    ...(options.headers || {}),
  };
  const res = await fetch(path, { ...options, headers });
  const body = await res.json().catch(() => null);
  if (!res.ok) {
    const error = body && body.error;
    if (error && typeof error === "object") {
      throw new ApiRequestError(
        error.message || `HTTP ${res.status}`,
        error.code,
        error.hint,
        res.status,
      );
    }
    const msg = typeof error === "string" ? error : `HTTP ${res.status}`;
    throw new ApiRequestError(msg, undefined, undefined, res.status);
  }
  return body;
}

/**
 * Parse a comma-separated string into an array of trimmed non-empty values.
 * @param {string} raw - Comma-separated input string
 * @returns {string[]} Array of trimmed values
 */
export function parseCsv(raw) {
  return raw
    .split(",")
    .map((val) => val.trim())
    .filter(Boolean);
}

/**
 * Format an array of tags as hashtag strings (e.g. "#auth #jwt").
 * @param {string[]} tags - Array of tag strings
 * @returns {string} Formatted hashtag string, or empty string if no tags
 */
export function formatTags(tags) {
  if (!tags || !tags.length) return "";
  return tags.map((tag) => `#${tag}`).join(" ");
}

/**
 * Trigger a browser download of a text file.
 * @param {string} filename - Name for the downloaded file
 * @param {string} text - File content
 * @param {string} [contentType="text/plain"] - MIME type
 */
export function downloadText(filename, text, contentType = "text/plain") {
  const blob = new Blob([text], { type: contentType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

/**
 * Supported JWT signing algorithms.
 * @type {readonly string[]}
 */
export const ALGORITHMS = [
  "hs256",
  "hs384",
  "hs512",
  "rs256",
  "rs384",
  "rs512",
  "ps256",
  "ps384",
  "ps512",
  "es256",
  "es384",
  "eddsa",
];

/**
 * Algorithm family groupings for UI display and key type matching.
 * @type {Readonly<Record<string, readonly string[]>>}
 */
export const ALGORITHM_FAMILIES = {
  HMAC: ["hs256", "hs384", "hs512"],
  RSA: ["rs256", "rs384", "rs512"],
  "RSA-PSS": ["ps256", "ps384", "ps512"],
  EC: ["es256", "es384"],
  EdDSA: ["eddsa"],
};

/**
 * Get the key type expected for a given algorithm.
 * @param {string} alg - Algorithm identifier (e.g. "hs256", "rs256")
 * @returns {"hmac"|"rsa"|"ec"|"eddsa"} Expected key kind
 */
export function keyKindForAlgorithm(alg) {
  const lower = alg.toLowerCase();
  if (lower.startsWith("hs")) return "hmac";
  if (lower.startsWith("rs") || lower.startsWith("ps")) return "rsa";
  if (lower.startsWith("es")) return "ec";
  return "eddsa";
}
