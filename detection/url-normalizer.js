/**
 * ScamShield URL Normalization and Hostname Validation Module (Phase 1)
 *
 * Handles HTTP/HTTPS URLs, uppercase domains, trailing dots, IDN/Punycode,
 * IPv4/IPv6 literals, URL-encoded components, ports, subdomains, and invalid inputs.
 * Designed as a pure ES module with a pluggable public suffix interface for Phase 2/3.
 */

const ALLOWED_PROTOCOLS = new Set(['http:', 'https:']);

/**
 * Common multi-label public suffixes for deterministic Phase 1 eTLD+1 extraction.
 * Future phases can inject a full Mozilla Public Suffix List provider via setPublicSuffixProvider().
 */
const DEFAULT_MULTI_LABEL_SUFFIXES = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk', 'net.uk',
  'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au',
  'co.jp', 'ne.jp', 'or.jp', 'ac.jp', 'go.jp',
  'co.in', 'net.in', 'org.in', 'firm.in', 'gen.in', 'ind.in', 'gov.in', 'ac.in',
  'com.br', 'net.br', 'org.br', 'gov.br',
  'com.cn', 'net.cn', 'org.cn', 'gov.cn', 'edu.cn',
  'com.sg', 'net.sg', 'org.sg', 'gov.sg', 'edu.sg',
  'co.nz', 'net.nz', 'org.nz', 'govt.nz',
  'co.za', 'org.za', 'net.za', 'gov.za',
  'com.mx', 'org.mx', 'gob.mx',
  'co.kr', 'or.kr', 'ne.kr',
  'com.tw', 'org.tw', 'net.tw',
  'com.hk', 'org.hk', 'net.hk',
  'com.tr', 'org.tr', 'net.tr',
  'co.id', 'or.id', 'web.id',
  'com.my', 'net.my', 'org.my',
  'com.ph', 'net.ph', 'org.ph',
  'com.vn', 'net.vn', 'org.vn',
  'com.ar', 'com.co', 'com.pe', 'com.ve',
  'github.io', 'gitlab.io', 'pages.dev', 'vercel.app', 'herokuapp.com', 'cloudfront.net'
]);

let customPublicSuffixProvider = null;

/**
 * Allows future phases (e.g., Phase 3 Threat Intelligence) to plug in a full PSL resolver.
 * @param {(hostname: string) => string | null} providerFn
 */
export function setPublicSuffixProvider(providerFn) {
  customPublicSuffixProvider = typeof providerFn === 'function' ? providerFn : null;
}

/**
 * Strips leading/trailing whitespace and control characters.
 * @param {unknown} value
 * @returns {string}
 */
function cleanInput(value) {
  if (typeof value !== 'string') {
    return '';
  }
  return value.trim();
}

/**
 * Checks whether a string contains ASCII control characters or whitespace.
 * @param {string} str
 * @returns {boolean}
 */
function hasUnsafeControlOrSpace(str) {
  for (let i = 0; i < str.length; i += 1) {
    const code = str.charCodeAt(i);
    if (code <= 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
}

/**
 * Checks whether a hostname is a valid IPv4 address (strict dotted-quad 0-255).
 * @param {string} host
 * @returns {boolean}
 */
export function isIPv4Address(host) {
  if (typeof host !== 'string' || !host) {
    return false;
  }
  const parts = host.split('.');
  if (parts.length !== 4) {
    return false;
  }
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) {
      return false;
    }
    if (part.length > 1 && part.startsWith('0')) {
      return false;
    }
    const num = Number(part);
    if (!Number.isInteger(num) || num < 0 || num > 255) {
      return false;
    }
  }
  return true;
}

/**
 * Checks whether a hostname is a valid IPv6 address (bracketed or unbracketed).
 * Uses the WHATWG URL parser for canonical RFC 4291 / RFC 5952 validation.
 * @param {string} host
 * @returns {boolean}
 */
export function isIPv6Address(host) {
  if (typeof host !== 'string' || !host) {
    return false;
  }
  const unwrapped = host.startsWith('[') && host.endsWith(']')
    ? host.slice(1, -1)
    : host;

  if (!unwrapped || !unwrapped.includes(':') || hasUnsafeControlOrSpace(unwrapped)) {
    return false;
  }

  try {
    const parsed = new URL(`http://[${unwrapped}]/`);
    return parsed.hostname.startsWith('[') && parsed.hostname.endsWith(']');
  } catch {
    return false;
  }
}

/**
 * Returns true if the hostname is an IPv4 or IPv6 address.
 * @param {string} hostname
 * @returns {boolean}
 */
export function isIPAddress(hostname) {
  const cleaned = cleanInput(hostname).replace(/\.+$/, '');
  if (!cleaned) {
    return false;
  }
  return isIPv4Address(cleaned) || isIPv6Address(cleaned);
}

/**
 * Validates a normalized DNS hostname (non-IP, ASCII/Punycode labels, RFC 1035/1123 limits).
 * Allows IANA reserved TLDs such as .invalid and .test for safe testing.
 * @param {string} hostname
 * @returns {boolean}
 */
export function isValidHostname(hostname) {
  const raw = cleanInput(hostname);
  if (!raw || hasUnsafeControlOrSpace(raw)) {
    return false;
  }

  // Strip a single trailing dot for FQDN syntax, reject multiple trailing dots
  if (raw.endsWith('..')) {
    return false;
  }
  const withoutTrailingDot = raw.endsWith('.') ? raw.slice(0, -1) : raw;
  if (!withoutTrailingDot) {
    return false;
  }

  // Reject IP addresses from DNS hostname validation unless explicitly checked via isIPAddress
  if (isIPAddress(withoutTrailingDot)) {
    return false;
  }

  // Convert IDN/Unicode to canonical ASCII Punycode via WHATWG URL parser
  let asciiHost;
  try {
    const parsed = new URL(`http://${withoutTrailingDot}/`);
    if (parsed.username || parsed.password || parsed.port) {
      return false;
    }
    asciiHost = parsed.hostname;
  } catch {
    return false;
  }

  if (!asciiHost || asciiHost.length > 253 || asciiHost.startsWith('[') || isIPv4Address(asciiHost)) {
    return false;
  }

  const labels = asciiHost.split('.');
  if (labels.length < 2) {
    return false;
  }

  for (let i = 0; i < labels.length; i += 1) {
    const label = labels[i];
    if (label.length < 1 || label.length > 63) {
      return false;
    }
    if (label.startsWith('-') || label.endsWith('-')) {
      return false;
    }
    if (!/^[a-z0-9-]+$/i.test(label)) {
      return false;
    }
  }

  // TLD cannot be purely numeric (RFC 1123 / ICANN)
  const tld = labels[labels.length - 1];
  if (/^\d+$/.test(tld)) {
    return false;
  }

  return true;
}

/**
 * Normalizes a domain or host string to lowercase ASCII Punycode without trailing dots,
 * ports, schemes, or paths. Returns null for invalid domains.
 * @param {string} domainInput
 * @returns {string | null}
 */
export function normalizeDomain(domainInput) {
  const raw = cleanInput(domainInput);
  if (!raw || hasUnsafeControlOrSpace(raw)) {
    return null;
  }

  // Reject inputs containing scheme, path, query, fragment, or userinfo
  if (raw.includes('://') || raw.includes('/') || raw.includes('?') || raw.includes('#') || raw.includes('@')) {
    return null;
  }

  // Reject empty or malformed dots early
  if (raw.startsWith('.') || raw.includes('..')) {
    return null;
  }

  const stripped = raw.replace(/\.$/, '');
  if (!stripped) {
    return null;
  }

  // Check if input looks like IPv6 without port or with brackets
  if (stripped.startsWith('[')) {
    if (!stripped.endsWith(']') || !isIPv6Address(stripped)) {
      return null;
    }
    try {
      return new URL(`http://${stripped}/`).hostname.toLowerCase();
    } catch {
      return null;
    }
  }

  // Reject domain inputs with explicit port (e.g. example.com:8080)
  if (stripped.includes(':') && !isIPv6Address(stripped)) {
    return null;
  }

  if (isIPv6Address(stripped)) {
    try {
      return new URL(`http://[${stripped}]/`).hostname.toLowerCase();
    } catch {
      return null;
    }
  }

  if (isIPv4Address(stripped)) {
    return stripped;
  }

  // Attempt safe percent-decoding if host has valid %XX octets
  let candidate = stripped;
  if (candidate.includes('%')) {
    try {
      candidate = decodeURIComponent(candidate);
    } catch {
      return null;
    }
    if (candidate.includes('/') || candidate.includes('?') || candidate.includes('#') || candidate.includes('@') || hasUnsafeControlOrSpace(candidate)) {
      return null;
    }
  }

  if (!isValidHostname(candidate)) {
    return null;
  }

  try {
    const parsed = new URL(`http://${candidate}/`);
    return parsed.hostname.replace(/\.$/, '').toLowerCase();
  } catch {
    return null;
  }
}

/**
 * Validates and normalizes an HTTP or HTTPS URL.
 * Rejects dangerous schemes (javascript:, data:, file:, etc.) and malformed URLs.
 * Does NOT strip distinct host differences or treat different domains as equivalent.
 * @param {string} rawUrl
 * @returns {{ valid: boolean, normalizedUrl: string | null, hostname: string | null, protocol: string | null, port: string | null, pathname: string | null, hasUserInfo: boolean, error: string | null }}
 */
export function validateURL(rawUrl) {
  const input = cleanInput(rawUrl);
  if (!input) {
    return {
      valid: false,
      normalizedUrl: null,
      hostname: null,
      protocol: null,
      port: null,
      pathname: null,
      hasUserInfo: false,
      error: 'URL cannot be empty.'
    };
  }

  if (hasUnsafeControlOrSpace(input)) {
    return {
      valid: false,
      normalizedUrl: null,
      hostname: null,
      protocol: null,
      port: null,
      pathname: null,
      hasUserInfo: false,
      error: 'URL contains whitespace or invalid control characters.'
    };
  }

  // Explicitly block dangerous non-HTTP(S) schemes before attempting fallback parsing
  const schemeMatch = input.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):/);
  if (schemeMatch && !ALLOWED_PROTOCOLS.has(`${schemeMatch[1].toLowerCase()}:`)) {
    return {
      valid: false,
      normalizedUrl: null,
      hostname: null,
      protocol: `${schemeMatch[1].toLowerCase()}:`,
      port: null,
      pathname: null,
      hasUserInfo: false,
      error: `Unsupported URL protocol: ${schemeMatch[1].toLowerCase()}:`
    };
  }

  // Reject protocol-relative URLs like //example.com
  if (input.startsWith('//')) {
    return {
      valid: false,
      normalizedUrl: null,
      hostname: null,
      protocol: null,
      port: null,
      pathname: null,
      hasUserInfo: false,
      error: 'Protocol-relative URLs are not accepted; include http:// or https://.'
    };
  }

  // Allow bare host/path convenience input only when no scheme is present
  const candidate = schemeMatch ? input : `https://${input}`;

  let parsed;
  try {
    parsed = new URL(candidate);
  } catch {
    return {
      valid: false,
      normalizedUrl: null,
      hostname: null,
      protocol: null,
      port: null,
      pathname: null,
      hasUserInfo: false,
      error: 'Malformed URL syntax.'
    };
  }

  if (!ALLOWED_PROTOCOLS.has(parsed.protocol)) {
    return {
      valid: false,
      normalizedUrl: null,
      hostname: null,
      protocol: parsed.protocol,
      port: null,
      pathname: null,
      hasUserInfo: false,
      error: `Unsupported protocol: ${parsed.protocol}`
    };
  }

  const hasUserInfo = Boolean(parsed.username || parsed.password);
  const rawHost = parsed.hostname.replace(/\.$/, '').toLowerCase();

  if (!rawHost) {
    return {
      valid: false,
      normalizedUrl: null,
      hostname: null,
      protocol: parsed.protocol,
      port: null,
      pathname: null,
      hasUserInfo,
      error: 'URL does not contain a valid hostname.'
    };
  }

  const isIp = isIPAddress(rawHost);
  if (!isIp && !isValidHostname(rawHost)) {
    return {
      valid: false,
      normalizedUrl: null,
      hostname: null,
      protocol: parsed.protocol,
      port: null,
      pathname: null,
      hasUserInfo,
      error: 'URL hostname is invalid.'
    };
  }

  // Reconstruct canonical normalized URL without trailing dot on hostname
  parsed.hostname = rawHost;
  const normalizedUrl = parsed.toString();

  return {
    valid: true,
    normalizedUrl,
    hostname: rawHost,
    protocol: parsed.protocol,
    port: parsed.port || null,
    pathname: parsed.pathname || '/',
    hasUserInfo,
    error: null
  };
}

/**
 * Normalizes a valid HTTP/HTTPS URL string, or returns null if invalid.
 * @param {string} url
 * @returns {string | null}
 */
export function normalizeURL(url) {
  const result = validateURL(url);
  return result.valid ? result.normalizedUrl : null;
}

/**
 * Extracts the normalized lowercase hostname (or bracketed IPv6 literal) from a URL.
 * Returns null if the URL is invalid.
 * @param {string} url
 * @returns {string | null}
 */
export function extractHostname(url) {
  const result = validateURL(url);
  return result.valid ? result.hostname : null;
}

/**
 * Computes the registrable domain (eTLD+1) using the configured Public Suffix provider
 * or the built-in deterministic multi-label public suffix table.
 * Returns null for IP addresses or invalid hostnames.
 * @param {string} hostname
 * @returns {string | null}
 */
export function getRegistrableDomain(hostname) {
  const normalized = normalizeDomain(hostname);
  if (!normalized || isIPAddress(normalized)) {
    return null;
  }

  if (customPublicSuffixProvider) {
    const provided = customPublicSuffixProvider(normalized);
    if (provided) {
      return provided;
    }
  }

  const labels = normalized.split('.');
  if (labels.length < 2) {
    return null;
  }
  if (labels.length === 2) {
    return normalized;
  }

  const lastTwo = `${labels[labels.length - 2]}.${labels[labels.length - 1]}`;
  if (DEFAULT_MULTI_LABEL_SUFFIXES.has(lastTwo)) {
    if (labels.length >= 3) {
      return labels.slice(-3).join('.');
    }
    return null;
  }

  return lastTwo;
}
