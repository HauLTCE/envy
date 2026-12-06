import crypto from 'node:crypto';
import { lineAt } from './languages/helpers.js';

/**
 * Known literal secret patterns.
 * Values are NEVER emitted in output — only location, kind, and truncated SHA-256 hash.
 */
const SECRET_PATTERNS = [
  { kind: 'aws_access_key', regex: /\b(AKIA[0-9A-Z]{16})\b/g },
  { kind: 'aws_temp_key', regex: /\b(ASIA[0-9A-Z]{16})\b/g },
  { kind: 'stripe_live_key', regex: /\b(sk_live_[0-9A-Za-z]{20,})\b/g },
  { kind: 'stripe_restricted_key', regex: /\b(rk_live_[0-9A-Za-z]{20,})\b/g },
  { kind: 'openai_api_key', regex: /\b(sk-(?:proj-)?[A-Za-z0-9_-]{24,})\b/g },
  { kind: 'github_pat', regex: /\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b/g },
  { kind: 'slack_token', regex: /\b(xox[baprs]-[0-9A-Za-z-]{16,})\b/g },
  { kind: 'google_api_key', regex: /\b(AIza[0-9A-Za-z_-]{35})\b/g },
  { kind: 'private_key_block', regex: /(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)/g },
  { kind: 'sendgrid_key', regex: /\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b/g },
  { kind: 'twilio_key', regex: /\b(SK[0-9a-fA-F]{32})\b/g },
  { kind: 'jwt_token', regex: /\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b/g },
];

const PLACEHOLDER_RE = /(?:example|sample|dummy|test|fake|placeholder|changeme|your[_-]|xxx{2,}|000000|123456|abcdef)/i;

/**
 * Hash a secret value to a non-reversible short digest so raw values never appear in manifests or logs.
 * @param {string} value
 * @returns {string}
 */
function hashSecret(value) {
  const digest = crypto.createHash('sha256').update(value).digest('hex').slice(0, 16);
  return `sha256:${digest}`;
}

/**
 * Scan a file's text for hardcoded literal secrets.
 * @param {{ content: string, file: string, allowlist?: string[] }} params
 * @returns {Array<{ file: string, line: number, kind: string, hash: string }>}
 */
export function scanLiteralSecrets({ content, file, allowlist = [] }) {
  const findings = [];
  const seen = new Set();
  const allowRegexes = allowlist.map((p) => {
    try {
      return new RegExp(p);
    } catch {
      return null;
    }
  }).filter(Boolean);

  for (const pat of SECRET_PATTERNS) {
    const re = new RegExp(pat.regex.source, pat.regex.flags);
    let m;
    while ((m = re.exec(content)) !== null) {
      const value = m[1];
      if (!value) continue;
      if (pat.kind !== 'private_key_block' && PLACEHOLDER_RE.test(value)) continue;
      if (allowRegexes.some((ar) => ar.test(file) || ar.test(value))) continue;

      const line = lineAt(content, m.index);
      const hash = hashSecret(value);
      const key = `${file}:${line}:${pat.kind}:${hash}`;
      if (seen.has(key)) continue;
      seen.add(key);

      findings.push({
        file,
        line,
        kind: pat.kind,
        hash,
      });
    }
  }

  return findings;
}
