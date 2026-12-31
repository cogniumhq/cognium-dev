/**
 * Security checks for the files that say how an app is deployed. They run only
 * when the caller asks for them (`AnalyzerOptions.deploymentFiles`):
 *
 *   - private key files and JSON key sets with the private part: CWE-321;
 *   - Kubernetes manifests: a Secret with its values in the repository, an
 *     `env` entry whose value is a secret, an address with its password:
 *     CWE-798, or CWE-321 for a private key;
 *   - web server configurations: old TLS versions (CWE-327), a certificate
 *     check switched off (CWE-295), folder listings (CWE-548);
 *   - Dockerfiles: a secret set with `ENV` or `ARG` (CWE-798), a build secret
 *     written to a file of the image (CWE-538).
 *
 * Text only, no filesystem access.
 */

import type { SastFinding } from '../types/index.js';
import { isTestFile } from './passes/scan-secrets-pass.js';
import { configLiteralValue, configLines } from './config-secrets.js';
import { describesSecret, isDevelopmentConfig, isNoSecret, isToBeReplaced, looksLikeRealSecret, namesSecretEntry } from './config-credential-values.js';

const KEY_FILE_RE = /\.(?:key|pem|keys|pkcs8|p8)$|(?:^|[\\/])id_(?:rsa|dsa|ecdsa|ed25519)$/i;
const JSON_FILE_RE = /(?:^|[\\/])(?:[\w.-]{0,60}(?:jwks?|keyset|credentials?|secrets?)[\w.-]{0,60}|devcontainer|appsettings(?:\.[\w-]+)?)\.json$/i;
const SERVER_FILE_RE = /(?:^|[\\/])(?:[^\\/]*nginx[^\\/]*\.(?:conf|conf\.\w+|template|tmpl|tpl)|(?:nginx|conf\.d|sites-(?:available|enabled))[\\/][^\\/]+\.(?:conf|template))$/i;
const DOCKER_FILE_RE = /(?:^|[\\/])(?:(?:Dockerfile|Containerfile)(?:[._-][\w.-]+)?|[\w.-]+\.Dockerfile)$/i;
const YAML_FILE_RE = /\.ya?ml$/i;
const OTHER_NAME_RE = /example|sample|template/i;

/** True for a file this module reads and `isProjectResourceFile` does not list. */
export function isDeploymentFile(path: string): boolean {
  return KEY_FILE_RE.test(path) || JSON_FILE_RE.test(path) || SERVER_FILE_RE.test(path) || DOCKER_FILE_RE.test(path);
}

const SECRET_NAME_RE = /password|passwd|passphrase|secret|token|api[-_.]?key|access[-_.]?key|credential|signing[-_.]?key|private[-_.]?key|auth[-_.]?key|master[-_.]?key|encryption[-_.]?key/i;
const PRIVATE_KEY_RE = /-----BEGIN (?:[A-Z]{2,10} )?PRIVATE KEY-----/;
/** The names in a Secret that are no secrets by themselves. */
const OPEN_NAME_RE = /(?:^|[-_.])(?:user|username|host|hostname|port|database|dbname|db|name|url|uri|endpoint|region|email|id|crt|cert|ca|namespace|type|bucket)$/i;
/** `scheme://user:password@host` and `user:password@host:port`. */
const ADDRESS_PASSWORD_RE = /^(?:[a-z][a-z0-9+.-]{1,30}:\/\/)?[\w.%-]{1,60}:([^\s:@/]{4,100})@[\w.-]{1,200}(?::\d{1,5})?(?:[/?]|$)/i;

type Add = (line: number, rule: string, cwe: string, severity: SastFinding['severity'], message: string, fix: string, snippet: string) => void;

const MOVE = 'Move the value to a secrets manager, or let the deployment supply it, and rotate the exposed value.';
const KEY_FIX = 'Remove the key from the repository, replace it with a new one, and load it from a secrets manager.';

/** The text a base64 value stands for, or null when it is no readable text. */
function decodeBase64(value: string): string | null {
  if (value.length < 8 || value.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(value)) return null;
  try {
    const text = atob(value);
    return /^[\t\n\r\x20-\x7e]+$/.test(text) ? text.trim() : null;
  } catch {
    return null;
  }
}

/** The secret under the name `name`, or null when the value is a reference, a placeholder or no secret. */
function secretValue(name: string, raw: string, path: string): string | null {
  const v = configLiteralValue(raw);
  if (v === null || v.toLowerCase() === name.toLowerCase()) return null;
  if (/^[0-9]+$/.test(v) && !/pass|pwd/i.test(name)) return null;
  return isNoSecret(v, name, path, { apiDocument: false, typeDefinitions: false }) || namesSecretEntry(name, v) ? null : v;
}

const severityOf = (value: string, development: boolean): 'low' | 'high' =>
  isToBeReplaced(value) || (development && !looksLikeRealSecret(value)) ? 'low' : 'high';

function scanJson(text: string, development: boolean, add: Add): void {
  const lines = text.split(/\r?\n/);
  const keySet = /"kty"\s*:/.test(text);
  lines.forEach((l, i) => {
    if (l.length > 20_000) return;
    // `d` is the private part of an RSA or EC key, `k` a shared key.
    const part = keySet ? /"(d|k)"\s*:\s*"([A-Za-z0-9_-]{16,})"/.exec(l) : null;
    if (part) {
      add(i + 1, 'hardcoded-credential', 'CWE-321', 'high', 'Private signing key in the repository (JSON key set)', KEY_FIX, `"${part[1]}": <redacted>`);
      return;
    }
    if (PRIVATE_KEY_RE.test(l)) {
      add(i + 1, 'hardcoded-credential', 'CWE-321', 'high', 'Private key in the repository', KEY_FIX, '<redacted>');
      return;
    }
    const m = /"([\w.:-]{2,80})"\s*:\s*"([^"\\]{4,500})"/.exec(l);
    if (!m || !SECRET_NAME_RE.test(m[1]) || describesSecret(m[1])) return;
    const v = secretValue(m[1], m[2], m[1]);
    // In JSON a plain word under such a name is often a label.
    if (v === null || !looksLikeRealSecret(v)) return;
    add(i + 1, 'hardcoded-credential', 'CWE-798', severityOf(v, development), `Hardcoded credential: \`${m[1]}\` is set to a literal in a settings file`, MOVE, `${m[1]} = <redacted>`);
  });
}

function scanServerConfig(text: string, add: Add): void {
  text.split(/\r?\n/).forEach((l, i) => {
    if (l.length > 2000) return;
    const s = l.trim();
    if (/^ssl_protocols\s/.test(s) && /\b(?:SSLv2|SSLv3|TLSv1(?:\.1)?)(?=[\s;]|$)/.test(s)) {
      add(i + 1, 'weak-tls-version', 'CWE-327', 'medium', 'The web server accepts an old TLS version', 'Allow TLSv1.2 and TLSv1.3 only.', s);
    } else if (/^(?:proxy|grpc|uwsgi)_ssl_verify\s+off\s*;/.test(s)) {
      add(i + 1, 'tls-verification-disabled', 'CWE-295', 'medium', 'The web server does not check the certificate of the server behind it', 'Set the directive to on and name the trusted certificate.', s);
    } else if (/^autoindex\s+on\s*;/.test(s)) {
      add(i + 1, 'directory-listing', 'CWE-548', 'medium', 'The web server lists the files of a folder', 'Remove `autoindex on`, or limit it to folders that hold public files only.', s);
    }
  });
}

function scanDockerfile(text: string, development: boolean, add: Add): void {
  const lines = text.split(/\r?\n/);
  const mounted = /--mount=type=secret/.test(text);
  let inRun = false;
  let continued = false;
  const secretVars = new Set<string>();
  lines.forEach((l, i) => {
    if (l.length > 4000) return;
    const s = l.trim();
    if (s.startsWith('#')) return;
    if (!continued) inRun = /^RUN\s/i.test(s);
    const env = !continued ? /^(?:ENV|ARG)\s+(\S.*)$/i.exec(s) : null;
    if (env) {
      const old = /^([A-Za-z_]\w*)\s+([^=\s]\S*)$/.exec(env[1]);
      const pairs: Array<[string, string]> = old
        ? [[old[1], old[2]]]
        : [...env[1].matchAll(/(?<!\w)([A-Za-z_]\w{0,80})=("[^"]*"|'[^']*'|\S+)/g)].map(m => [m[1], m[2]]);
      for (const [name, raw] of pairs) {
        if (!SECRET_NAME_RE.test(name) || describesSecret(name)) continue;
        const v = secretValue(name, raw, name);
        if (v === null) continue;
        add(i + 1, 'hardcoded-credential', 'CWE-798', severityOf(v, development), `Hardcoded credential: \`${name}\` is set in the image file and stays in the image`, 'Pass the value when the container starts, or use a build secret, and rotate the exposed value.', `${name} = <redacted>`);
      }
    }
    if (inRun && mounted) {
      const read = /\b([A-Za-z_]\w*)=\$\(\s*cat\s+["']?\/run\/secrets\//.exec(s);
      if (read) secretVars.add(read[1]);
      const out = /\b(?:echo|printf|cat|cp)\b([^>]*)>{1,2}\s*(["']?\/[\w./-]+)/.exec(s);
      if (out && !/\/dev\//.test(out[2]) && ([...secretVars].some(v => new RegExp(`\\$\\{?${v}\\b`).test(out[1])) || /\/run\/secrets\//.test(out[1]))) {
        add(i + 1, 'build-secret-in-image', 'CWE-538', 'high', 'A build secret is written to a file that stays in the image', 'Use the secret in the same command and write it to no file, or delete the file in the same `RUN`.', s.slice(0, 120));
      }
    }
    continued = /\\$/.test(s);
  });
}

function scanManifest(file: string, text: string, development: boolean, add: Add): void {
  if (!/^\s{0,4}["']?apiVersion["']?\s*:/m.test(text) || !/^\s{0,4}["']?kind["']?\s*:/m.test(text)) return;
  let offset = 0;
  for (const doc of text.split(/^---.*$/m)) {
    const start = offset;
    offset += doc.split('\n').length - 1;
    const secret = /^["']?kind["']?\s*:\s*["']?Secret["']?\s*(?:#.*)?$/m.test(doc);
    const lines = configLines(file, doc);
    lines.forEach((l, i) => {
      const at = start + l.line;
      const group = l.path.split('.')[0];
      const raw = l.value.replace(/^["']|["']$/g, '');
      // The private key of a Secret, also inside a `kind: List`.
      if (/^LS0tLS1CRUdJTi/.test(raw) && PRIVATE_KEY_RE.test(decodeBase64(raw) ?? '')) {
        add(at, 'hardcoded-credential', 'CWE-321', 'high', 'Private key in a Kubernetes manifest of the repository', KEY_FIX, `${l.leaf} = <redacted>`);
        return;
      }
      if (secret && (group === 'data' || group === 'stringdata')) {
        const plain = group === 'data' ? decodeBase64(raw) ?? '' : raw;
        if (PRIVATE_KEY_RE.test(plain)) {
          add(at, 'hardcoded-credential', 'CWE-321', 'high', 'Private key in a Kubernetes Secret of the repository', KEY_FIX, `${l.leaf} = <redacted>`);
          return;
        }
        if (OPEN_NAME_RE.test(l.leaf) || describesSecret(l.leaf)) return;
        // A text with spaces is a secret as well once it is in a Secret.
        const v = secretValue(l.leaf, plain.replace(/\s+/g, '-'), l.path);
        if (v !== null) add(at, 'hardcoded-credential', 'CWE-798', severityOf(v, development), `Hardcoded credential: \`${l.leaf}\` of a Kubernetes Secret is in the repository`, MOVE, `${l.leaf} = <redacted>`);
        return;
      }
      const address = ADDRESS_PASSWORD_RE.exec(raw);
      if (address) {
        const v = secretValue('password', address[1], l.path);
        if (v !== null) add(at, 'hardcoded-credential', 'CWE-798', severityOf(v, development), `Hardcoded credential: the address in \`${l.leaf}\` holds a password`, MOVE, `${l.leaf} = <redacted>`);
        return;
      }
      // `- name: DB_PASSWORD` followed by `value: …`
      const before = lines[i - 1];
      if (l.leaf === 'value' && before?.leaf === 'name' && before.line === l.line - 1 && /(?:^|\.)env\.value$/.test(l.path)) {
        const name = before.value.replace(/^["']|["']$/g, '');
        if (describesSecret(name)) return;
        const v = secretValue(name, l.value, name);
        // Under a plain `…_key` only a value that is hard to guess is a secret.
        if (v !== null && (SECRET_NAME_RE.test(name) || (/(?:^|[-_])key$/i.test(name) && looksLikeRealSecret(v)))) {
          add(at, 'hardcoded-credential', 'CWE-798', severityOf(v, development), `Hardcoded credential: \`${name}\` is set to a literal in a Kubernetes manifest`, MOVE, `${name} = <redacted>`);
        }
      }
    });
  }
}

/** Security findings for one deployment file (see module doc). `root`: the folder of the project, when `file` is an absolute path. */
export function scanDeploymentFile(file: string, text: string, root = ''): SastFinding[] {
  const yaml = YAML_FILE_RE.test(file);
  if (!yaml && !isDeploymentFile(file)) return [];
  if (text.length > 1_000_000 || isTestFile(root !== '' && file.startsWith(root) ? file.slice(root.length) : file)) return [];
  const base = file.split(/[\\/]/).pop() ?? file;
  const out: SastFinding[] = [];
  const add: Add = (line, rule_id, cwe, severity, message, fix, snippet) => {
    out.push({
      id: `${rule_id}-${file}-${line}`,
      pass: 'scan-secrets',
      category: 'security',
      rule_id,
      cwe,
      severity,
      level: severity === 'high' ? 'error' : severity === 'low' ? 'note' : 'warning',
      message,
      file,
      line,
      snippet,
      fix,
      evidence: { kind: 'deployment-file' },
    });
  };
  const development = isDevelopmentConfig(file, root);
  if (KEY_FILE_RE.test(file)) {
    const at = text.search(PRIVATE_KEY_RE);
    if (at >= 0) {
      add(text.slice(0, at).split('\n').length, 'hardcoded-credential', 'CWE-321', development ? 'low' : 'high', 'Private key in the repository', KEY_FIX, '<redacted>');
    } else {
      // A Secret saved under the name of the key it holds.
      text.split(/\r?\n/).forEach((l, i) => {
        const m = /^\s{0,20}([\w.-]{1,80})\s?:\s?["']?(LS0tLS1CRUdJTi[A-Za-z0-9+/]{40,}={0,2})/.exec(l);
        if (m && PRIVATE_KEY_RE.test(decodeBase64(m[2].slice(0, 80)) ?? '')) {
          add(i + 1, 'hardcoded-credential', 'CWE-321', 'high', 'Private key in a Kubernetes manifest of the repository', KEY_FIX, `${m[1]} = <redacted>`);
        }
      });
    }
  } else if (SERVER_FILE_RE.test(file)) scanServerConfig(text, add);
  else if (OTHER_NAME_RE.test(base)) return [];
  else if (DOCKER_FILE_RE.test(file)) scanDockerfile(text, development, add);
  else if (JSON_FILE_RE.test(file)) scanJson(text, development, add);
  else if (yaml) scanManifest(file, text, development, add);
  return out;
}
