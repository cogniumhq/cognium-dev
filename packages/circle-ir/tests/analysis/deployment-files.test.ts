/**
 * Deployment files are read only with `deploymentFiles`. Every credential
 * below is fabricated.
 */
import { describe, it, expect } from 'vitest';
import {
  isDeploymentResourceFile, isProjectResourceFile, isScannableConfigResource, scanProjectResources,
} from '../../src/index.js';

const scan = (file: string, text: string | string[], deploymentFiles = true) =>
  scanProjectResources(new Map([[file, Array.isArray(text) ? text.join('\n') : text]]), { deploymentFiles })
    .map(f => `${f.line} ${f.rule_id} ${f.cwe} ${f.severity}`);

// No key: the frame of one around a made-up text. Put together here, so that the repository holds nothing that looks like a key.
const frame = (word: string): string => `-----${word} PRIVATE KEY-----`;
const PEM = `${frame('BEGIN')}\nbm90LWEta2V5LW9ubHktYS10ZXN0LXRleHQ\n${frame('END')}\n`;
const SECRET_HIGH = 'hardcoded-credential CWE-798 high';
const KEY_HIGH = 'hardcoded-credential CWE-321 high';

describe('deployment files are off by default', () => {
  it('reads nothing more without the option', () => {
    expect(scan('certs/server.key', PEM, false)).toEqual([]);
    expect(scan('deploy/k8s/config.yaml', 'data:\n  DB_PASSWORD: orchardgate\n', false)).toEqual([]);
    expect(scan('chart/values.yaml', 'dbPassword: orchardgate\n', false)).toEqual([]);
    expect(scan('nginx.conf', 'autoindex on;\n', false)).toEqual([]);
    expect(scan('Dockerfile', 'ENV API_TOKEN=Orchard42!gate\n', false)).toEqual([]);
  });

  it('names the files it reads', () => {
    for (const p of ['certs/server.key', 'keys/jwks.json', '.devcontainer/devcontainer.json', 'web/nginx.conf.template', 'Dockerfile', 'Dockerfile.web']) {
      expect(isDeploymentResourceFile(p), p).toBe(true);
      expect(isProjectResourceFile(p), p).toBe(false);
    }
    for (const p of ['src/app.ts', 'data/list.json', 'README.md']) expect(isDeploymentResourceFile(p), p).toBe(false);
    expect(isScannableConfigResource('deploy/k8s/config.yaml')).toBe(false);
    expect(isScannableConfigResource('deploy/k8s/config.yaml', true)).toBe(true);
    expect(isScannableConfigResource('.github/k8s/config.yaml', true)).toBe(false);
  });
});

describe('keys', () => {
  it('reports a private key file and the private part of a key set', () => {
    expect(scan('certs/server.key', PEM)).toEqual([`1 ${KEY_HIGH}`]);
    expect(scan('keys/jwks.json', ['{"keys":[{', '"kty":"RSA",', '"n":"rTqkV0ZfPq9sWm3xYb7cUe",', '"d":"Kf82nVq0ZrTg5LmXw1sYpA"', '}]}'])).toEqual([`4 ${KEY_HIGH}`]);
  });

  it('is quiet about public keys, certificates and test files', () => {
    expect(scan('certs/server.pem', '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n')).toEqual([]);
    expect(scan('keys/jwks.json', '{"keys":[{"kty":"RSA","n":"rTqkV0ZfPq9sWm3xYb7cUe","e":"AQAB"}]}')).toEqual([]);
    expect(scan('tests/certs/server.key', PEM)).toEqual([]);
  });

  it('reports a base64 private key in a manifest', () => {
    const b64 = btoa(PEM + ' '.repeat((3 - (PEM.length % 3)) % 3));
    expect(scan('k8s/tls.yaml', ['apiVersion: v1', 'kind: Secret', 'data:', `  tls.key: ${b64}`])).toEqual([`4 ${KEY_HIGH}`]);
    expect(scan('k8s/main.key', ['apiVersion: v1', 'data:', `  tls.key: ${b64}`])).toEqual([`3 ${KEY_HIGH}`]);
  });
});

describe('Kubernetes and Helm', () => {
  it('reports passwords in a ConfigMap, a Secret, an env entry and an address', () => {
    expect(scan('k8s/config.yaml', ['apiVersion: v1', 'kind: ConfigMap', 'data:', '  DB_PASSWORD: orchardgate', '  MAIL_URI: app:orchardgate@mail:1025'])).toEqual([`4 ${SECRET_HIGH}`, `5 ${SECRET_HIGH}`]);
    expect(scan('k8s/secret.yaml', ['apiVersion: v1', 'kind: Secret', 'data:', `  answer: ${btoa('orchard gate')}`, `  username: ${btoa('app-user')}`])).toEqual([`4 ${SECRET_HIGH}`]);
    expect(scan('k8s/app.yaml', ['apiVersion: apps/v1', 'kind: Deployment', 'spec:', '  containers:', '    - name: app', '      env:', '        - name: DB_PASSWORD', '          value: orchardgate', '        - name: LOG_LEVEL', '          value: orchardgate'])).toEqual([`8 ${SECRET_HIGH}`]);
  });

  it('counts the lines of every document of a file', () => {
    expect(scan('k8s/all.yaml', ['apiVersion: v1', 'kind: Service', '---', 'apiVersion: v1', 'kind: Secret', 'stringData:', '  answer: orchardgate'])).toEqual([`7 ${SECRET_HIGH}`]);
  });

  it('is quiet about names of secrets, templates and annotations', () => {
    expect(scan('chart/values.yaml', [
      'existingSecret: "app-secrets"', 'userPasswordKey: password', 'tokenKey: preshared_key', 'secretKey: SMTP_PASSWORD', 'password: ""',
    ])).toEqual([]);
    expect(scan('k8s/app.yaml', [
      'apiVersion: v1', 'kind: Pod', 'metadata:', '  annotations:', '    vault.example.com/agent-inject-secret-db: "secret/data/db"',
      'env:', '  - name: DB_PASSWORD', '    value: "{{ .Values.dbPassword }}"', '  - name: TOKEN', '    value: step-one-unused',
    ])).toEqual([]);
  });

  it('reports a weak key under a name that ends in secret key', () => {
    expect(scan('chart/values.yaml', 'jwtSecretKey: orchard\n')).toEqual([`1 ${SECRET_HIGH}`]);
  });
});

describe('web server configurations', () => {
  it('reports old TLS versions, an unchecked certificate and folder listings', () => {
    expect(scan('web/nginx.conf', ['ssl_protocols TLSv1.3 TLSv1.2 TLSv1.1;', 'proxy_ssl_verify off;', 'autoindex on;'])).toEqual([
      '1 weak-tls-version CWE-327 medium', '2 tls-verification-disabled CWE-295 medium', '3 directory-listing CWE-548 medium',
    ]);
  });

  it('is quiet about safe settings and comments', () => {
    expect(scan('web/nginx.conf', ['ssl_protocols TLSv1.2 TLSv1.3;', 'proxy_ssl_verify on;', 'autoindex off;', '# autoindex on;'])).toEqual([]);
  });
});

describe('Dockerfiles', () => {
  it('reports a secret in ENV and ARG, and a build secret written to the image', () => {
    expect(scan('Dockerfile', [
      'FROM base', 'ENV API_TOKEN=Orchard42!gate', 'ARG DB_PASSWORD="orchardgate"', 'ENV PORT=80 MAIL_PASSWORD=orchardgate',
      'RUN --mount=type=secret,id=s \\', '  VALUE=$(cat /run/secrets/s) && \\', '  echo $VALUE >> /app/secret.txt',
    ])).toEqual([`2 ${SECRET_HIGH}`, `3 ${SECRET_HIGH}`, `4 ${SECRET_HIGH}`, '7 build-secret-in-image CWE-538 high']);
  });

  it('is quiet about references, empty values and other uses of a build secret', () => {
    expect(scan('Dockerfile', [
      'ARG DB_PASSWORD', 'ENV DB_PASSWORD=$DB_PASSWORD', 'ENV TOKEN_FILE=/run/secrets/token', 'ARG BASED_PASSWORD="default"',
      'RUN --mount=type=secret,id=s TOKEN=$(cat /run/secrets/s) npm ci',
    ])).toEqual([]);
  });
});

describe('the folder a project lies in', () => {
  const scanAll = (root: string, options = {}) => scanProjectResources(new Map([
    [`${root}/config/app.properties`, 'db.password=orchardgate\n'],
    [`${root}/k8s/app.yaml`, 'dbPassword: orchardgate\n'],
    [`${root}/web/tests/app.yml`, 'dbPassword: orchardgate\n'],
  ]), options).map(f => f.file.slice(root.length + 1));

  it('does not decide what is read', () => {
    for (const root of ['/work/docs/shop', '/work/k8s/shop', '/work/tests/shop']) {
      expect(scanAll(root), root).toEqual(['config/app.properties']);
      expect(scanAll(root, { root, deploymentFiles: true }), root).toEqual(['config/app.properties', 'k8s/app.yaml']);
    }
    expect(isScannableConfigResource('/work/docs/shop/app.properties')).toBe(false);
    expect(isScannableConfigResource('/work/docs/shop/app.properties', false, '/work/docs/shop')).toBe(true);
  });
});
