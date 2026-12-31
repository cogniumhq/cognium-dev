/**
 * `hardcoded-credential` in config files: what is no secret is not reported, a
 * weak default of a development file is `low`, a real key is `high` anywhere.
 * Keys are put together at run time so that no key-shaped text is committed.
 */
import { describe, expect, it } from 'vitest';
import { scanConfigResource } from '../../src/analysis/config-secrets.js';
import { scanProjectResources } from '../../src/analysis/project-resources.js';
import { describesSecret, isDevelopmentConfig, looksLikeRealSecret } from '../../src/analysis/config-credential-values.js';

const creds = (file: string, text: string): string[] =>
  scanConfigResource(file, text).filter(f => f.rule_id === 'hardcoded-credential').map(f => `${f.line}:${f.severity}`);

const ALNUM = 'k9Qz3LmX7vBt2RnW8cYp5HdJ4sGf6TaE1uZo0iKxNqVb';
const REAL: Array<[string, string, string]> = [
  ['AWS access key id', 'AWS_ACCESS_KEY_ID', 'AK' + 'IA' + 'Q3EGR7YTN2WLKJ5M'],
  ['AWS secret key', 'AWS_SECRET_ACCESS_KEY', ALNUM.slice(0, 20) + '/' + ALNUM.slice(20, 39)],
  ['GitHub token', 'GITHUB_TOKEN', 'gh' + 'p_' + ALNUM.slice(0, 36)],
  ['GitLab token', 'GITLAB_TOKEN', 'gl' + 'pat-' + ALNUM.slice(0, 20)],
  ['Slack token', 'SLACK_TOKEN', 'xo' + 'xb-' + '2847561093-' + ALNUM.slice(0, 24)],
  ['Stripe key', 'STRIPE_SECRET_KEY', 'sk_' + 'live_' + ALNUM.slice(0, 24)],
  ['Google key', 'GOOGLE_API_KEY', 'AI' + 'za' + ALNUM.slice(0, 35)],
  ['hex key', 'ENCRYPTION_KEY_SECRET', '9f86d081884c7d659a2feaa0c55ad015'],
  ['base64 key', 'JWT_SECRET', 'QmFzZTY0' + ALNUM.slice(0, 30) + '=='],
  ['UUID', 'API_KEY', '3f2a9c1e-7b4d-4e8a-9c6f-1d2e3b4a5c6d'],
  ['mixed password', 'DB_PASSWORD', 'kX9#mQ2v!Lp7'],
  ['short mixed password', 'DB_PASSWORD', 'kX9#mQ2v'],
  ['mixed password with a common word', 'DB_PASSWORD', 'Admin-kX9mQ2vLp7Rt'],
  ['private key body', 'PRIVATE_KEY', 'MIIEpAIB' + ALNUM],
];
const DEV_FILES = [
  'docker-compose.yml', 'compose.yaml', 'docker/docker-compose.dev.yml', 'src/main/resources/application-dev.yml',
  'examples/basic/config.yaml', 'benchmarks/setup/settings.yml', '.env.development',
];
const line = (file: string, key: string, value: string): string =>
  /\.ya?ml$/.test(file) ? `${key}: "${value}"\n` : `${key}=${value}\n`;

describe('a real key stays high', () => {
  for (const [name, key, value] of REAL) {
    it(`${name} in every development file and in application config`, () => {
      for (const file of [...DEV_FILES, 'src/main/resources/application.yml', '.env', 'config/app.properties']) {
        expect([file, creds(file, line(file, key, value))]).toEqual([file, ['1:high']]);
      }
    });
  }

  it('as the default of an environment reference, and in a compose list', () => {
    expect(creds('docker-compose.yml', `KEY_SECRET: \${KEY_SECRET:-${ALNUM.slice(0, 32)}}\n`)).toEqual(['1:high']);
    expect(creds('docker-compose.yml', `environment:\n  - API_TOKEN=${ALNUM.slice(0, 32)}\n`)).toEqual(['2:high']);
  });

  it('a provider key counts under a describing name and in an API document', () => {
    const key = 'gh' + 'p_' + ALNUM.slice(0, 36);
    expect(creds('config/app.yml', `tokenHeader: ${key}\n`)).toEqual(['1:high']);
    expect(creds('config/api.yml', `openapi: 3.0.1\nexample:\n  token: ${key}\n`)).toEqual(['3:high']);
  });

  it('a hard-to-guess value counts whatever the names around it say', () => {
    const value = 'kX9#mQ2v!Lp7Rt';
    for (const text of [
      `secretText: ${value}`, `smtp_password_user: ${value}`, `passwordProvider: ${value}`, `tokenizer_api_key: ${value}`,
      `labels:\n  api_token: ${value}`, `example:\n  datasource:\n    password: ${value}`,
      'jwt_secret: change-me-9f86d081884c7d659a2feaa0c55ad015',
      `secret_key: /${ALNUM.slice(0, 5)}/${ALNUM.slice(5, 38)}`,
    ]) {
      expect([text, creds('config/app.yml', `${text}\n`).map(f => f.slice(2))]).toEqual([text, ['high']]);
    }
    // An id often looks like that.
    expect(creds('config/app.yml', 'secret_id: 3f2a9c1e-7b4d-4e8a-9c6f-1d2e3b4a5c6d\n')).toEqual([]);
  });

  it('a file that only configures Swagger is no API document', () => {
    expect(creds('config/app.yml', 'swagger:\n  enabled: true\njwt:\n  secret: shop-signing-value\n')).toEqual(['4:high']);
  });
});

describe('a weak default', () => {
  it('is low in a development file', () => {
    for (const file of DEV_FILES) {
      for (const value of ['password', 'postgres', 'admin123', 'my-app-dev', '123456', 'supersecret']) {
        expect([file, value, creds(file, line(file, 'DB_PASSWD', value))]).toEqual([file, value, ['1:low']]);
      }
    }
  });

  it('is reported as a note', () => {
    expect(scanConfigResource('docker-compose.yml', 'DB_PASSWD: postgres\n')[0].level).toBe('note');
  });

  it('stays high in application and production config', () => {
    for (const file of ['src/main/resources/application.yml', 'application-prod.yml', 'compose.prod.yml', 'deploy/production.yml', 'ci/prod/app.yml', 'production/docker-compose.yml']) {
      expect([file, creds(file, 'db-password: root123\njwt:\n  secret: shop-admin-secret\n')]).toEqual([file, ['1:high', '3:high']]);
    }
  });
});

describe('a text to be replaced', () => {
  it('is low in every file: it works when nobody replaces it', () => {
    for (const file of ['.env', 'application-prod.yml', 'config/app.yml', 'docker-compose.yml']) {
      for (const value of ['changethis', 'changeme', 'change-me-please', 'CHANGE_ME!', 'my_password']) {
        expect([file, value, creds(file, line(file, 'APP_SECRET', value))]).toEqual([file, value, ['1:low']]);
      }
    }
  });
});

describe('where the project lies does not matter', () => {
  it.each(['/srv/shop', '/home/u/dev/shop', '/builds/ci/shop', 'C:\\dev\\shop'])('%s', root => {
    const text = 'db:\n  password: orchard77\n';
    const found = scanProjectResources(new Map([
      [`${root}/src/main/resources/application.yml`, text], [`${root}/examples/a/app.yml`, text], [`${root}/pom.xml`, '<project/>'],
    ]));
    expect(found.map(f => f.severity)).toEqual(['high', 'low']);
  });

  it.each([
    ['the only file', ['/srv/shop/deploy/prod/docker-compose.yml']],
    ['all files', ['/srv/shop/staging/docker-compose.yml', '/srv/shop/staging/dev/app.yml']],
    ['a relative path', ['deploy/prod/docker-compose.yml']],
    ['a Windows path', ['C:\\shop\\Production\\docker-compose.yml']],
    ['a folder name of two words', ['deploy-prod/docker-compose.yml', 'eu_prod/docker-compose.yml', 'envs/production.eu/docker-compose.yml', 'prod-eu/dev/app.yml']],
    ['a short name', ['deploy/prd/docker-compose.yml', 'docker-compose.preprod.yml']],
  ])('unless it is a folder for production: %s', (_name, files) => {
    const text = 'db:\n  password: orchard77\n';
    expect(scanProjectResources(new Map(files.map(f => [f, text]))).map(f => f.severity)).toEqual(files.map(() => 'high'));
  });

  it('a relative path keeps all its folders', () => {
    expect(scanProjectResources(new Map([['examples/a/app.yml', 'db:\n  password: orchard77\n']])).map(f => f.severity)).toEqual(['low']);
  });
});

it('a word for a scheme is a weak password under a password key', () => {
  for (const value of ['basic', 'token']) {
    expect(creds('config/app.yml', `db:\n  password: ${value}\n`)).toEqual(['2:high']);
    expect(creds('config/app.yml', `db:\n  auth_token: ${value}\n`)).toEqual([]);
  }
});

describe('what is no secret is not reported', () => {
  const quiet = (name: string, text: string): void => {
    it(name, () => {
      expect(creds('config/app.yml', text)).toEqual([]);
      expect(creds('docker-compose.yml', text)).toEqual([]);
    });
  };
  quiet('references', 'a_token: op://vault/item/field\nb_token: $(BUILD_TOKEN)\nc_token: "{{ lookup }}-x"\nd_token: "app-${TOKEN}"\ne_token: secretsmanager:/prod/db\nf_token: projects/1/secrets/db/versions/latest\nsecretKeyRef: my-tls\n');
  quiet('file paths', 'db_password: /run/secrets/db-password\ntls_private_key: ./certs/server.key\n');
  quiet('header names, schemes and prefixes', 'tokenHeader: Authorization\ntokenHead: "Bearer "\ntoken-start-with: Bearer\napi_key: x-api-key\n');
  quiet('names and ids of a secret', 'secretNamespace: my-cluster\nprovisionedSecretPrefix: created-secret\naccessKeyId: main-user\nKEYSTORE_CREDENTIALS: server_keystore_creds\n');
  quiet('types of an API definition', 'secretKey: string\napiKeys: list<ApiKey>\nmaxCount: integer\nchangePassword: FeatureSupport\n');
  quiet('examples of an API document', 'openapi: "3.0.1"\nproperties:\n  password: Test1234\n');
  quiet('placeholders of a form', 'placeholders:\n  password: secret\nrelabeling:\n  password: Client\n');
  quiet('texts to be filled in', 'token: T0/B0/XXXXXXXXXXXX\nsecretKey: 请输入密钥\n');
  quiet('a package named tokenizers, a version', '- tokenizers=0.9.2=py39h418372b_1\ntoken_lib: 1.2.3\n');
  quiet('class names of a theme', 'loginCredentialTitleClass: ui-card__title\n');
});

it('helpers', () => {
  expect(['tokenHeader', 'APIKeyID', 'credentialID', 'secret_name'].map(describesSecret)).toEqual([true, true, true, true]);
  expect(['clientSecret', 'secretKey', 'token', 'user'].map(describesSecret)).toEqual([false, false, false, false]);
  expect(['a/my-demo/app.yml', 'ci\\x.yml', 'compose.staging.yml', 'devices/app.yml'].map(isDevelopmentConfig)).toEqual([true, true, false, false]);
  expect(['P@ssw0rd', 'worker-pool-v3-shared-auth-secret', 'orchard123456', ''].map(looksLikeRealSecret)).toEqual([false, false, false, false]);
});

it('a large file takes time in proportion to its length', () => {
  const run = (n: number): number => {
    const text = Array.from({ length: n }, (_, i) => `api_token_${i}: "${'aB3-'.repeat(200)}\${x${i}}"`).join('\n');
    const t = performance.now();
    scanConfigResource('config/app.yml', text);
    return performance.now() - t;
  };
  run(200);
  expect(run(1000)).toBeLessThan(run(250) * 12 + 50);
});

describe('values that are no secret in a settings file', () => {
  const sev = (file: string, text: string) => scanConfigResource(file, text).map(f => f.severity);

  it('reads a property name with a hyphen to its end', () => {
    expect(sev('app/application.yml', 'password: ${app.basic-auth.password:}\n')).toEqual([]);
    expect(sev('app/application.yml', 'password: ${app.basic-auth.password:orchardgate}\n')).toEqual(['high']);
    expect(sev('app/application.yml', 'password: ${DB_PASSWORD-orchardgate}\n')).toEqual(['high']);
  });

  it('does not take the text of `${X:+text}` for a default', () => {
    expect(sev('app/application.yml', 'credentials: ${KEY_FILE:+orchardgate}\n')).toEqual([]);
  });

  it('rates a word with a short number low in a development file only', () => {
    expect(sev('docker-compose.dev.yml', 'ADMIN_PASSWORD: devstorage123\n')).toEqual(['low']);
    expect(sev('config/app.yml', 'password: devstorage123\n')).toEqual(['high']);
  });

  it('is quiet about a name between the marks of a template', () => {
    expect(sev('define/app.yml', 'password: ^_^password^_^\ntoken: ##token##\n')).toEqual([]);
  });

  it.each(['!Welcome!', '#Winter#', '**Orchard**', '!password!', '##Winter##'])('reports the password %s', (value) => {
    expect(sev('config/app.yml', `password: "${value}"\n`)).toEqual(['high']);
  });
});
