/**
 * No workflow that a pull request can trigger runs on a persistent
 * self-hosted runner (#578). This repository is public: a PR's code, and its
 * own copy of the workflow files, would otherwise run on a machine that keeps
 * state between jobs. Every `pull_request` / `pull_request_target` workflow
 * runs on GitHub-hosted runners only.
 *
 * Checked on the parsed YAML, so comments do not count and every `runs-on`
 * shape (string, label list, `{ group, labels }`, expression) is covered.
 *
 * Run with `npm run test:scripts`.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse } from 'yaml';

const REPO = dirname(dirname(fileURLToPath(import.meta.url)));
const WORKFLOWS = join(REPO, '.github', 'workflows');

const PR_EVENTS = ['pull_request', 'pull_request_target'];
/** Labels and groups of our persistent runners, matched anywhere in `runs-on`. */
const FORBIDDEN = /self-hosted|grace|cognium-ci-public/i;

/** The event names a workflow's `on:` lists, whichever form it takes. */
export function triggers(on) {
  if (typeof on === 'string') return [on];
  if (Array.isArray(on)) return on.map(String);
  if (on && typeof on === 'object') return Object.keys(on);
  return [];
}

/** Every string inside a `runs-on` value (string, list, or group object). */
export function runnerStrings(runsOn) {
  if (runsOn == null) return [];
  if (typeof runsOn === 'string') return [runsOn];
  if (Array.isArray(runsOn)) return runsOn.flatMap(runnerStrings);
  if (typeof runsOn === 'object') return Object.values(runsOn).flatMap(runnerStrings);
  return [String(runsOn)];
}

/** `file: job: runs-on` for each job a PR can start on a forbidden runner. */
export function offenders(files) {
  const out = [];
  for (const [file, text] of files) {
    const wf = parse(text);
    if (!wf || !triggers(wf.on).some((e) => PR_EVENTS.includes(e))) continue;
    for (const [id, job] of Object.entries(wf.jobs ?? {})) {
      const labels = runnerStrings(job?.['runs-on']);
      if (labels.some((l) => FORBIDDEN.test(l))) out.push(`${file}: ${id}: ${JSON.stringify(job['runs-on'])}`);
    }
  }
  return out;
}

function workflowFiles() {
  return readdirSync(WORKFLOWS)
    .filter((name) => /\.ya?ml$/.test(name))
    .map((name) => [name, readFileSync(join(WORKFLOWS, name), 'utf8')]);
}

test('finds pull_request workflows to check', () => {
  const pr = workflowFiles().filter(([, text]) => triggers(parse(text)?.on).some((e) => PR_EVENTS.includes(e)));
  assert.ok(pr.length > 0);
});

test('no pull_request workflow runs a job on a persistent self-hosted runner', () => {
  const bad = offenders(workflowFiles());
  assert.deepEqual(bad, [], `move these jobs to GitHub-hosted runners:\n${bad.join('\n')}`);
});

test('catches every runs-on shape and trigger form', () => {
  const wf = (on, runsOn) => [['x.yml', JSON.stringify({ on, jobs: { j: { 'runs-on': runsOn } } })]];
  assert.equal(offenders(wf('pull_request', 'cognium-ci-public')).length, 1);
  assert.equal(offenders(wf(['push', 'pull_request'], ['self-hosted', 'linux'])).length, 1);
  assert.equal(offenders(wf({ pull_request_target: null }, { group: 'grace-pool' })).length, 1);
  assert.equal(
    offenders(wf({ pull_request: {} }, "${{ github.event.pull_request.head.repo.fork && 'ubuntu-latest' || fromJSON('[\"self-hosted\", \"grace\"]') }}")).length,
    1,
  );
  assert.equal(offenders(wf({ pull_request: {} }, 'ubuntu-latest')).length, 0);
  // Trusted-only workflows are out of scope.
  assert.equal(offenders(wf({ push: {} }, ['self-hosted', 'grace'])).length, 0);
});
