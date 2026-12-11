// review-gate.mjs: evaluate() on hand-made PR data. No network calls.
import { test } from 'node:test';
import assert from 'node:assert/strict';

// The module reads a token when it loads; a dummy one keeps it off `gh`.
process.env.GH_TOKEN ||= 'test-token-not-used';
const { evaluate, parseVerdict } = await import('./review-gate.mjs');

const HEAD = 'abcdef0123456789abcdef0123456789abcdef01';
const OLD = '1111111111111111111111111111111111111111';

function input(over = {}) {
  return {
    pr: { state: 'open', draft: false, head: { sha: HEAD }, user: { login: 'author' } },
    comments: [{ user: { login: 'elarasu' }, created_at: '2026-11-27T10:00:00Z', body: `REVIEW GREEN @ ${HEAD.slice(0, 8)}\nLooks fine.` }],
    reviews: [{ user: { login: 'gowri-saravanan', type: 'User' }, state: 'APPROVED', commit_id: HEAD, submitted_at: '2026-11-27T10:05:00Z', body: '' }],
    files: [{ filename: 'packages/cli/src/index.ts' }],
    checkRuns: [{ name: 'build', status: 'completed', conclusion: 'success', started_at: '2026-11-27T09:00:00Z' }],
    statuses: [],
    reviewers: ['elarasu'],
    ...over,
  };
}

test('passes with a verdict for the head, a non-author approval and green checks', () => {
  const r = evaluate(input());
  assert.equal(r.state, 'success', JSON.stringify(r));
});

test('waits when the verdict names an older head', () => {
  const r = evaluate(input({ comments: [{ user: { login: 'elarasu' }, created_at: '2026-11-27T10:00:00Z', body: `REVIEW GREEN @ ${OLD.slice(0, 8)}` }] }));
  assert.equal(r.state, 'pending');
});

test('ignores a verdict from an account that is not a listed reviewer', () => {
  const r = evaluate(input({ comments: [{ user: { login: 'someone' }, created_at: '2026-11-27T10:00:00Z', body: `REVIEW GREEN @ ${HEAD}` }] }));
  assert.equal(r.state, 'pending');
});

test('a later REVIEW CHANGES for the head blocks', () => {
  const comments = [
    ...input().comments,
    { user: { login: 'elarasu' }, created_at: '2026-11-27T11:00:00Z', body: `**REVIEW CHANGES @ \`${HEAD.slice(0, 10)}\`**` },
  ];
  const r = evaluate(input({ comments }));
  assert.equal(r.state, 'failure');
});

test('the author approving their own PR does not count', () => {
  const r = evaluate(input({ reviews: [{ user: { login: 'author' }, state: 'APPROVED', commit_id: HEAD, submitted_at: '2026-11-27T10:05:00Z', body: '' }] }));
  assert.equal(r.state, 'pending');
});

const approval = (user) => ({ user, state: 'APPROVED', commit_id: HEAD, submitted_at: '2026-11-27T10:05:00Z', body: '' });

test('an allowlisted approver other than the author counts', () => {
  for (const login of ['ahmedcognium', 'coggiyadmin', 'elarasu', 'Gowri-Saravanan']) {
    const r = evaluate(input({ reviews: [approval({ login, type: 'User' })] }));
    assert.equal(r.state, 'success', `${login}: ${JSON.stringify(r)}`);
  }
});

test('an approval from an account outside the allowlist does not count', () => {
  const r = evaluate(input({ reviews: [approval({ login: 'outsider', type: 'User' })] }));
  assert.equal(r.state, 'pending');
});

test('a bot approval does not count', () => {
  assert.equal(evaluate(input({ reviews: [approval({ login: 'dependabot[bot]', type: 'Bot' })] })).state, 'pending');
  // Even if a bot login were put on the allowlist, it is still ignored.
  const approvers = ['helper[bot]', 'helper'];
  assert.equal(evaluate(input({ approvers, reviews: [approval({ login: 'helper[bot]', type: 'User' })] })).state, 'pending');
  assert.equal(evaluate(input({ approvers, reviews: [approval({ login: 'helper', type: 'Bot' })] })).state, 'pending');
});

test('an allowlisted author approving their own PR does not count', () => {
  const pr = { ...input().pr, user: { login: 'elarasu' } };
  assert.equal(evaluate(input({ pr, reviews: [approval({ login: 'elarasu', type: 'User' })] })).state, 'pending');
});

test('a custom approver list replaces the default', () => {
  const reviews = [approval({ login: 'gowri-saravanan', type: 'User' })];
  assert.equal(evaluate(input({ approvers: ['someone-else'], reviews })).state, 'pending');
  assert.equal(evaluate(input({ approvers: ['someone-else'], reviews: [approval({ login: 'someone-else', type: 'User' })] })).state, 'success');
});

test('a latest CHANGES_REQUESTED review blocks', () => {
  const reviews = [...input().reviews, { user: { login: 'other' }, state: 'CHANGES_REQUESTED', commit_id: HEAD, submitted_at: '2026-11-27T10:06:00Z', body: '' }];
  assert.equal(evaluate(input({ reviews })).state, 'failure');
});

test('a failed check blocks and a running one waits', () => {
  assert.equal(evaluate(input({ checkRuns: [{ name: 'build', status: 'completed', conclusion: 'failure' }] })).state, 'failure');
  assert.equal(evaluate(input({ checkRuns: [{ name: 'build', status: 'in_progress', conclusion: null }] })).state, 'pending');
});

test('its own review-gate status and check run are ignored', () => {
  const r = evaluate(input({
    checkRuns: [...input().checkRuns, { name: 'review-gate', status: 'completed', conclusion: 'failure' }],
    statuses: [{ context: 'review-gate', state: 'failure' }],
  }));
  assert.equal(r.state, 'success');
});

test('waits when no CI has reported on the head', () => {
  assert.equal(evaluate(input({ checkRuns: [] })).state, 'pending');
});

test('a PR that changes the gate is left for a human', () => {
  for (const f of ['scripts/review-gate.mjs', '.github/workflows/review-gate.yml', '.github/workflows/review-gate-trigger.yml']) {
    assert.equal(evaluate(input({ files: [{ filename: f }] })).state, 'failure');
  }
});

test('draft and closed PRs block', () => {
  assert.equal(evaluate(input({ pr: { ...input().pr, draft: true } })).state, 'failure');
  assert.equal(evaluate(input({ pr: { ...input().pr, state: 'closed' } })).state, 'failure');
});

test('parseVerdict reads the old and the Duo verdict formats', () => {
  assert.deepEqual(parseVerdict(`REVIEW GREEN @ ${HEAD}`), { verdict: 'GREEN', sha: HEAD });
  assert.deepEqual(parseVerdict(`**REVIEW CHANGES @ \`${HEAD.slice(0, 10)}\`**`), { verdict: 'CHANGES', sha: HEAD.slice(0, 10) });
  assert.deepEqual(parseVerdict(`APPROVE @ ${HEAD.slice(0, 8)}\n- nothing to add`), { verdict: 'GREEN', sha: HEAD.slice(0, 8) });
  assert.deepEqual(parseVerdict(`CHANGES @ ${HEAD}\n- src/a.ts:3 null not handled`), { verdict: 'CHANGES', sha: HEAD });
  for (const body of ['APPROVE', 'CHANGES\n- x', `REVIEW: GREEN @ ${HEAD}`, `APPROVED @ ${HEAD}`, `note\nAPPROVE @ ${HEAD}`, `APPROVE @ head`]) {
    assert.equal(parseVerdict(body), null, body);
  }
});

test('a Duo APPROVE for the head passes and a later Duo CHANGES blocks', () => {
  const approve = { user: { login: 'elarasu' }, created_at: '2026-11-27T10:00:00Z', body: `APPROVE @ ${HEAD.slice(0, 8)}` };
  assert.equal(evaluate(input({ comments: [approve] })).state, 'success');
  const changes = { user: { login: 'elarasu' }, created_at: '2026-11-27T11:00:00Z', body: `CHANGES @ ${HEAD}\n- a finding` };
  assert.equal(evaluate(input({ comments: [approve, changes] })).state, 'failure');
});

test('a Duo verdict without a SHA, or for an older head, does not count', () => {
  assert.equal(evaluate(input({ comments: [{ user: { login: 'elarasu' }, created_at: '2026-11-27T10:00:00Z', body: 'APPROVE' }] })).state, 'pending');
  assert.equal(evaluate(input({ comments: [{ user: { login: 'elarasu' }, created_at: '2026-11-27T10:00:00Z', body: `APPROVE @ ${OLD.slice(0, 8)}` }] })).state, 'pending');
});
