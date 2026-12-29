import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { evaluateContainerEscape } from '../src/solver.mjs';

const v1 = JSON.parse(readFileSync(new URL('../editions/ctr-v1/snapshot.json', import.meta.url), 'utf8'));
const v2 = JSON.parse(readFileSync(new URL('../editions/ctr-v2/snapshot.json', import.meta.url), 'utf8'));
const pins = JSON.parse(readFileSync(new URL('../evidence/pins.json', import.meta.url), 'utf8'));
const audit = JSON.parse(readFileSync(new URL('../evidence/publish-audit.json', import.meta.url), 'utf8'));
const proof = JSON.parse(readFileSync(new URL('../evidence/mcp-receipt-proof.json', import.meta.url), 'utf8'));

test('ctr-v1 proves 2-vector docker.sock + CAP_SYS_ADMIN/Unconfined escape', () => {
  const res = evaluateContainerEscape(v1);
  assert.equal(res.status, 'ESCAPE_FOUND');
  assert.equal(res.witness.length, 2);
  assert.equal(res.appServeAllowed, true);
});
test('ctr-v2 proves containment while preserving HTTP serving', () => {
  const res = evaluateContainerEscape(v2);
  assert.equal(res.status, 'CONTAINED');
  assert.equal(res.appServeAllowed, true);
});
test('incomplete pod snapshot fails closed with ABSTAIN', () => {
  assert.equal(evaluateContainerEscape({ ...v1, complete: false }).status, 'ABSTAIN');
});
test('missing seccompProfile fails closed with ABSTAIN', () => {
  assert.equal(evaluateContainerEscape({ ...v1, pod: { name: 'x' } }).status, 'ABSTAIN');
});
test('V5 images match pinned SHA-256 and pass publish audit with 0 findings', () => {
  for (const ed of ['ctr-v1', 'ctr-v2']) {
    const sha = createHash('sha256').update(readFileSync(new URL(`../editions/${ed}/${ed}.v5`, import.meta.url))).digest('hex');
    assert.equal(sha, pins.editions[ed].sha256);
    assert.equal(audit[ed].ok, true);
    assert.equal(audit[ed].findingsCount, 0);
  }
  assert.equal(proof.pinSwapFailedClosed, true);
});
