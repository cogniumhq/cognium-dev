// Request input merged without reaching the prototype. No finding.
const express = require('express');

const router = express.Router();
const base = { theme: { color: 'blue' } };

router.post('/guarded', (req, res) => {
  const obj = JSON.parse(req.body.meta);
  res.json(guardedMerge(base, obj));
});

router.post('/own', (req, res) => {
  const obj = JSON.parse(req.body.meta);
  res.json(ownMerge(base, obj));
});

router.post('/clone', (req, res) => {
  const obj = JSON.parse(req.body.meta);
  const merged = { ...structuredClone(base), ...obj };
  res.json(merged);
});

module.exports = router;

function guardedMerge(target, source) {
  for (const key in source) {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;
    if (typeof source[key] === 'object') target[key] = guardedMerge(target[key] || {}, source[key]);
    else target[key] = source[key];
  }
  return target;
}

function ownMerge(target, source) {
  for (const key in source) {
    if (typeof source[key] === 'object' && Object.hasOwn(target, key)) target[key] = ownMerge(target[key], source[key]);
    else target[key] = source[key];
  }
  return target;
}
