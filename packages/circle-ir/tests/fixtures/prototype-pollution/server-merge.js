// Recursive merges handed request input on the server. Each line marked FLAG
// gives exactly one finding; SOURCE marks the request read, STEP the write.
const express = require('express');

const router = express.Router();
const base = { theme: { color: 'blue' } };

router.post('/settings', (req, res) => {
  const meta = req.body.meta; // SOURCE
  const obj = JSON.parse(meta);
  const merged = deepMerge(base, obj); // FLAG
  res.json(merged);
});

router.put('/settings', (req, res) => {
  res.json(deepMerge({}, structuredClone(req.body))); // FLAG
});

module.exports = router;

// Declared after its callers: function declarations are hoisted.
function deepMerge(target, source) {
  for (const key in source) {
    if (typeof source[key] === 'object') target[key] = deepMerge(target[key] || {}, source[key]); // STEP
    else target[key] = source[key];
  }
  return target;
}
