// CWE-862 probe fixture (#1709 S4): sibling routes of one resource use requireAuth,
// the delete route does not.
const express = require('express');
const { requireAuth } = require('./auth');
const notes = require('./notes-controller');

const router = express.Router();

router.get('/notes/:id', requireAuth, notes.show);
router.put('/notes/:id', requireAuth, notes.update);
// FLAG
router.delete('/notes/:id', notes.remove);

module.exports = router;
