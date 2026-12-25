// CWE-862 probe fixture (#1709 S4): every route of the resource uses requireAuth.
const express = require('express');
const { requireAuth } = require('./auth');
const notes = require('./notes-controller');

const router = express.Router();

router.get('/notes/:id', requireAuth, notes.show);
router.put('/notes/:id', requireAuth, notes.update);
router.delete('/notes/:id', requireAuth, notes.remove);

module.exports = router;
