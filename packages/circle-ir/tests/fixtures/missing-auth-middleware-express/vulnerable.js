// CWE-862 probe fixture (#1709 S4): sibling routes of one resource use requireAuth,
// the delete route does not.
import express from 'express';
import { requireAuth } from './auth.js';
import * as notes from './notes-controller.js';

const router = express.Router();

router.get('/notes/:id', requireAuth, notes.show);
router.put('/notes/:id', requireAuth, notes.update);
// FLAG
router.delete('/notes/:id', notes.remove);

export default router;
