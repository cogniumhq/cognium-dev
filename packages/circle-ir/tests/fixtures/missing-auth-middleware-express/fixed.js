// CWE-862 probe fixture (#1709 S4): every route of the resource uses requireAuth.
import express from 'express';
import { requireAuth } from './auth.js';
import * as notes from './notes-controller.js';

const router = express.Router();

router.get('/notes/:id', requireAuth, notes.show);
router.put('/notes/:id', requireAuth, notes.update);
router.delete('/notes/:id', requireAuth, notes.remove);

export default router;
