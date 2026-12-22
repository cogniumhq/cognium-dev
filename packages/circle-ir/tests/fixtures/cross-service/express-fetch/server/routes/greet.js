import express from 'express';

const router = express.Router();

router.get('/greet', (req, res) => {
  const name = req.query.name;
  res.json({ message: `Hello, ${name}!`, length: name.length });
});

router.get('/version', (req, res) => {
  res.json({ version: '2.1.0', notes: '<em>stable</em>' });
});

export default router;
