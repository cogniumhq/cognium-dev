/* eslint-disable @typescript-eslint/no-require-imports -- CommonJS shapes under test */
// CWE-1336 fixture (JavaScript): request value compiled as template source.
const express = require('express');
const ejs = require('ejs');

const app = express();

app.get('/preview', (req, res) => {
  res.send(ejs.render(req.query.template, { site: 'docs' })); // FLAG
});
