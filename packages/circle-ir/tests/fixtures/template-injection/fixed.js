/* eslint-disable @typescript-eslint/no-require-imports -- CommonJS shapes under test */
// CWE-1336 fixture (JavaScript): fixed template with request value as data.
const express = require('express');
const ejs = require('ejs');

const app = express();

app.get('/preview', (req, res) => {
  res.send(ejs.render('<p>Hello <%= name %></p>', { name: req.query.name }));
});
