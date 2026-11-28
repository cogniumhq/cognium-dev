/**
 * Route indexes and handler responses per backend framework, each checked
 * against a small front end that fetches the route and writes it to HTML.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer } from '../../../src/analyzer.js';
import { crossService, lines, runProject, xssLines } from './helpers.js';

beforeAll(async () => {
  await initAnalyzer();
});

describe('Spring', () => {
  it('a @RequestParam the handler returns reaches the page; constants and numbers do not', async () => {
    const p = await runProject({
      'api/GreetController.java': lines(
        'package api;',
        '@RestController',
        '@RequestMapping("/api")',
        'public class GreetController {',
        '  @GetMapping("/greet")',
        '  public String greet(@RequestParam String name) {',
        '    return "<p>Hello " + name + "</p>";',
        '  }',
        '  @GetMapping("/motd")',
        '  public String motd() { return "<p>Welcome</p>"; }',
        '  @RequestMapping(value = "/count", method = RequestMethod.GET)',
        '  public int count(@RequestParam String name) { return name.length(); }',
        '}',
      ),
      'web/app.js': lines(
        'async function show(name) {',
        "  const res = await fetch('/api/greet?name=' + encodeURIComponent(name));",
        "  document.getElementById('g').innerHTML = await res.text();",
        '}',
        'async function motd() {',
        "  const res = await fetch('/api/motd');",
        "  document.getElementById('m').innerHTML = await res.text();",
        '}',
        'async function count() {',
        "  const res = await fetch('/api/count?name=x');",
        "  document.getElementById('c').innerHTML = await res.text();",
        '}',
      ),
    });
    expect(crossService(p)).toEqual(['api/GreetController.java:6 -> web/app.js:3']);
  });

  it('an entity bound with @RequestBody and saved is read back by a GET; one only a seeder writes is not', async () => {
    const p = await runProject({
      'app/Comment.java': lines(
        'package app;',
        '@Entity',
        'public class Comment {',
        '  @Id @GeneratedValue private Long id;',
        '  private String author;',
        '  private String body;',
        '  public Long getId() { return id; }',
        '  public String getAuthor() { return author; }',
        '  public String getBody() { return body; }',
        '  public void setBody(String body) { this.body = body; }',
        '}',
      ),
      'app/Banner.java': lines(
        'package app;',
        '@Entity',
        'public class Banner {',
        '  @Id private Long id;',
        '  private String text;',
        '  public String getText() { return text; }',
        '  public void setText(String text) { this.text = text; }',
        '}',
      ),
      'app/CommentRepository.java': 'package app;\npublic interface CommentRepository extends JpaRepository<Comment, Long> {}\n',
      'app/BannerRepository.java': 'package app;\npublic interface BannerRepository extends CrudRepository<Banner, Long> {}\n',
      'app/Seeder.java': lines(
        'package app;',
        '@Component',
        'public class Seeder implements CommandLineRunner {',
        '  private final BannerRepository banners;',
        '  Seeder(BannerRepository banners) { this.banners = banners; }',
        '  public void run(String... args) { Banner b = new Banner(); b.setText("<b>Sale</b>"); banners.save(b); }',
        '}',
      ),
      'app/CommentController.java': lines(
        'package app;',
        '@RestController',
        '@RequestMapping("/api")',
        'public class CommentController {',
        '  private final CommentRepository comments;',
        '  private final BannerRepository banners;',
        '  CommentController(CommentRepository comments, BannerRepository banners) { this.comments = comments; this.banners = banners; }',
        '  @PostMapping("/comments")',
        '  public Comment add(@Valid @RequestBody Comment c) {',
        '    return comments.save(c);',
        '  }',
        '  @GetMapping("/comments/{id}")',
        '  public ResponseEntity<Comment> get(@PathVariable Long id) {',
        '    return ResponseEntity.of(comments.findById(id));',
        '  }',
        '  @GetMapping("/banners")',
        '  public Iterable<Banner> banners() { return banners.findAll(); }',
        '}',
      ),
      'web/comments.js': lines(
        "import axios from 'axios';",
        'export function show(id, box) {',
        '  axios.get(`/api/comments/${id}`).then(({ data }) => {',
        '    box.innerHTML = `<p>${data.author}</p>`;',
        '    box.insertAdjacentHTML("beforeend", `<span>${data.id}</span>`);',
        '  });',
        "  axios.get('/api/banners').then(res => {",
        "    box.innerHTML = res.data.map(b => `<div>${b.text}</div>`).join('');",
        '  });',
        '}',
      ),
    });
    // `author` has no setter, but Jackson binds it through its getter.
    expect(crossService(p)).toEqual(['app/CommentController.java:9 -> web/comments.js:4']);
  });
});

describe('Express and NestJS', () => {
  it('Express: what a handler sends reaches an axios instance with a baseURL; a constant route does not', async () => {
    const p = await runProject({
      'server/index.js': lines(
        "const express = require('express');",
        'const app = express();',
        "app.get('/api/echo', (req, res) => res.send(req.query.q));",
        "app.get('/api/fixed', (req, res) => res.json({ html: '<b>x</b>' }));",
        'app.listen(3000);',
      ),
      'client/http.js': "import axios from 'axios';\nexport const api = axios.create({ baseURL: '/api' });\n",
      'client/view.js': lines(
        "import { api } from './http';",
        'export async function render(el) {',
        "  const { data } = await api.get('/echo');",
        '  el.innerHTML = data;',
        "  const fixed = await api.get('/fixed');",
        '  el.innerHTML = fixed.data.html;',
        '}',
      ),
    });
    expect(crossService(p)).toEqual(['server/index.js:3 -> client/view.js:4']);
  });

  it('Express: a CommonJS router mounted with app.use(prefix, require(...)) gets the prefix', async () => {
    const p = await runProject({
      'server/app.js': lines(
        "const express = require('express');",
        'const app = express();',
        "app.use('/api/v2', require('./routes/items'));",
      ),
      'server/routes/items.js': lines(
        "const { Router } = require('express');",
        'const router = Router();',
        "router.route('/items/:id').get((req, res) => {",
        '  res.status(200).json({ label: req.params.id });',
        '});',
        'module.exports = router;',
      ),
      'web/items.js': lines(
        'export async function show(el, id) {',
        '  const r = await fetch(`/api/v2/items/${id}`);',
        '  el.innerHTML = (await r.json()).label;',
        '  const s = await fetch(`/items/${id}`);',
        '  el.innerHTML = (await s.json()).label;',
        '}',
      ),
    });
    expect(crossService(p)).toEqual(['server/routes/items.js:4 -> web/items.js:3']);
  });

  it('Express: a route whose response the analysis cannot follow decides nothing; the per-file flow stays', async () => {
    const p = await runProject({
      'server/app.js': lines(
        "const express = require('express');",
        "const sqlite3 = require('sqlite3');",
        "const db = new sqlite3.Database('app.db');",
        'const app = express();',
        "app.get('/api/comments', (req, res) => {",
        "  db.all('SELECT body FROM comments', (err, rows) => res.json(rows));",
        '});',
      ),
      'web/comments.js': lines(
        "fetch('/api/comments').then(r => r.json()).then(cs => {",
        "  document.getElementById('c').innerHTML = cs.map(c => c.body).join('');",
        '});',
      ),
    });
    const before = await runProject({
      'web/comments.js': lines(
        "fetch('/api/comments').then(r => r.json()).then(cs => {",
        "  document.getElementById('c').innerHTML = cs.map(c => c.body).join('');",
        '});',
      ),
    });
    expect(crossService(p)).toEqual([]);
    expect(xssLines(before, 'web/comments.js')).toEqual([2]);
    expect(xssLines(p, 'web/comments.js')).toEqual([2]);
  });

  it('NestJS: a @Body() field returned from a POST handler reaches a POST fetch; a GET to it matches nothing', async () => {
    const p = await runProject({
      'src/preview.controller.ts': lines(
        "import { Body, Controller, Post } from '@nestjs/common';",
        "@Controller('preview')",
        'export class PreviewController {',
        '  @Post()',
        '  render(@Body() dto: { markdown: string }) {',
        '    return { html: dto.markdown };',
        '  }',
        '}',
      ),
      'web/preview.ts': lines(
        'export async function preview(el: HTMLElement, markdown: string) {',
        "  const res = await fetch('/preview', { method: 'POST', body: JSON.stringify({ markdown }) });",
        '  const out = await res.json();',
        '  el.innerHTML = out.html;',
        "  const again = await fetch('/preview');",
        '  el.innerHTML = (await again.json()).html;',
        '}',
      ),
    });
    expect(crossService(p)).toEqual(['src/preview.controller.ts:5 -> web/preview.ts:4']);
  });
});

describe('Go', () => {
  it('gin + gorm: a bound and created model is read by Find; a numeric field is not text', async () => {
    const p = await runProject({
      'main.go': lines(
        'package main',
        'type Book struct {',
        '\tID     uint   `json:"id" gorm:"primaryKey"`',
        '\tTitle  string `json:"title"`',
        '}',
        'var DB *gorm.DB',
        'func CreateBook(c *gin.Context) {',
        '\tvar input Book',
        '\tif err := c.ShouldBindJSON(&input); err != nil {',
        '\t\treturn',
        '\t}',
        '\tDB.Create(&input)',
        '\tc.JSON(http.StatusOK, gin.H{"data": input})',
        '}',
        'func FindBooks(c *gin.Context) {',
        '\tvar books []Book',
        '\tDB.Find(&books)',
        '\tc.JSON(http.StatusOK, gin.H{"data": books})',
        '}',
        'func main() {',
        '\tr := gin.Default()',
        '\tapi := r.Group("/api")',
        '\tapi.GET("/books", FindBooks)',
        '\tapi.POST("/books", CreateBook)',
        '\tr.Run()',
        '}',
      ),
      'web/books.js': lines(
        "import axios from 'axios';",
        "axios.get('/api/books').then(res => {",
        "  document.querySelector('#t').innerHTML = res.data.data.map(b => `<li>${b.title}</li>`).join('');",
        "  document.querySelector('#i').innerHTML = res.data.data.map(b => `<li>${b.id}</li>`).join('');",
        '});',
      ),
    });
    expect(crossService(p)).toEqual(['main.go:9 -> web/books.js:3']);
  });

  it('chi + SQL: a column inserted from a form value is read back by SELECT/Scan; a constant column is not', async () => {
    const p = await runProject({
      'main.go': lines(
        'package main',
        'type Comment struct {',
        '\tID     int    `json:"id"`',
        '\tAuthor string `json:"author"`',
        '\tBody   string `json:"body"`',
        '}',
        'var db *sql.DB',
        'func listComments(w http.ResponseWriter, r *http.Request) {',
        '\trows, _ := db.Query("SELECT id, author, body FROM comments")',
        '\tvar out []Comment',
        '\tfor rows.Next() {',
        '\t\tvar c Comment',
        '\t\trows.Scan(&c.ID, &c.Author, &c.Body)',
        '\t\tout = append(out, c)',
        '\t}',
        '\tjson.NewEncoder(w).Encode(out)',
        '}',
        'func addComment(w http.ResponseWriter, r *http.Request) {',
        '\tauthor := r.FormValue("author")',
        '\tdb.Exec("INSERT INTO comments (author, body) VALUES (?, ?)", author, "pending")',
        '\tw.WriteHeader(201)',
        '}',
        'func main() {',
        '\tr := chi.NewRouter()',
        '\tr.Route("/api", func(r chi.Router) {',
        '\t\tr.Get("/comments", listComments)',
        '\t\tr.Post("/comments", addComment)',
        '\t})',
        '\thttp.ListenAndServe(":8080", r)',
        '}',
      ),
      'web/comments.js': lines(
        "fetch('/api/comments').then(r => r.json()).then(cs => {",
        "  document.getElementById('a').innerHTML = cs.map(c => c.author).join(', ');",
        "  document.getElementById('b').innerHTML = cs.map(c => c.body).join(', ');",
        '});',
      ),
    });
    expect(crossService(p)).toEqual(['main.go:19 -> web/comments.js:2']);
    // The per-file flow from `r.json()` at line 3 is decided by the route: clean.
    expect(xssLines(p, 'web/comments.js')).toEqual([2]);
  });

  it('net/http method patterns: a path value written back reaches the page', async () => {
    const p = await runProject({
      'main.go': lines(
        'package main',
        'func getNote(w http.ResponseWriter, r *http.Request) {',
        '\tfmt.Fprintf(w, "<h1>%s</h1>", r.PathValue("id"))',
        '}',
        'func health(w http.ResponseWriter, r *http.Request) {',
        '\tfmt.Fprint(w, "ok")',
        '}',
        'func main() {',
        '\tmux := http.NewServeMux()',
        '\tmux.HandleFunc("GET /api/notes/{id}", getNote)',
        '\tmux.HandleFunc("GET /api/health", health)',
        '\thttp.ListenAndServe(":8080", mux)',
        '}',
      ),
      'web/note.js': lines(
        'export function load(el, id) {',
        '  fetch(`/api/notes/${id}`).then(res => res.text()).then(t => { el.innerHTML = t; });',
        "  fetch('/api/health').then(res => res.text()).then(t => { el.innerHTML = t; });",
        '}',
      ),
    });
    expect(crossService(p)).toEqual(['main.go:3 -> web/note.js:2']);
  });
});

describe('Python', () => {
  it('Flask blueprint prefix: a query value in jsonify() reaches the page; a constant field does not', async () => {
    const p = await runProject({
      'app/api.py': lines(
        'from flask import Blueprint, jsonify, request',
        "bp = Blueprint('api', __name__, url_prefix='/api')",
        '',
        "@bp.route('/search')",
        'def search():',
        "    q = request.args.get('q', '')",
        "    return jsonify(query=q, count=0)",
      ),
      'web/search.js': lines(
        'async function search(q) {',
        "  const res = await fetch('/api/search?q=' + encodeURIComponent(q));",
        '  const data = await res.json();',
        "  document.getElementById('q').innerHTML = data.query;",
        "  document.getElementById('n').innerHTML = data.count;",
        '}',
      ),
    });
    expect(crossService(p)).toEqual(['app/api.py:6 -> web/search.js:4']);
  });

  it('FastAPI router prefix: a path parameter in the returned dict', async () => {
    const p = await runProject({
      'main.py': lines(
        'from fastapi import APIRouter',
        "router = APIRouter(prefix='/v1')",
        '',
        "@router.get('/hello/{name}')",
        'def hello(name: str):',
        "    return {'msg': f'Hi {name}'}",
      ),
      'web/hello.js': lines(
        'export async function hello(el, n) {',
        "  const res = await fetch('/v1/hello/' + n);",
        '  el.innerHTML = (await res.json()).msg;',
        '}',
      ),
    });
    expect(crossService(p)).toEqual(['main.py:5 -> web/hello.js:3']);
  });
});
