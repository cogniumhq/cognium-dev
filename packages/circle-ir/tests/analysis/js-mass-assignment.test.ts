/**
 * Mass assignment (CWE-915) through an ORM write in JS/TS.
 *
 * The whole request body (or a local bound to it whole) given to an ORM write
 * is reported from the body read to the write. Explicit fields, `pick`, and a
 * parse result are not. Through a service in another file, the cross-file
 * path is kept only when the caller hands the write's parameter the whole body.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze, analyzeProject } from '../../src/analyzer.js';

type Flow = { source_line: number; sink_line: number; sink_type: string; source_file?: string };
const mass = (r: { taint: { flows?: Flow[] } }): Array<[number, number]> =>
  (r.taint.flows ?? []).filter((f) => f.sink_type === 'mass_assignment')
    .map((f): [number, number] => [f.source_line, f.sink_line]).sort((a, b) => a[1] - b[1]);

describe('JS/TS mass assignment', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('drizzle, Sequelize, TypeORM, Mongoose and Prisma writes of the whole body', async () => {
    const code = [
      "import express from 'express';",                                              // 1
      "import { eq } from 'drizzle-orm';",                                            // 2
      "import { db } from './db';",                                                   // 3
      "import { usersTable } from './schema';",                                       // 4
      "import { User, Post } from './models';",                                       // 5
      "import { prisma } from './prisma';",                                           // 6
      'const router = express.Router();',                                             // 7
      "router.put('/users/:id', async (req, res) => {",                               // 8
      '  const obj = req.body;',                                                      // 9
      '  await db.update(usersTable).set(obj).where(eq(usersTable.id, Number(req.params.id)));', // 10
      '});',                                                                          // 11
      "router.post('/users', async (req, res) => {",                                  // 12
      '  res.json(await User.create(req.body));',                                     // 13
      '});',                                                                          // 14
      "router.patch('/users/:id', async (req, res) => {",                             // 15
      '  await User.update(req.body, { where: { id: req.params.id } });',             // 16
      '});',                                                                          // 17
      "router.post('/posts', async (req, res) => {",                                  // 18
      '  const post = new Post(req.body);',                                           // 19
      '  await post.save();',                                                         // 20
      '});',                                                                          // 21
      "router.put('/posts/:id', async (req, res) => {",                               // 22
      '  await Post.findByIdAndUpdate(req.params.id, { $set: req.body });',           // 23
      '});',                                                                          // 24
      "router.put('/me', async (req, res) => {",                                      // 25
      '  const { id, ...rest } = req.body;',                                          // 26
      '  await prisma.user.update({ where: { id }, data: rest });',                   // 27
      '});',                                                                          // 28
      "router.put('/u/:id', async (req, res) => {",                                   // 29
      '  const user = await User.findByPk(req.params.id);',                           // 30
      '  await user.update(req.body);',                                               // 31
      '});',                                                                          // 32
      "router.post('/orders', async (req, res) => {",                                 // 33
      '  await AppDataSource.getRepository(Order).save(req.body);',                   // 34
      '});',                                                                          // 35
    ].join('\n');
    const r = await analyze(code, 'routes.ts', 'typescript');
    expect(mass(r)).toEqual([[9, 10], [13, 13], [16, 16], [19, 19], [23, 23], [26, 27], [31, 31], [34, 34]]);
    expect(r.taint.sinks.filter((s) => s.type === 'mass_assignment').map((s) => s.cwe)).toContain('CWE-915');
  });

  it('a zod safeParse that only checks the body does not guard saving the body', async () => {
    const code = [
      "import { z } from 'zod';",
      "import { db } from './db';",
      "import { usersTable } from './schema';",
      'const UserSchema = z.object({ name: z.string() });',
      "app.put('/users/:id', async (req, res) => {",
      '  const user: User = req.body;',
      '  const result = UserSchema.safeParse(user);',
      '  if (!result.success) return res.status(400).end();',
      '  await db.update(usersTable).set(user);',
      '});',
    ].join('\n');
    expect(mass(await analyze(code, 'check.ts', 'typescript'))).toEqual([[6, 9]]);
  });

  it('Object.assign of the body is kept; Object.assign of explicit fields is not', async () => {
    const code = [
      "const { User } = require('./models');",
      "app.put('/users/:id', async (req, res) => {",
      '  const user = await User.findByPk(req.params.id);',
      '  Object.assign(user, req.body);',
      '  await user.save();',
      '});',
      "app.put('/u2/:id', async (req, res) => {",
      '  const user = await User.findByPk(req.params.id);',
      '  const body = req.body;',
      '  Object.assign(user, { name: body.name });',
      '  await user.save();',
      '});',
    ].join('\n');
    expect(mass(await analyze(code, 'assign.js', 'javascript'))).toEqual([[4, 4]]);
  });

  it('no flow: explicit fields, pick, a parse result, a reassigned local, a non-model class', async () => {
    const code = [
      "import pick from 'lodash/pick';",
      "import { z } from 'zod';",
      "import { db } from './db';",
      "import { usersTable } from './schema';",
      "import { User } from './models';",
      "import { Mailer } from './mail';",
      'const Strict = z.object({ name: z.string() }).strict();',
      "app.put('/a/:id', async (req, res) => {",
      '  const body = req.body;',
      '  await db.update(usersTable).set({ name: body.name, email: body.email });',
      '});',
      "app.post('/b', async (req, res) => {",
      "  await User.create(pick(req.body, ['name', 'email']));",
      '});',
      "app.patch('/c/:id', async (req, res) => {",
      '  const parsed = Strict.parse(req.body);',
      '  await User.update(parsed, { where: { id: req.params.id } });',
      '});',
      "app.put('/d/:id', async (req, res) => {",
      '  let data = req.body;',
      '  data = { name: data.name, email: data.email };',
      '  await User.update(data, { where: { id: req.params.id } });',
      '});',
      "app.post('/e', async (req, res) => {",
      '  const settings = new Map();',
      '  settings.set(req.body);',
      '  await Mailer.create(req.body);',
      '  const hash = crypto.createHash("sha256").update(req.body);',
      '});',
    ].join('\n');
    expect(mass(await analyze(code, 'safe.ts', 'typescript'))).toEqual([]);
  });

  it('through a service in another file: whole body kept, explicit fields and parse results dropped', async () => {
    const routes = [
      "import { Router } from 'express';",                                   // 1
      "import { z } from 'zod';",                                            // 2
      "import { userService } from '../services/userService';",              // 3
      "import type { User } from '../db/schema';",                           // 4
      'const router = Router();',                                            // 5
      'const UserSchema = z.object({ name: z.string() });',                  // 6
      "router.put('/users/:id', async (req, res) => {",                      // 7
      '  const user: User = req.body;',                                      // 8
      '  const check = UserSchema.safeParse(user);',                         // 9
      '  if (!check.success) return res.status(400).end();',                 // 10
      '  await userService.storeAccount(Number(req.params.id), user);',          // 11
      '});',                                                                 // 12
      "router.patch('/users/:id/name', async (req, res) => {",               // 13
      '  const body = req.body;',                                            // 14
      '  await userService.storeAccount(Number(req.params.id), { name: body.name });', // 15
      '});',                                                                 // 16
      "router.post('/users/:id/profile', async (req, res) => {",             // 17
      '  const parsed = UserSchema.strict().parse(req.body);',               // 18
      '  await userService.storeAccount(Number(req.params.id), parsed);',        // 19
      '});',                                                                 // 20
      'export default router;',                                              // 21
    ].join('\n');
    const service = [
      "import { eq } from 'drizzle-orm';",
      "import { db } from '../db';",
      "import { usersTable, User } from '../db/schema';",
      'export class UserService {',
      '  async storeAccount(id: number, user: Partial<User>) {',
      '    await db.update(usersTable).set(user).where(eq(usersTable.id, id));',
      '  }',
      '}',
      'export const userService = new UserService();',
    ].join('\n');
    const res = await analyzeProject([
      { code: routes, filePath: '/app/src/routes/users.ts', language: 'typescript' },
      { code: service, filePath: '/app/src/services/userService.ts', language: 'typescript' },
    ]);
    const paths = res.taint_paths.filter((p) => p.sink.type === 'mass_assignment');
    expect(paths.map((p) => [p.source.file, p.source.line, p.sink.file, p.sink.line])).toEqual([
      ['/app/src/routes/users.ts', 8, '/app/src/services/userService.ts', 6],
    ]);
    const svc = res.files.find((f) => f.file.endsWith('userService.ts'))!;
    expect((svc.analysis.taint.flows ?? []).filter((f) => f.sink_type === 'mass_assignment')
      .map((f) => [f.source_file, f.source_line, f.sink_line])).toEqual([['/app/src/routes/users.ts', 8, 6]]);
  });
  it('setting a field on the body before the write keeps the other fields: reported', async () => {
    const code = [
      "import { db } from './db';",                                                      // 1
      "import { accountsTable } from './tables';",                                       // 2
      "import { Account } from './models';",                                             // 3
      "app.put('/users/:id', async (req, res) => {",                                     // 4
      '  const payload = req.body;',                                                     // 5
      '  payload.id = Number.parseInt(req.params.id, 10);',                              // 6
      '  payload.updatedAt = new Date();',                                               // 7
      '  const record = payload;',                                                       // 8
      '  await db.update(accountsTable).set(record);',                                   // 9
      '});',                                                                             // 10
      "app.post('/signup', async (req, res) => {",                                       // 11
      '  const data = req.body;',                                                        // 12
      "  data.role = 'member';",                                                         // 13
      '  await Account.create(data);',                                                   // 14
      '});',                                                                             // 15
      "app.put('/me', async (req, res) => {",                                            // 16
      "  await Account.update({ ...req.body, role: 'member' }, { where: { id: 1 } });",  // 17
      '});',                                                                             // 18
    ].join('\n');
    const r = await analyze(code, 'routes.ts', 'typescript');
    expect(mass(r)).toEqual([[5, 9], [12, 14], [17, 17]]);
    const flow = (r.taint.flows ?? []).find((f) => f.sink_line === 9)!;
    expect(flow.path.map((s) => [s.variable, s.line, s.type])).toEqual([
      ['req.body', 5, 'source'], ['payload', 5, 'assignment'], ['record', 8, 'assignment'], ['record', 9, 'sink'],
    ]);
  });

  it('delete removals: cleared only when every sensitive column of a model defined here is removed', async () => {
    const code = [
      "import { pgTable, serial, text, boolean } from 'drizzle-orm/pg-core';",  // 1
      "import { db } from './db';",                                             // 2
      "import { Member } from './models';",                                     // 3
      "const accountsTable = pgTable('accounts', {",                            // 4
      "  id: serial('id').primaryKey(),",                                       // 5
      "  name: text('name'),",                                                  // 6
      "  isAdmin: boolean('is_admin'),",                                        // 7
      '});',                                                                    // 8
      "app.put('/a', async (req, res) => {",                                    // 9
      '  const payload = req.body;',                                            // 10
      '  delete payload.id;',                                                   // 11
      '  delete payload.isAdmin;',                                              // 12
      '  await db.update(accountsTable).set(payload);',                         // 13
      '});',                                                                    // 14
      "app.put('/b', async (req, res) => {",                                    // 15
      '  const payload = req.body;',                                            // 16
      '  delete payload.id;',                                                   // 17
      '  await db.update(accountsTable).set(payload);',                         // 18
      '});',                                                                    // 19
      "app.put('/c', async (req, res) => {",                                    // 20
      '  const payload = req.body;',                                            // 21
      '  delete payload.role;',                                                 // 22
      '  await Member.update(payload, { where: { id: 1 } });',                  // 23
      '});',                                                                    // 24
    ].join('\n');
    // `/a` removes `id` and `isAdmin`; `/b` leaves `isAdmin`; `/c` writes a
    // model whose columns this file cannot see.
    expect(mass(await analyze(code, 'routes.ts', 'typescript'))).toEqual([[16, 18], [21, 23]]);
  });

  it('Mongoose and Sequelize models defined in the file give their columns to the delete check', async () => {
    const code = [
      "const mongoose = require('mongoose');",                                                             // 1
      "const { Sequelize, DataTypes } = require('sequelize');",                                            // 2
      "const sequelize = new Sequelize('sqlite::memory:');",                                               // 3
      'const accountSchema = new mongoose.Schema({ name: String, role: String });',                        // 4
      "const Account = mongoose.model('Account', accountSchema);",                                         // 5
      "const Post = sequelize.define('Post', { title: DataTypes.STRING, authorId: DataTypes.INTEGER });",  // 6
      "app.post('/u', async (req, res) => {",                                                              // 7
      '  const body = req.body;',                                                                          // 8
      '  delete body.role;',                                                                               // 9
      '  await Account.create(body);',                                                                     // 10
      '});',                                                                                               // 11
      "app.post('/p', async (req, res) => {",                                                              // 12
      '  const body = req.body;',                                                                          // 13
      "  delete body['role'];",                                                                            // 14
      '  await Post.create(body);',                                                                        // 15
      '});',                                                                                               // 16
    ].join('\n');
    expect(mass(await analyze(code, 'models.js', 'javascript'))).toEqual([[13, 15]]);
  });

  it('a controller class property handler, field set before a service write in another file', async () => {
    const controller = [
      "import type { RequestHandler } from 'express';",                              // 1
      "import { z } from 'zod';",                                                    // 2
      "import { accountStore } from './accountStore';",                              // 3
      "import type { Account } from './tables';",                                    // 4
      'const AccountSchema = z.object({ name: z.string(), email: z.string() });',    // 5
      'export class AccountController {',                                            // 6
      '  public persist: RequestHandler = async (req, res) => {',                    // 7
      '    const payload = req.body;',                                               // 8
      '    payload.id = Number.parseInt(req.params.id, 10);',                        // 9
      '    const check = AccountSchema.safeParse(payload);',                         // 10
      '    if (!check.success) return res.status(400).json(check.error.issues);',    // 11
      '    const record: Account = payload;',                                        // 12
      '    await accountStore.persist(record);',                                     // 13
      '    res.status(204).end();',                                                  // 14
      '  };',                                                                        // 15
      '  public rename: RequestHandler = async (req, res) => {',                     // 16
      '    let payload = req.body;',                                                 // 17
      '    payload = { name: payload.name };',                                       // 18
      '    await accountStore.persist(payload);',                                    // 19
      '  };',                                                                        // 20
      '  public contact: RequestHandler = async (req, res) => {',                    // 21
      '    const payload = req.body;',                                               // 22
      "    const record = pick(payload, ['name', 'email']);",                        // 23
      '    await accountStore.persist(record);',                                     // 24
      '  };',                                                                        // 25
      '  public strict: RequestHandler = async (req, res) => {',                     // 26
      '    const check = AccountSchema.strict().safeParse(req.body);',               // 27
      '    if (!check.success) return res.status(400).end();',                       // 28
      '    await accountStore.persist(check.data);',                                 // 29
      '  };',                                                                        // 30
      '  public guest: RequestHandler = async (req, res) => {',                      // 31
      "    const record: Account = { name: 'guest', email: 'guest@example.com' };",  // 32
      '    await accountStore.persist(record);',                                     // 33
      '  };',                                                                        // 34
      '}',                                                                           // 35
    ].join('\n');
    const service = [
      "import { eq } from 'drizzle-orm';",
      "import { db } from './db';",
      "import { accountsTable, type Account } from './tables';",
      'export class AccountStore {',
      '  async persist(record: Account) {',
      '    return db.update(accountsTable).set(record).where(eq(accountsTable.id, 1));',
      '  }',
      '}',
      'export const accountStore = new AccountStore();',
    ].join('\n');
    const res = await analyzeProject([
      { code: controller, filePath: '/app/src/accountController.ts', language: 'typescript' },
      { code: service, filePath: '/app/src/accountStore.ts', language: 'typescript' },
    ]);
    const paths = res.taint_paths.filter((p) => p.sink.type === 'mass_assignment');
    expect(paths.map((p) => [p.source.file, p.source.line, p.sink.file, p.sink.line])).toEqual([
      ['/app/src/accountController.ts', 8, '/app/src/accountStore.ts', 6],
    ]);
    expect(paths[0]!.hops.map((h) => [h.file.split('/').pop(), h.line])).toEqual([
      ['accountController.ts', 8], ['accountController.ts', 12], ['accountController.ts', 13], ['accountStore.ts', 6],
    ]);
  });
});

describe('JS/TS mass assignment: model and repository evidence', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  const handler = (imports: string, body: string): string => [
    "const express = require('express');",   // 1
    imports,                                  // 2
    'const app = express();',                 // 3
    "app.post('/r', async (req, res) => {",   // 4
    body,                                     // 5
    '  res.status(201).end();',               // 6
    '});',                                    // 7
  ].join('\n');

  it('a module path names models only by a whole segment', async () => {
    // `orm` inside `format`, `platform`, `transform`, `normalize` is not a models path.
    for (const [imports, body] of [
      ["const { Formatter } = require('./format');", '  res.send(Formatter.build(req.body));'],
      ["const Report = require('../services/platform/report');", '  await Report.create(req.body);'],
      ["const { Transformer } = require('./transform');", '  await Transformer.create(req.body);'],
      ["const { Normalizer } = require('../lib/normalize');", '  await Normalizer.update(req.body, {});'],
      ["const { Dbx } = require('./dbx');", '  await Dbx.create(req.body);'],
    ]) {
      expect(mass(await analyze(handler(imports!, body!), 'src/app.js', 'javascript'))).toEqual([]);
    }
    for (const imports of [
      "const { User } = require('./models');",
      "const User = require('../models/user');",
      "const { User } = require('../entities/user.entity');",
      "const { User } = require('../db/schema.js');",
      "const { User } = require('@/database/user');",
    ]) {
      expect(mass(await analyze(handler(imports, '  await User.create(req.body);'), 'src/app.js', 'javascript'))).toEqual([[5, 5]]);
    }
  });

  it('a project module that defines the model decides, whatever its path', async () => {
    const route = (imports: string, body: string): { code: string; filePath: string; language: 'javascript' } =>
      ({ filePath: 'src/routes/reports.js', language: 'javascript', code: handler(imports, body) });
    const file = (filePath: string, code: string) => ({ filePath, code, language: 'javascript' as const });
    const run = async (files: Array<{ code: string; filePath: string; language: 'javascript' }>): Promise<Array<[number, number]>> => {
      const r = await analyzeProject(files);
      return mass(r.files.find((f) => f.file === 'src/routes/reports.js')!.analysis);
    };
    const sequelizeModel = (name: string): string =>
      `const { Model, DataTypes } = require('sequelize');\nclass ${name} extends Model {}\n${name}.init({ title: DataTypes.STRING }, { sequelize: null });\nmodule.exports = ${name};\n`;
    // A model at a path with no models segment.
    expect(await run([
      route("const Report = require('../services/platform/report');", '  await Report.create(req.body);'),
      file('src/services/platform/report.js', sequelizeModel('Report')),
    ])).toEqual([[5, 5]]);
    // A plain class at a `db/` path is not a model.
    expect(await run([
      route("const { Job } = require('../db/queue');", '  await Job.create(req.body);'),
      file('src/db/queue.js', 'class Job {\n  static create(spec) { return spec; }\n}\nmodule.exports = { Job };\n'),
    ])).toEqual([]);
    // Through a barrel that re-exports the model, and a Mongoose model exported by default.
    expect(await run([
      route("const { Post } = require('../store');", '  await Post.create(req.body);'),
      file('src/store/index.js', "const { Post } = require('./post');\nmodule.exports = { Post };\n"),
      file('src/store/post.js', "const mongoose = require('mongoose');\nconst Post = mongoose.model('Post', new mongoose.Schema({ title: String }));\nmodule.exports = { Post };\n"),
    ])).toEqual([[5, 5]]);
    // A models index that loads its models at run time: the path decides.
    expect(await run([
      route("const { User } = require('../models');", '  await User.create(req.body);'),
      file('src/models/index.js', "const fs = require('fs');\nconst db = {};\nfor (const f of fs.readdirSync(__dirname)) db[f] = f;\nmodule.exports = db;\n"),
    ])).toEqual([[5, 5]]);
  });

  it('TypeORM repositories by type or value: reported', async () => {
    const code = [
      "import { Router, Request, Response } from 'express';",                      // 1
      "import { DataSource, Repository, EntityManager } from 'typeorm';",          // 2
      "import { InjectRepository } from '@nestjs/typeorm';",                       // 3
      "import { User } from './entities/user.entity';",                            // 4
      'const AppDataSource = new DataSource({ type: "sqlite", database: "app.db" });', // 5
      'const userRepository = AppDataSource.getRepository(User);',                 // 6
      'export class UsersService {',                                               // 7
      '  constructor(@InjectRepository(User) private readonly users: Repository<User>, private em: EntityManager) {}', // 8
      '  async create(req: Request, res: Response) {',                             // 9
      '    await this.users.save(req.body);',                                      // 10
      '    await this.em.save(User, req.body);',                                   // 11
      '  }',                                                                       // 12
      '}',                                                                         // 13
      'const router = Router();',                                                  // 14
      "router.post('/a', async (req, res) => {",                                   // 15
      '  await userRepository.insert(req.body);',                                  // 16
      '  await AppDataSource.manager.save(User, req.body);',                       // 17
      '  await AppDataSource.transaction(async (tx) => {',                         // 18
      '    await tx.save(User, req.body);',                                        // 19
      '  });',                                                                     // 20
      '});',                                                                       // 21
    ].join('\n');
    expect(mass(await analyze(code, 'src/users.ts', 'typescript'))).toEqual([[10, 10], [11, 11], [16, 16], [17, 17], [19, 19]]);
  });

  it('a receiver named like a repository or manager with no TypeORM evidence: not reported', async () => {
    const code = [
      "import express from 'express';",                       // 1
      "import { JobManager } from './jobs';",                 // 2
      "import { ReportStore } from './reports';",             // 3
      'const manager = new JobManager();',                    // 4
      'const app = express();',                               // 5
      'class Handlers {',                                     // 6
      '  private reportRepository = new ReportStore();',      // 7
      '  async add(req, res) {',                              // 8
      '    await this.reportRepository.save(req.body);',      // 9
      '  }',                                                  // 10
      '}',                                                    // 11
      "app.post('/jobs', async (req, res) => {",              // 12
      '  await manager.create(req.body);',                    // 13
      '  await queue.manager.create(req.body);',              // 14
      '});',                                                  // 15
    ].join('\n');
    expect(mass(await analyze(code, 'src/jobs-route.ts', 'typescript'))).toEqual([]);
  });

  it('a repository or data source a project module binds', async () => {
    const r = await analyzeProject([
      { filePath: 'src/data-source.ts', language: 'typescript', code: "import { DataSource } from 'typeorm';\nexport const AppDataSource = new DataSource({ type: 'sqlite', database: 'app.db' });\n" },
      { filePath: 'src/repositories/user.ts', language: 'typescript', code: "import { AppDataSource } from '../data-source';\nimport { User } from '../entity/User';\nexport const userRepository = AppDataSource.getRepository(User);\n" },
      { filePath: 'src/routes.ts', language: 'typescript', code: [
        "import { Router } from 'express';",                     // 1
        "import { AppDataSource } from './data-source';",       // 2
        "import { userRepository } from './repositories/user';", // 3
        "import { User } from './entity/User';",                // 4
        'const router = Router();',                             // 5
        "router.post('/u', async (req, res) => {",              // 6
        '  await userRepository.save(req.body);',               // 7
        '  await AppDataSource.manager.save(User, req.body);',  // 8
        '});',                                                  // 9
        'export default router;',                               // 10
      ].join('\n') },
    ]);
    expect(mass(r.files.find((f) => f.file === 'src/routes.ts')!.analysis)).toEqual([[7, 7], [8, 8]]);
  });

  it("Sequelize's fields allow-list is not a whole-body write", async () => {
    const code = [
      "const { User } = require('./models');",                                       // 1
      "app.post('/a', async (req, res) => {",                                        // 2
      "  await User.create(req.body, { fields: ['name', 'email'] });",               // 3
      '});',                                                                         // 4
      "app.put('/b/:id', async (req, res) => {",                                     // 5
      '  const user = await User.findByPk(req.params.id);',                          // 6
      "  await user.update(req.body, { fields: ['name'] });",                        // 7
      "  await User.update(req.body, { where: { id: req.params.id }, fields: ['name'] });", // 8
      '});',                                                                         // 9
      "app.post('/c', async (req, res) => {",                                        // 10
      '  const draft = User.build(req.body);',                                       // 11
      "  await draft.save({ fields: ['name'] });",                                   // 12
      '});',                                                                         // 13
      "app.post('/d', async (req, res) => {",                                        // 14
      '  const draft = User.build(req.body);',                                       // 15
      '  await draft.save();',                                                       // 16
      '  await User.create(req.body);',                                              // 17
      '});',                                                                         // 18
    ].join('\n');
    expect(mass(await analyze(code, 'src/users.js', 'javascript'))).toEqual([[15, 15], [17, 17]]);
  });

  it('the body spread into an object literal is the whole body', async () => {
    const code = [
      "import { Hono } from 'hono';",                                                // 1
      "import { User } from './models';",                                            // 2
      "import { prisma } from './prisma';",                                          // 3
      'const app = new Hono();',                                                     // 4
      "app.post('/a', async (c) => {",                                               // 5
      '  const ownerId = c.get("userId");',                                          // 6
      '  await User.create({ ...(await c.req.json()), ownerId });',                  // 7
      '  return c.json({ ok: true });',                                              // 8
      '});',                                                                         // 9
      "export const add = async (req, res) => {",                                    // 10
      '  await User.create({ ...req.body, ownerId: req.user.id });',                 // 11
      '  const data = { ownerId: req.user.id, ...req.body };',                       // 12
      '  await prisma.post.create({ data });',                                       // 13
      '  await prisma.post.create({ data: { ...data, published: false } });',        // 14
      '};',                                                                          // 15
    ].join('\n');
    expect(mass(await analyze(code, 'src/a.ts', 'typescript'))).toEqual([[7, 7], [11, 11], [12, 13], [12, 14]]);
  });
});
