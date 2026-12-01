/**
 * Express query values cast to string and then used as strings (CWE-1287),
 * on by default. With the default `qs` parser `?q[]=a&q[]=b` makes
 * `req.query.q` an array and `?q[k]=v` an object; `as string` checks nothing
 * at runtime, so a later `.startsWith` / `.includes` answers for the wrong
 * shape. A bare cast stays opt-in (`includeSpeculative`); a cast whose value
 * reaches a string check is reported at the cast, also when the check is in
 * another project file the value is handed to (controller → service →
 * repository).
 *
 * SAST regression fixtures — the handlers are deliberately vulnerable.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze, analyzeProject } from '../../src/analyzer.js';
import type { TaintFlowInfo } from '../../src/types/index.js';

const TYPE_FLOW = 'improper_type_validation';

async function single(code: string, includeSpeculative = false): Promise<TaintFlowInfo[]> {
  const ir = await analyze(code, 'src/app.ts', 'typescript', { includeSpeculative });
  return ir.taint.flows.filter(f => f.sink_type === TYPE_FLOW);
}

async function project(files: Array<[string, string]>, includeSpeculative = false): Promise<Array<{ file: string; flow: TaintFlowInfo }>> {
  const r = await analyzeProject(files.map(([filePath, code]) => ({ filePath, code, language: 'typescript' as const })), { includeSpeculative });
  return r.files.flatMap(f => f.analysis.taint.flows.filter(x => x.sink_type === TYPE_FLOW).map(flow => ({ file: f.file, flow })));
}

const lines = (found: Array<{ file: string; flow: TaintFlowInfo }>): string[] =>
  found.map(({ file, flow }) => `${file}:${flow.source_line}->${flow.sink_line}`).sort();

/** A products API split over a routes file, a controller, a service and a repository. */
function productsApi(handlerBody: string, repoBody = 'return PRODUCTS.filter(p => p.name.startsWith(prefix));'): Array<[string, string]> {
  return [
    ['src/routes/products.ts', `import { Router } from 'express';
import { productController } from '../controllers/productController';
export const productRouter = Router();
productRouter.get('/products', productController.list);
`],
    ['src/controllers/productController.ts', `import type { Request, Response } from 'express';
import { z } from 'zod';
import { productService } from '../services/productService';

export class ProductController {
  list = async (req: Request, res: Response) => {
${handlerBody}
  };
}
export const productController = new ProductController();
`],
    ['src/services/productService.ts', `import { ProductRepository } from '../repositories/productRepository';

export class ProductService {
  private repo = new ProductRepository();

  async search({ prefix }: { prefix?: string } = {}) {
    const found = await this.repo.byPrefix({ prefix });
    return found;
  }
}
export const productService = new ProductService();
`],
    ['src/repositories/productRepository.ts', `const PRODUCTS = [{ name: 'apple' }, { name: 'banana' }];

export class ProductRepository {
  async byPrefix({ prefix }: { prefix?: string } = {}) {
    if (!prefix) return PRODUCTS;
    ${repoBody}
  }
}
`],
  ];
}

describe('Express query values cast to string that reach a string check (on by default)', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('1. across files: controller cast → service → repository startsWith, reported at the cast', async () => {
    const files = productsApi(`    const prefix = req.query.prefix as string || '';
    const items = await productService.search({ prefix });
    res.json(items);`);
    const found = await project(files);
    expect(lines(found)).toEqual(['src/controllers/productController.ts:7->7']);
    const flow = found[0]!.flow;
    expect(flow.confidence).toBe(0.6);
    expect(flow.tags ?? []).not.toContain('speculative');
    expect(flow.steps?.map(s => `${s.file}:${s.line}`)).toEqual([
      'src/controllers/productController.ts:8',
      'src/services/productService.ts:7',
      'src/repositories/productRepository.ts:6',
    ]);
    // With the option on, the opt-in cast flow of the same read is not added.
    expect(lines(await project(files, true))).toEqual(['src/controllers/productController.ts:7->7']);
    // An inline cast in the call is followed the same way.
    expect(lines(await project(productsApi(`    res.json(await productService.search({ prefix: req.query.prefix as string }));`))))
      .toEqual(['src/controllers/productController.ts:7->7']);
  });

  it('1. in one file: the string check in the handler or in a helper', async () => {
    const code = `import express, { Request, Response } from 'express';
const app = express();
const NAMES = ['alpha', 'beta'];
function under(base: string, p: string) { return p.startsWith(base); }
app.get('/names', (req: Request, res: Response) => {
  const prefix = req.query.prefix as string;
  res.json(NAMES.filter(n => n.startsWith(prefix)));
});
app.get('/files', (req: Request, res: Response) => {
  const p = req.query.p as string;
  res.json({ ok: under('/srv', p) });
});
`;
    const flows = await single(code);
    expect(flows.map(f => `${f.source_line}->${f.sink_line}`).sort()).toEqual(['10->10', '6->6']);
    expect(flows.find(f => f.source_line === 6)!.path.map(s => s.line)).toEqual([6, 7, 6]);
    expect(flows.find(f => f.source_line === 10)!.path.map(s => s.line)).toEqual([10, 4, 10]);
  });

  it('2. a cast value handed to an ORM query (data-access part, not built): not reported', async () => {
    // Part (b) of the rule — an ORM / query-builder call reached by the cast
    // value — is not built: a parameterised ORM call is usually harmless.
    const found = await project([
      ['src/routes.ts', `import { Router } from 'express';
import { users } from './users';
export const r = Router();
r.get('/users', users.list);
`],
      ['src/users.ts', `import type { Request, Response } from 'express';
import { User } from './models';
export const users = {
  list: async (req: Request, res: Response) => {
    const name = req.query.name as string;
    res.json(await User.findAll({ where: { name } }));
  },
};
`],
      ['src/models.ts', `import { Model } from 'sequelize';
export class User extends Model {}
`],
    ]);
    expect(lines(found)).toEqual([]);
  });

  describe('negatives', () => {
    it('3. a typeof check or a schema parse of the value', async () => {
      expect(lines(await project(productsApi(`    const prefix = req.query.prefix as string;
    if (typeof prefix !== 'string') return res.status(400).end();
    res.json(await productService.search({ prefix }));`)))).toEqual([]);
      expect(lines(await project(productsApi(`    const prefix = req.query.prefix as string;
    const checked = z.string().parse(prefix);
    res.json(await productService.search({ prefix: checked }));`)))).toEqual([]);
      // A typeof check in the callee stops the value there.
      expect(lines(await project(productsApi(`    const prefix = req.query.prefix as string;
    res.json(await productService.search({ prefix }));`,
      `if (typeof prefix !== 'string') return [];
    return PRODUCTS.filter(p => p.name.startsWith(prefix));`)))).toEqual([]);
    });

    it('4. a cast value only logged, or only echoed into the response', async () => {
      const code = `import express, { Request, Response } from 'express';
const app = express();
app.get('/hello', (req: Request, res: Response) => {
  const who = req.query.who as string;
  console.log('hello', who);
  logger.info(who);
  res.send(\`<p>Hello \${who}</p>\`);
});
`;
      expect(await single(code)).toEqual([]);
      // Passed on to a service that only logs it.
      expect(lines(await project(productsApi(`    const prefix = req.query.prefix as string;
    res.json(await productService.search({ prefix }));`, `console.log(prefix.length, prefix);
    return PRODUCTS;`)))).toEqual([]);
    });

    it('5. a route parameter cast to string (always a string)', async () => {
      const code = `import express, { Request, Response } from 'express';
const app = express();
const NAMES = ['alpha', 'beta'];
app.get('/names/:prefix', (req: Request, res: Response) => {
  const prefix = req.params.prefix as string;
  res.json(NAMES.filter(n => n.startsWith(prefix)));
});
`;
      expect(await single(code)).toEqual([]);
      expect(lines(await project(productsApi(`    const prefix = req.params.id as string;
    res.json(await productService.search({ prefix }));`)))).toEqual([]);
    });

    it('a cast in a function no Express application or router registers', async () => {
      expect(await single(`const NAMES = ['alpha'];
export function pick(req: { query: Record<string, unknown> }) {
  const prefix = req.query.prefix as string;
  return NAMES.filter(n => n.startsWith(prefix));
}
`)).toEqual([]);
    });
  });
});
