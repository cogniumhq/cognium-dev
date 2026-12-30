/** Python: the inherited `execute` of a Django management command runs the command, and no SQL. */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

const sql = async (code: string, file: string): Promise<number> =>
  (await analyze(code, file, 'python')).taint.sinks.filter(s => s.type === 'sql_injection').length;

const body = (call = 'super().execute(*args, **options)') =>
  `    def execute(self, *args, **options):\n        self.quiet = options.get("quiet")\n        return ${call}\n`;

describe('Python: super().execute() in a management command', () => {
  it.each([
    ['of BaseCommand', `from django.core.management.base import BaseCommand\n\nclass Command(BaseCommand):\n${body()}`, 'tools/base.py'],
    ['with the older super', `from django.core.management import BaseCommand\n\nclass Command(BaseCommand):\n${body('super(Command, self).execute(*args, **options)')}`, 'tools/base.py'],
    ['over a class of the file', `from django.core.management.base import BaseCommand\n\nclass Quiet(BaseCommand):\n    pass\n\nclass Command(LogMixin, Quiet):\n${body()}`, 'tools/base.py'],
    ['of another file', `from shop.commands import ShopCommand\n\nclass Command(ShopCommand):\n${body()}`, 'shop/management/commands/sync.py'],
  ])('is no sink: %s', async (_name, code, file) => {
    expect(await sql(code, file)).toBe(0);
  });

  it.each([
    ['a cursor', `from sqlite3 import Cursor\n\nclass Logged(Cursor):\n${body()}`, 'shop/db.py'],
    ['a cursor in a file of commands', `from sqlite3 import Cursor\n\nclass Logged(Cursor):\n${body()}`, 'shop/management/commands/sync.py'],
    ['a class of another file elsewhere', `from shop.sql import SqlCommand\n\nclass Command(SqlCommand):\n${body()}`, 'shop/db.py'],
    ['a cursor beside the command', `from django.core.management.base import BaseCommand\nfrom sqlite3 import Cursor\n\nclass Command(Cursor, BaseCommand):\n${body()}`, 'shop/db.py'],
    ['a cursor inside the command', `from django.core.management.base import BaseCommand\nfrom django.db import connection\n\nclass Command(BaseCommand):\n    def execute(self, *args, **options):\n        return connection.cursor().execute(options["query"])\n`, 'shop/management/commands/sync.py'],
  ])('stays a sink: %s', async (_name, code, file) => {
    expect(await sql(code, file)).toBeGreaterThan(0);
  });
});
