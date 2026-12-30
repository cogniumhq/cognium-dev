/** A database password in the code (CWE-798): connection texts and the arguments of database calls. */

import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';
import type { SupportedLanguage } from '../../src/index.js';

beforeAll(async () => { await initAnalyzer(); });

async function lines(code: string, file: string, lang: SupportedLanguage): Promise<number[]> {
  const r = await analyze(code, file, lang);
  return [...new Set((r.findings ?? []).filter(f => f.cwe === 'CWE-798').map(f => f.line))].sort((a, b) => a - b);
}

describe('connection texts', () => {
  it.each([
    ['go-sql-driver', 'app:winter24@tcp(db:3306)/shop?parseTime=true'],
    ['go-sql-driver, socket', 'app:winter24@unix(/run/mysqld.sock)/shop'],
    ['libpq', 'host=db user=app password=winter24 dbname=shop'],
    ['ADO.NET', 'Server=db;Database=shop;User Id=sa;Password=winter24;'],
    ['ODBC', 'DRIVER={SQL Server};SERVER=db;UID=sa;PWD=winter24'],
    ['JDBC, MySQL', 'jdbc:mysql://db/shop?user=app&password=winter24'],
    ['JDBC, SQL Server', 'jdbc:sqlserver://db;databaseName=a;user=sa;password=winter24;'],
    ['JDBC, Oracle', 'jdbc:oracle:thin:app/winter24@db:1521:shop'],
    ['mysql command', 'mysql -h db -u root -pwinter24 -e select'],
    ['mysqldump command', 'mysqldump --user=root --password=winter24 shop'],
    ['psql command', 'PGPASSWORD=winter24 psql -h db shop'],
  ])('%s', async (_n, text) => {
    expect(await lines(`package main\n\nconst dsn = "${text}"\n`, 'a.go', 'go')).toEqual([3]);
    expect(await lines(`package main\n\nconst dsn = "${text.replace('winter24', '%s')}"\n`, 'a.go', 'go')).toEqual([]);
    expect(await lines(`package main\n\nconst dsn = "${text.replace('winter24', 'changeme')}"\n`, 'a.go', 'go')).toEqual([]);
    expect(await lines(`package main\n\n// dsn: ${text}\n`, 'a.go', 'go')).toEqual([]);
    expect(await lines(`package main\n\nconst dsn = "${text}"\n`, 'a_test.go', 'go')).toEqual([]);
  });

  it.each([
    ['no password', 'root:@tcp(db)/shop'],
    ['a sentence', 'the password=winter24 option is gone'],
    ['a page address', '/login?user=a&password=winter24'],
    ['another program', 'mkdir -p winter24'],
    ['a port of the command', 'mysql -P3306 -h db'],
  ])('quiet: %s', async (_n, text) => {
    expect(await lines(`package main\n\nconst dsn = "${text}"\n`, 'a.go', 'go')).toEqual([]);
  });

  it('the arguments of a call are no connection text', async () => {
    expect(await lines('c = open(host=host, user=user, password=winter24, dbname=db)\n', 'a.py', 'python')).toEqual([]);
    expect(await lines('c = open("host=db", user=user, password=winter24, dbname="shop")\n', 'a.py', 'python')).toEqual([]);
  });

  it('joined from variables', async () => {
    expect(await lines('package main\n\nfunc f() { open("mysql", user+":"+pass+"@tcp(db)/shop") }\n', 'a.go', 'go')).toEqual([]);
  });
});

describe('arguments of database calls', () => {
  it('Python drivers', async () => {
    const py = (call: string, head = 'import psycopg2, pymysql, redis') => `${head}\nc = ${call}\n`;
    for (const call of ['psycopg2.connect(host="db", password="winter24")', 'pymysql.connect(\n    host="db", passwd="winter24")', 'pymysql.connect("db", "app", "winter24", "shop")', 'redis.Redis(host="db", password="winter24")']) {
      expect(await lines(py(call), 'a.py', 'python')).toEqual([call.includes('\n') ? 3 : 2]);
    }
    for (const call of ['psycopg2.connect(host="db", password=pw)', 'psycopg2.connect(host="db", password=os.environ["winter24"])', 'psycopg2.connect(host="db", password="")', 'psycopg2.connect("dbname=winter24")', 'form.connect(label="winter24")']) {
      expect(await lines(py(call), 'a.py', 'python')).toEqual([]);
    }
    expect(await lines(py('signal.connect(password="winter24")', 'import blinker'), 'a.py', 'python')).toEqual([]);
  });

  it('Django', async () => {
    const settings = (value: string) => `DATABASES = {\n    'default': {\n        'ENGINE': 'django.db.backends.mysql',\n        'PASSWORD': ${value},\n    }\n}\n`;
    expect(await lines(settings("'winter24'"), 'site/settings.py', 'python')).toEqual([4]);
    expect(await lines(settings("os.environ['DB_PASSWORD']"), 'site/settings.py', 'python')).toEqual([]);
    expect(await lines(settings("''"), 'site/settings.py', 'python')).toEqual([]);
  });

  it('Java', async () => {
    const java = (row: string, head = '') => `${head}\nclass A { void f() throws Exception {\n${row}\n} }\n`;
    expect(await lines(java('DriverManager.getConnection("jdbc:mysql://db/shop", "app", "winter24");'), 'A.java', 'java')).toEqual([3]);
    expect(await lines(java('DriverManager.getConnection("jdbc:mysql://db/shop", "app", pw);'), 'A.java', 'java')).toEqual([]);
    expect(await lines(java('DriverManager.getConnection("jdbc:h2:mem:a", "sa", "");'), 'A.java', 'java')).toEqual([]);
    const pool = 'import com.zaxxer.hikari.HikariConfig;';
    expect(await lines(java('config.setPassword("winter24");', pool), 'A.java', 'java')).toEqual([3]);
    expect(await lines(java('config.setPassword(env.getProperty("winter24"));', pool), 'A.java', 'java')).toEqual([]);
    expect(await lines(java('config.setPassword("winter24");'), 'A.java', 'java')).toEqual([]);
  });

  it('Go clients', async () => {
    const go = (value: string) => `package main\n\nvar c = redis.NewClient(&redis.Options{\n\tAddr: "db:6379",\n\tPassword: ${value},\n})\n`;
    expect(await lines(go('"winter24"'), 'a.go', 'go')).toEqual([5]);
    expect(await lines(go('""'), 'a.go', 'go')).toEqual([]);
    expect(await lines(go('os.Getenv("winter24")'), 'a.go', 'go')).toEqual([]);
    expect(await lines(go('"winter24"').replace('redis.Options', 'form.Options'), 'a.go', 'go')).toEqual([]);
  });
});
