/** Python: holes in Flask and Django code, each beside its harmless twin. */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, analyzeProject, initAnalyzer } from '../../src/index.js';

beforeAll(async () => { await initAnalyzer(); });

const flows = async (code: string): Promise<string[]> =>
  ((await analyze(code, 'app/views.py', 'python')).taint.flows ?? []).map(f => f.sink_type as string);
const rules = async (code: string, file = 'app/views.py'): Promise<string[]> =>
  ((await analyze(code, file, 'python')).findings ?? []).map(f => f.rule_id);

describe('an uploaded file that is saved and opened again', () => {
  const upload = (path: string, load: string): string => `import os, yaml
from flask import Flask, request
app = Flask(__name__)

@app.route('/up', methods=['POST'])
def up():
    f = request.files['file']
    target = os.path.join('/srv/up', 'a.yml')
    f.save(target)
    with open(${path}) as fh:
        data = ${load}(fh${load === 'yaml.load' ? ', Loader=yaml.UnsafeLoader' : ''})
    return str(data)
`;
  it('is still what the client sent', async () => {
    expect(await flows(upload('target', 'yaml.load'))).toContain('deserialization');
    expect(await flows(upload("'/etc/app/settings.yml'", 'yaml.load'))).not.toContain('deserialization');
    expect(await flows(upload('target', 'yaml.safe_load'))).not.toContain('deserialization');
  });
});

describe('a template that is built from text', () => {
  const page = (text: string, call: string): string => `from flask import Flask, request, render_template_string
app = Flask(__name__)

@app.errorhandler(404)
def missing(e):
    template = '''<h3>%s</h3>'''${text}
    return ${call}
`;
  it('with the address of the request in it runs as template code', async () => {
    const built = await analyze(page(' % request.url', 'render_template_string(template)'), 'app/views.py', 'python');
    expect((built.findings ?? []).some(f => f.cwe === 'CWE-1336') || (built.taint.flows ?? []).some(f => /template|ssti|code/.test(f.sink_type))).toBe(true);
    const given = await analyze(page('', 'render_template_string(template, address=request.url)'), 'app/views.py', 'python');
    expect((given.findings ?? []).some(f => f.cwe === 'CWE-1336')).toBe(false);
  });
});

describe('a form of the user model', () => {
  const form = (meta: string): string => `from django import forms
from django.contrib.auth.models import User

class ProfileForm(forms.ModelForm):
    class Meta:
        model = User
        ${meta}
`;
  it('that leaves the rights of the account in', async () => {
    expect(await rules(form("exclude = ['password']"))).toContain('mass-assignment');
    expect(await rules(form("exclude = ['is_superuser', 'is_staff', 'groups', 'user_permissions']"))).not.toContain('mass-assignment');
    expect(await rules(form("fields = ['first_name', 'last_name']"))).not.toContain('mass-assignment');
  });
});

describe('Django settings', () => {
  const md5 = "PASSWORD_HASHERS = ['django.contrib.auth.hashers.MD5PasswordHasher']\n";
  it('that store passwords with a fast hash', async () => {
    expect(await rules(md5, 'shop/settings.py')).toContain('django-weak-password-hasher');
    expect(await rules(md5, 'shop/settings/test.py')).not.toContain('django-weak-password-hasher');
    expect(await rules("PASSWORD_HASHERS = ['django.contrib.auth.hashers.Argon2PasswordHasher', 'django.contrib.auth.hashers.MD5PasswordHasher']\n", 'shop/settings.py')).not.toContain('django-weak-password-hasher');
  });
  it('that read a cookie with pickle', async () => {
    const pickle = "INSTALLED_APPS = ['shop']\nSESSION_SERIALIZER = 'django.contrib.sessions.serializers.PickleSerializer'\n";
    expect(await rules(`${pickle}SESSION_ENGINE = 'django.contrib.sessions.backends.signed_cookies'\n`, 'shop/settings.py')).toContain('insecure-deserialization-config');
    expect(await rules(`${pickle}SESSION_ENGINE = 'django.contrib.sessions.backends.db'\n`, 'shop/settings.py')).not.toContain('insecure-deserialization-config');
  });
});

describe('a password for an account', () => {
  it('that is written in the code', async () => {
    expect(await rules("def seed(db):\n    user = User()\n    user.password = 'winter24!'\n    db.add(user)\n")).toContain('hardcoded-credential');
    expect(await rules('def seed(db, value):\n    user = User()\n    user.password = value\n    db.add(user)\n')).not.toContain('hardcoded-credential');
    expect(await rules("def seed(db):\n    user = User()\n    user.password = ''\n    db.add(user)\n")).not.toContain('hardcoded-credential');
  });
});

describe('a stored text that a template prints as it is', () => {
  const run = async (template: string, value: string): Promise<boolean> => {
    const r = await analyzeProject([
      { filePath: 'shop/models.py', language: 'python', code: 'from django.db import models\n\nclass Task(models.Model):\n    title = models.CharField(max_length=80)\n    count = models.IntegerField()\n' },
      { filePath: 'shop/views.py', language: 'python', code: `from django.shortcuts import render, redirect
from shop.models import Task

def create(request):
    title = ${value}
    task = Task(title=title)
    task.save()
    return redirect('/')

def show(request, pk):
    task = Task.objects.get(pk=pk)
    return render(request, 'shop/task.html', {'task': task})
` },
      { filePath: 'shop/templates/shop/task.html', language: 'html', code: `<html><body>\n<h1>${template}</h1>\n</body></html>\n` },
    ], {});
    return r.files.some(f => (f.analysis.findings ?? []).some(x => x.rule_id === 'xss' && x.pass === 'stored-markup'));
  };
  it('runs for every visitor', async () => {
    expect(await run('{{ task.title|safe }}', "request.POST.get('title', '')")).toBe(true);
    expect(await run('{{ task.title }}', "request.POST.get('title', '')")).toBe(false);
    expect(await run('{{ task.title|safe }}', "'fixed text'")).toBe(false);
  });
});
