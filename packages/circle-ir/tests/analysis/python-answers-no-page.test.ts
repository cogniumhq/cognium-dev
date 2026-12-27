/** Python answers that are no page: JSON, and redirects. */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/index.js';

beforeAll(async () => { await initAnalyzer(); });

const reported = async (code: string): Promise<boolean> => {
  const r = await analyze(code, 'views.py', 'python');
  return r.taint.flows.some((f) => f.sink_type === 'xss') || (r.findings ?? []).some((f) => f.rule_id === 'xss');
};

const IMPORTS = 'from flask import Flask, request, jsonify, make_response, redirect, url_for\napp = Flask(__name__)\n';
const view = (answer: string, imports = IMPORTS): string =>
  `${imports}\n@app.route("/v")\ndef view():\n    name = request.args.get("name")\n    ${answer}\n`;
const resource = (answer: string, base = 'Resource', from = 'from flask_restful import Resource\n'): string =>
  `from flask import request, make_response\n${from}\nclass Import(${base}):\n    def post(self):\n        name = request.args.get("name")\n        ${answer}\n`;

describe('Python answers that are no page', () => {
  it.each([
    ['a dictionary', 'return {"error": f"No {name} here"}'],
    ['a dictionary with a status', 'return {"error": f"No {name} here"}, 404'],
    ['a dictionary over lines', 'return {\n        "error": f"No {name} here",\n    }, 404'],
    ['jsonify', 'return jsonify({"error": f"No {name} here"})'],
    ['jsonify with a status', 'return jsonify(error=f"No {name} here"), 404'],
    ['make_response of jsonify', 'return make_response(jsonify({"error": f"No {name} here"}), 400)'],
    ['a redirect', 'return redirect(url_for("queue", id=name, _anchor=f"item-{name}"))'],
  ])('accepts %s', async (_what, answer) => {
    expect(await reported(view(answer))).toBe(false);
  });

  it('accepts a dictionary only from a function that answers a request', async () => {
    const head = 'from flask import Flask, request, render_template\nfrom flask.views import MethodView\napp = Flask(__name__)\n\n';
    const body = (pad: string): string => `${pad}name = request.args.get("name")\n${pad}if name:\n${pad}    return {"b": f"<b>{name}</b>"}\n`;
    expect(await reported(`${head}@app.route(\n    "/v",\n)\n@login_required\ndef view(\n    page=1,\n):\n${body('    ')}`)).toBe(false);
    expect(await reported(`${head}class View(MethodView):\n    def get(self):\n${body('        ')}`)).toBe(false);
    const page = '\n@app.route("/v")\ndef view():\n    return render_template("p.html", **ctx())\n';
    expect(await reported(`${head}def ctx():\n${body('    ')}${page}`)).toBe(true);
    expect(await reported(`${head}@app.context_processor\ndef ctx():\n${body('    ')}${page}`)).toBe(true);
    expect(await reported(`${head}class Page:\n    def get(self):\n${body('        ')}`)).toBe(true);
    expect(await reported(`${head}@app.route("/v")\ndef view():\n    def ctx():\n${body('        ')}    return render_template("p.html", **ctx())\n`)).toBe(true);
  });

  it('accepts text returned by a Flask-RESTful resource', async () => {
    expect(await reported(resource('return f"No {name} here", 400'))).toBe(false);
  });

  it.each([
    ['text', 'return f"No {name} here"'],
    ['text with a status', 'return f"No {name} here", 404'],
    ['a dictionary with headers', 'return {"error": f"No {name} here"}, 404, {"Content-Type": "text/html"}'],
    ['a value out of a dictionary', 'return {"a": f"No {name} here"}["a"]'],
    ['one of two answers', 'return {"a": 1} if name == "a" else f"No {name} here"'],
    ['make_response of text', 'return make_response(f"No {name} here", 400)'],
    ['make_response of jsonify with headers', 'return make_response(jsonify({"error": f"No {name} here"}), {"Content-Type": "text/html"})'],
  ])('keeps %s', async (_what, answer) => {
    expect(await reported(view(answer))).toBe(true);
  });

  it('keeps a function of the program that is only called so', async () => {
    expect(await reported(view('return redirect(f"No {name} here")', 'from flask import Flask, request\napp = Flask(__name__)\n\ndef redirect(text):\n    return "<p>" + text\n'))).toBe(true);
  });

  it('keeps a response of its own in a resource, and text of another class', async () => {
    expect(await reported(resource('return make_response(f"No {name} here", 400)'))).toBe(true);
    expect(await reported(resource('return f"No {name} here", 400', 'MethodView', 'from flask.views import MethodView\n'))).toBe(true);
    expect(await reported(resource('return f"No {name} here", 400', 'Resource', 'from pages import Resource\n'))).toBe(true);
  });

  it('keeps an answer that can carry another content type', async () => {
    const fast = 'from fastapi import FastAPI, Request\nfrom fastapi.responses import JSONResponse\napp = FastAPI()\n\n@app.get("/v")\ndef view(request: Request):\n    name = request.query_params.get("name")\n';
    expect(await reported(`${fast}    return JSONResponse(f"<b>{name}</b>", 200, {"content-type": "text/html"})\n`)).toBe(true);
    expect(await reported(`${fast}    return JSONResponse(f"<b>{name}</b>", 200)\n`)).toBe(false);
    const own = '\napi = Api(app)\n@api.representation("text/html")\ndef page(data, code, headers):\n    return make_response(data, code)\n';
    expect(await reported(resource('return f"<b>{name}</b>"') + own)).toBe(true);
    expect(await reported(resource('return f"<b>{name}</b>"'))).toBe(false);
    expect(await reported(resource('return f"<b>{name}</b>"') + '\napi = Api(app, default_mediatype="text/html")\n')).toBe(true);
    expect(await reported(resource('return f"<b>{name}</b>"') + '\napi.representations = {"text/html": page}\n')).toBe(true);
    expect(await reported(resource('return f"<b>{name}</b>", 200, {"Content-Type": "text/html"}'))).toBe(true);
    expect(await reported(resource('return f"<b>{name}</b>" if name == "a" else make_response(f"<b>{name}</b>")'))).toBe(true);
  });
});
