/**
 * cognium-dev #1758 — xml-entity-expansion on fixed bundled XML paths.
 */
import { describe, expect, it } from 'vitest';
import { analyze } from '../../../src/analyzer.js';

const countXmlEntity = (findings: { rule_id?: string }[] | undefined) =>
  (findings ?? []).filter((f) => f.rule_id === 'xml-entity-expansion').length;

describe('cognium-dev #1758 — Python bundled XML path', () => {
  it('does NOT flag ET.parse of a __file__-relative bundled path', async () => {
    const code = `
import os
import xml.etree.ElementTree as ET

@app.route('/employees')
def employees():
    path = os.path.join(os.path.dirname(__file__), 'data', 'employees.xml')
    root = ET.parse(path).getroot()
    return str(len(root))
`;
    const r = await analyze(code, 'app.py', 'python');
    expect(countXmlEntity(r.findings)).toBe(0);
  });

  it('does NOT flag inline os.path.join(dirname(__file__), ...) in parse()', async () => {
    const code = `
import os
from lxml import etree

def load():
    return etree.parse(
        os.path.join(os.path.dirname(__file__), 'fixtures', 'config.xml')
    )
`;
    const r = await analyze(code, 'load.py', 'python');
    expect(countXmlEntity(r.findings)).toBe(0);
  });

  it('still flags ET.parse of a user-controlled path', async () => {
    const code = `
import xml.etree.ElementTree as ET
from flask import request

def upload():
    return ET.parse(request.files['f']).getroot()
`;
    const r = await analyze(code, 'upload.py', 'python');
    expect(countXmlEntity(r.findings)).toBeGreaterThanOrEqual(1);
  });

  it('still flags ET.parse of a concatenated request path', async () => {
    const code = `
import xml.etree.ElementTree as ET
from flask import request

def load():
    return ET.parse("data/" + request.args["name"] + ".xml")
`;
    const r = await analyze(code, 'load.py', 'python');
    expect(countXmlEntity(r.findings)).toBeGreaterThanOrEqual(1);
  });

  it('still flags ET.fromstring of XML text', async () => {
    const code = `
import xml.etree.ElementTree as ET

def load():
    return ET.fromstring("<root><item>ok</item></root>")
`;
    const r = await analyze(code, 'load.py', 'python');
    expect(countXmlEntity(r.findings)).toBeGreaterThanOrEqual(1);
  });

  it('still flags lxml.etree.fromstring of XML text', async () => {
    const code = `
from lxml import etree

def load():
    return etree.fromstring("<root/>")
`;
    const r = await analyze(code, 'load.py', 'python');
    expect(countXmlEntity(r.findings)).toBeGreaterThanOrEqual(1);
  });

  it('still flags ET.parse of a function parameter after a bundled path in another function', async () => {
    const code = `
import os
import xml.etree.ElementTree as ET

def bundled():
    path = os.path.join(os.path.dirname(__file__), 'data', 'employees.xml')
    return path

def upload(path):
    return ET.parse(path).getroot()
`;
    const r = await analyze(code, 'app.py', 'python');
    expect(countXmlEntity(r.findings)).toBeGreaterThanOrEqual(1);
  });

  it('still flags ET.parse when join is concatenated with a dynamic suffix', async () => {
    const code = `
import os
import xml.etree.ElementTree as ET

def load(name):
    return ET.parse(
        os.path.join(os.path.dirname(__file__), 'templates') + '/' + name
    )
`;
    const r = await analyze(code, 'load.py', 'python');
    expect(countXmlEntity(r.findings)).toBeGreaterThanOrEqual(1);
  });

  it('still flags ET.parse when join is concatenated with a dynamic prefix', async () => {
    const code = `
import os
import xml.etree.ElementTree as ET

def load(base):
    return ET.parse(base + os.path.join(os.path.dirname(__file__), 'a.xml'))
`;
    const r = await analyze(code, 'load.py', 'python');
    expect(countXmlEntity(r.findings)).toBeGreaterThanOrEqual(1);
  });

  it('still flags ET.parse when a tainted assign precedes a bundled join on the same variable', async () => {
    const code = `
import os
import xml.etree.ElementTree as ET
from flask import request

def load(c):
    path = request.args['p']
    if c:
        path = os.path.join(os.path.dirname(__file__), 'a.xml')
    return ET.parse(path)
`;
    const r = await analyze(code, 'app.py', 'python');
    expect(countXmlEntity(r.findings)).toBeGreaterThanOrEqual(1);
  });

  it('still flags ET.parse when the parameter name is unknown (no bundled assign in scope)', async () => {
    const code = `
import xml.etree.ElementTree as ET

def upload(path):
    return ET.parse(path).getroot()
`;
    const r = await analyze(code, 'upload.py', 'python');
    expect(countXmlEntity(r.findings)).toBeGreaterThanOrEqual(1);
  });
});