/**
 * C language plugin (#1728). `analyze()` emits C functions and direct calls;
 * there are no C taint rules yet. `.h` is not mapped: a header may be C++.
 */

import type {
  TypeInfo,
  CallInfo,
  ImportInfo,
} from '../../types/index.js';
import type {
  LanguageNodeTypes,
  ExtractionContext,
  FrameworkInfo,
  TaintSourcePattern,
  TaintSinkPattern,
} from '../types.js';
import { BaseLanguagePlugin } from './base.js';

export class CPlugin extends BaseLanguagePlugin {
  readonly id = 'c' as const;
  readonly name = 'C';
  readonly extensions = ['.c'];
  readonly wasmPath = 'tree-sitter-c.wasm';

  readonly nodeTypes: LanguageNodeTypes = {
    classDeclaration: [],
    interfaceDeclaration: [],
    enumDeclaration: ['enum_specifier'],
    functionDeclaration: ['function_definition'],
    methodDeclaration: ['function_definition'],

    methodCall: ['call_expression'],
    functionCall: ['call_expression'],
    assignment: ['assignment_expression'],
    variableDeclaration: ['declaration'],

    parameter: ['parameter_declaration'],
    argument: ['argument_list'],

    annotation: [],
    decorator: [],

    importStatement: ['preproc_include'],

    ifStatement: ['if_statement'],
    forStatement: ['for_statement'],
    whileStatement: ['while_statement'],
    tryStatement: [],
    returnStatement: ['return_statement'],
  };

  detectFramework(_context: ExtractionContext): FrameworkInfo | undefined {
    return undefined;
  }

  extractTypes(_context: ExtractionContext): TypeInfo[] {
    return [];
  }

  extractCalls(_context: ExtractionContext): CallInfo[] {
    return [];
  }

  extractImports(_context: ExtractionContext): ImportInfo[] {
    return [];
  }

  extractPackage(_context: ExtractionContext): string | undefined {
    return undefined;
  }

  getBuiltinSources(): TaintSourcePattern[] {
    return [];
  }

  getBuiltinSinks(): TaintSinkPattern[] {
    return [];
  }
}
