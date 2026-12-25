/**
 * C language plugin (#1728).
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
  readonly extensions = ['.c', '.h'];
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