/**
 * TaintMatcherPass
 *
 * First pass in the analysis pipeline. Merges language-plugin built-in
 * sources/sinks into the config, runs config-based taint matching, and
 * extracts @sanitizer-annotated method names from type declarations.
 */

import type { JsUncoveredEncoder } from '../js-html-encoder-context.js';
import type { JsLineValues } from '../js-line-values.js';
import type { JsWrapperLookup } from '../js-sanitizer-wrapper.js';
import type { RawQueryText } from '../raw-query-text.js';
import type { TaintSource, TaintSink, TaintSanitizer } from '../../types/index.js';
import type { TaintConfig } from '../../types/config.js';
import type { AnalysisPass, PassContext } from '../../graph/analysis-pass.js';
import { analyzeTaint } from '../taint-matcher.js';
import { GO_URL_ENCODER } from '../go-encoded-host.js';
import { windowMessageHandlers, withWindowMessageSources } from '../js-message-events.js';
import { getLanguagePlugin } from '../../languages/index.js';
import { createWithJdkTypes } from '../../resolution/type-hierarchy.js';

export interface TaintMatcherResult {
  sources: TaintSource[];
  sinks: TaintSink[];
  sanitizers: TaintSanitizer[];
  /** Method names annotated with @sanitizer (for ConstantPropagationPass). */
  sanitizerMethods: string[];
  /** Final merged config (with plugin extensions applied). */
  config: TaintConfig;
  /** JS/TS: which raw values reach a sink on a line that also calls a sanitizer (#1895). */
  jsLineValues?: JsLineValues;
  /** JS/TS: the HTML encoder calls whose output is not clean where it lands (#1901). */
  jsHtmlEncoderUncovered?: readonly JsUncoveredEncoder[];
}

export class TaintMatcherPass implements AnalysisPass<TaintMatcherResult> {
  readonly name = 'taint-matcher';
  readonly category = 'security' as const;

  /**
   * @param jsWrappers JS/TS: the functions of the file that only return what a call returns (`jsSanitizerWrappers`).
   * @param goHostEncoderRows Go: the rows where the result of a URL encoder can be a host (`goHostEncoderRows`).
   * @param jsLineValues JS/TS: what a sanitizer covers on a line with several statements (`jsLineValues`).
   * @param rawQuery Python, Go, Rust: whether a query holds a request value in its text (`rawQueryText`).
   * @param jsHtmlEncoderUncovered JS/TS: the HTML encoder calls whose output is not clean where it lands (`jsHtmlEncoderUncovered`).
   * @param goFixedRequestRows Go: the rows where `Do` sends a request to a fixed address (`goFixedRequestRows`).
   */
  constructor(
    private readonly jsWrappers?: JsWrapperLookup,
    private readonly goHostEncoderRows?: ReadonlySet<number>,
    private readonly jsLineValues?: JsLineValues,
    private readonly rawQuery?: RawQueryText,
    private readonly jsHtmlEncoderUncovered?: readonly JsUncoveredEncoder[],
    private readonly goFixedRequestRows?: ReadonlySet<number>,
  ) {}

  run(ctx: PassContext): TaintMatcherResult {
    const { graph, language, config, code } = ctx;
    const { calls, types, imports } = graph.ir;

    // Merge language-plugin built-in sources/sinks.
    // Plugins (e.g. Bash) define patterns directly on the plugin rather than
    // in YAML config files; splice them in here so they behave identically.
    let mergedConfig = config;
    const plugin = getLanguagePlugin(language as import('../../types/index.js').SupportedLanguage);
    if (plugin) {
      const pluginSources = plugin.getBuiltinSources();
      const pluginSinks = plugin.getBuiltinSinks();
      if (pluginSources.length > 0 || pluginSinks.length > 0) {
        mergedConfig = {
          ...config,
          sources: [
            ...config.sources,
            ...pluginSources.map(s => ({
              method: s.method,
              class: s.class,
              annotation: s.annotation,
              type: s.type,
              severity: s.severity,
              return_tainted: s.returnTainted ?? false,
              ...(s.requiresImport ? { requires_import: s.requiresImport } : {}),
            })),
          ],
          sinks: [
            ...config.sinks,
            ...pluginSinks.map(s => ({
              method: s.method,
              class: s.class,
              type: s.type,
              cwe: s.cwe,
              severity: s.severity,
              arg_positions: s.argPositions,
            })),
          ],
        };
      }
    }

    // Build a local TypeHierarchyResolver so that sink patterns match subtype
    // receivers (e.g. PreparedStatement.executeQuery() matches Statement sink).
    const hierarchy = createWithJdkTypes();
    hierarchy.addFromIR(graph.ir, graph.ir.meta.file);

    const taint = analyzeTaint(
      calls,
      types,
      mergedConfig,
      hierarchy,
      language as import('../../types/index.js').SupportedLanguage,
      code,
      imports,
      this.jsWrappers,
      this.rawQuery,
    );

    // Extract method names annotated with @sanitizer (Javadoc comments).
    const sanitizerMethods: string[] = [];
    for (const type of types) {
      for (const method of type.methods) {
        if (method.annotations.includes('sanitizer')) {
          sanitizerMethods.push(method.name);
        }
      }
    }

    return {
      sources: language === 'javascript' || language === 'typescript'
        ? withWindowMessageSources(taint.sources, windowMessageHandlers(code))
        : taint.sources,
      sinks: taint.sinks.filter(sink => !(sink.type === 'ssrf' && sink.method === 'Do' && this.goFixedRequestRows?.has(sink.line))),
      sanitizers: (taint.sanitizers ?? []).map(san => (this.goHostEncoderRows?.has(san.line) && GO_URL_ENCODER.test(san.method.split('(', 1)[0]!)
        ? { ...san, sanitizes: san.sanitizes.filter(type => type !== 'ssrf') } : san)),
      sanitizerMethods,
      config: mergedConfig,
      jsLineValues: this.jsLineValues,
      jsHtmlEncoderUncovered: this.jsHtmlEncoderUncovered,
    };
  }
}
