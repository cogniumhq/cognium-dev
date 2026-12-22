import { analyzeProject, type AnalyzerOptions } from '../../../src/analyzer.js';
import type { ProjectAnalysis, SupportedLanguage } from '../../../src/types/index.js';

const LANG: Record<string, SupportedLanguage> = {
  java: 'java', ts: 'typescript', tsx: 'typescript', js: 'javascript', jsx: 'javascript', go: 'go', py: 'python', html: 'html',
};

export function projectFiles(files: Record<string, string>): Array<{ code: string; filePath: string; language: SupportedLanguage }> {
  return Object.entries(files).map(([filePath, code]) => ({
    filePath,
    code,
    language: LANG[filePath.slice(filePath.lastIndexOf('.') + 1)],
  }));
}

export function runProject(files: Record<string, string>, options: AnalyzerOptions = {}): Promise<ProjectAnalysis> {
  return analyzeProject(projectFiles(files), options);
}

/** `source:line -> sink:line @confidence` of each cross-service path, sorted. */
export function crossServiceWithConfidence(p: ProjectAnalysis): string[] {
  return p.taint_paths
    .filter(t => t.tags?.includes('cross-service'))
    .map(t => `${t.source.file}:${t.source.line} -> ${t.sink.file}:${t.sink.line} @${t.confidence}`)
    .sort();
}

/** `source:line -> sink:line` of each cross-service path, sorted. */
export function crossService(p: ProjectAnalysis): string[] {
  return p.taint_paths
    .filter(t => t.tags?.includes('cross-service'))
    .map(t => `${t.source.file}:${t.source.line} -> ${t.sink.file}:${t.sink.line}`)
    .sort();
}

/** Sink lines of the XSS flows reported in `file`. */
export function xssLines(p: ProjectAnalysis, file: string): number[] {
  const fa = p.files.find(f => f.file === file);
  return [...new Set((fa?.analysis.taint.flows ?? []).filter(f => f.sink_type === 'xss').map(f => f.sink_line))].sort((a, b) => a - b);
}

/** Join lines; the first line of the result is line 1. */
export const lines = (...l: string[]): string => l.join('\n');
