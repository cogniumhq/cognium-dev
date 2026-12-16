/**
 * Stable code ids (`ids@0.1`) — experimental, opt-in.
 *
 * Nothing in `analyze()` calls this module; a consumer that wants ids calls
 * `deriveStableIds` (or a language's own `derive…Ids` on a tree it already
 * holds) and `assignNodeIds` on the IR it already has. Covers TypeScript,
 * JavaScript, Java, Python and Go (`stableIdsSupport`).
 */

import { disposeTree, parse, type SupportedLanguage } from '../core/parser.js';
import { deriveTypeScriptIds, deriveTypeScriptIdsWithCallSignatureRecovery } from './typescript.js';
import { deriveJavaIds } from './java.js';
import { derivePythonIds } from './python.js';
import { deriveGoIds } from './go.js';
import type { StableIdFile, StableIdOptions } from './types.js';

export { STABLE_ID_SCHEME } from './types.js';
export type {
  StableIdScheme,
  StableDecl,
  StableDeclKind,
  StableIdFlag,
  StableIdFile,
  StableIdOptions,
  StableNodeIds,
  ParseErrorSite,
} from './types.js';
export { firstParseError } from './parse-errors.js';
export { deriveTypeScriptIds, moduleNameFor } from './typescript.js';
export { deriveJavaIds, eraseJavaType } from './java.js';
export { derivePythonIds, pythonModuleName, pythonSignature } from './python.js';
export { deriveGoIds, goPackageDir, goSignature, goReceiverType } from './go.js';
export { assignNodeIds, locateNodes, nodeIdBytes, nodeIdBytesOfPrinted, printedNodeId, NodeIdWriter, type NodeIdSource, type LocatedNode, type StableNodeKind } from './nodes.js';
export { diffStableIds, type StableIdDiff } from './diff.js';
export {
  detectMoves,
  bodySimilarity,
  type MoveRelation,
  type MoveEvidence,
  type CandidateEvidence,
  type StableIdMove,
  type MoveCandidate,
  type MoveOptions,
  type MoveDetection,
} from './moves.js';
export { blake3, blake3Short128Into, base32, digest128, digest128Bytes } from './hash.js';
export { STABLE_FILE_KIND, fileId, fileIdBytes } from './files.js';

/** True when `ids@0.1` covers the language. */
export function stableIdsSupport(language: SupportedLanguage): boolean {
  return language === 'typescript' || language === 'javascript' || language === 'tsx' || language === 'java' || language === 'python' || language === 'go';
}

/**
 * Parse `code` and derive its `ids@0.1` declaration and body ids.
 * `.tsx`/`.jsx` files (or `language: 'tsx'`) parse with the JSX-aware
 * grammar; ids record the language as `typescript` or `javascript`.
 */
export async function deriveStableIds(
  code: string,
  filePath: string,
  language: SupportedLanguage,
  options: StableIdOptions = {},
): Promise<StableIdFile> {
  if (!stableIdsSupport(language)) {
    throw new Error(`stable-ids: ${language} is not covered by ids@0.1 (TypeScript, JavaScript, Java, Python and Go)`);
  }
  if (language === 'java' || language === 'python' || language === 'go') {
    const tree = await parse(code, language);
    try {
      if (language === 'go') return deriveGoIds(tree, filePath, options);
      return language === 'java' ? deriveJavaIds(tree, filePath, options) : derivePythonIds(tree, filePath, options);
    } finally {
      disposeTree(tree);
    }
  }
  const lower = filePath.toLowerCase();
  const jsx = language === 'tsx' || lower.endsWith('.tsx') || lower.endsWith('.jsx');
  const idLanguage: 'javascript' | 'typescript' = language === 'javascript' ? 'javascript' : 'typescript';
  const tree = await parse(code, jsx ? 'tsx' : idLanguage);
  try {
    let result = deriveTypeScriptIds(tree, filePath, idLanguage, options);
    if (result.partial && idLanguage === 'typescript') {
      if (result.parseError) {
        const recovered = await deriveTypeScriptIdsWithCallSignatureRecovery(
          code, filePath, jsx ? 'tsx' : 'typescript', result.parseError, options,
        );
        if (recovered) return recovered;
      }
      const { hasExportTailProgramError } = await import('../core/ts-grammar-workarounds.js');
      if (hasExportTailProgramError(tree.rootNode)) {
        const { deriveTypeScriptIdsWithExportRecovery } = await import('./typescript.js');
        const recovered = await deriveTypeScriptIdsWithExportRecovery(code, filePath, idLanguage, options);
        if (
          recovered.decls.length > result.decls.length
          || (!recovered.partial && result.partial)
        ) {
          result = recovered;
        }
      }
    }
    return result;
  } finally {
    disposeTree(tree);
  }
}
