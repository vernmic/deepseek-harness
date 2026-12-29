/** Shell-result projection over shared sandbox diagnostics. */
import type { ShellRunResult } from '@deepseek-ai/dsh-shell'
import { matchesSignature } from '@deepseek-ai/dsh-sandbox'
export { isRunnerSpawnFailure, classifyRunnerFailure, matchesSignature } from '@deepseek-ai/dsh-sandbox'

/**
 * Classify a failed run against the selected backend's denial dialect.
 * @param result - settled foreground run.
 * @param signatures - case-insensitive denial substrings from the active wrap.
 * @param acceptSuccess - whether a zero exit can also be a denial (see {@link matchesSignature}).
 * @returns whether the run matches that denial dialect.
 */
export function classifyDenial(result: ShellRunResult, signatures: readonly string[], acceptSuccess = false): boolean {
  return matchesSignature(result.exitCode, result.stderr.text, signatures, acceptSuccess)
}
