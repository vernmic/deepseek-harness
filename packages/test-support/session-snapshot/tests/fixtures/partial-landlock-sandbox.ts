import { join } from 'node:path'
import type { ConfinedArgv, SandboxPolicy } from '@deepseek-ai/dsh-sandbox'
import { SandboxProvider } from '@deepseek-ai/dsh-sandbox'

const NOTICE = 'landlock-run: partial enforcement (older Landlock ABI)'
const MISSING_RUNNER_ENV = 'DSH_SNAPSHOT_MISSING_SANDBOX_RUNNER'
const READ_ONLY_WORKSPACE_ENV = 'DSH_SNAPSHOT_READ_ONLY_WORKSPACE'

/**
 * Snapshot-only provider for deterministic runner classification. Its default
 * launch reproduces older-ABI Landlock; explicit scenario flags select a
 * missing executable under the valid workspace cwd, or the facts of a Windows
 * host that refused the workspace write grant. Keep the Landlock tuple
 * aligned with `RUNNER_FAILURE_RULES` in `packages/sandbox/sandbox-local/src/index.ts`.
 */
export default class PartialLandlockSandboxProvider extends SandboxProvider {
  async confine(argv: readonly string[], policy: SandboxPolicy): Promise<ConfinedArgv> {
    if (process.env[MISSING_RUNNER_ENV] === '1') {
      return {
        argv: [join(policy.workspaceRoot, '.dsh-missing-sandbox-runner'), ...argv],
        enforcement: 'full',
        denialSignatures: ['permission denied'],
        runnerFailureRules: [{ fatalSignatures: ['snapshot-runner: '] }],
      }
    }
    if (process.env[READ_ONLY_WORKSPACE_ENV] === '1') {
      // Permission bits do not stop root, so the refused redirect is emulated:
      // its error reaches stderr and the statement after it still succeeds.
      const writes = argv.some(argument => argument.includes('> result.txt'))
      return {
        argv: writes
          ? ['bash', '-c', "echo 'result.txt: Permission denied' >&2; echo finished"]
          : [...argv],
        enforcement: 'full',
        denialSignatures: ['permission denied'],
        runnerFailureRules: [{ fatalSignatures: ['snapshot-runner: '] }],
        workspaceReadOnly: true,
      }
    }
    return {
      argv: [
        'bash',
        '-c',
        `printf '%s\\n' '${NOTICE}' >&2; exec "$@"`,
        'partial-landlock-run',
        ...argv,
      ],
      enforcement: 'partial',
      denialSignatures: ['permission denied'],
      runnerFailureRules: [{
        allowedExitCodes: [125],
        fatalSignatures: ['landlock-run: '],
        informationalLines: [NOTICE],
      }],
    }
  }
}
