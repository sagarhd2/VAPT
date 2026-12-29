import type { ScannerFindingInput } from './types.ts';
import { verifySingleFindingStandalone, type VerifiedFindingOutput } from './verificationEngine.ts';

export type EnrichedFinding = VerifiedFindingOutput;

export function evaluateRisk(finding: ScannerFindingInput): EnrichedFinding {
  return verifySingleFindingStandalone(finding);
}
