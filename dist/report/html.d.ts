import type { ScanResult } from '../scan.js';
import { type Severity } from '../types.js';
export declare function renderHtml(result: ScanResult, counts: Record<Severity, number>, warning: string | null): string;
