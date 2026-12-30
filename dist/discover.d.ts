import type { AgentFile, FileKind } from './types.js';
/** Classifies a path (relative, forward slashes) or returns null when agents do not read it. */
export declare function classify(rel: string): FileKind | null;
/** Finds every file an AI agent would read under `root`, including scripts inside skill folders. */
export declare function discover(root: string, { followOutside, hashFiles, dependencies }?: {
    followOutside?: boolean | undefined;
    hashFiles?: boolean | undefined;
    dependencies?: boolean | undefined;
}): AgentFile[];
/** User-level agent config locations on this machine (only the ones that exist). */
export declare function userLocations(home?: string, env?: NodeJS.ProcessEnv, platform?: NodeJS.Platform): string[];
/** Like discover(), but for a user-level path: display paths start with ~ and the kind comes from the full path. */
export declare function discoverUserPath(p: string, home?: string): AgentFile[];
