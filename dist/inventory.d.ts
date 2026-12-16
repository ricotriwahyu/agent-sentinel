import type { AgentFile } from './types.js';
export type InventoryKind = 'mcp-server' | 'hook' | 'plugin' | 'skill' | 'instructions' | 'auto-run';
export interface InventoryItem {
    tool: string;
    kind: InventoryKind;
    name: string;
    file: string;
    detail: string;
}
export interface Inventory {
    files: number;
    items: InventoryItem[];
    /** Config files that could not be parsed (their contents are not listed). */
    unparsed: string[];
}
/** Which agent or editor reads this file, from its path. */
export declare function toolOf(file: AgentFile): string;
/** Lists everything the agent files set up: MCP servers, hooks, plugins, skills and instruction files. Nothing is judged here. */
export declare function inventory(files: AgentFile[]): Inventory;
export declare function inventoryText(inv: Inventory, color?: boolean): string;
export declare function inventoryMarkdown(inv: Inventory): string;
export declare function inventoryJson(inv: Inventory, version: string): string;
