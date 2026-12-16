/**
 * Minimal TOML parser for agent config files such as ~/.codex/config.toml.
 * Supports tables, array tables, dotted and quoted keys, basic and literal strings
 * (including multi-line), numbers, booleans, dates (kept as strings), arrays and inline tables.
 * Throws on syntax it does not understand so the caller can fall back to a text scan.
 */
type Table = Record<string, unknown>;
export declare function parseToml(src: string): Table;
export {};
