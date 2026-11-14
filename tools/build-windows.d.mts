export interface RustToolchain {
  cargo: string;
  rustc: string;
  env: Record<string, string>;
}

export interface ResolveRustToolchainOptions {
  captureCommand?: (command: string, args: string[], options?: Record<string, unknown>) => Promise<string>;
  resolvePath?: (filePath: string) => Promise<string>;
  validateDirectory?: (directory: string) => string;
}

export function resolveRustToolchain(
  env: Record<string, string | undefined>,
  cwd: string,
  options?: ResolveRustToolchainOptions
): Promise<RustToolchain>;
