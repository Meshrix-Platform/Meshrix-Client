export interface PeFacts {
  format: string;
  machine: string;
  subsystem: string;
}

export declare function inspectPe(binaryPath: string, expectedArch: string): Promise<PeFacts | null>;
