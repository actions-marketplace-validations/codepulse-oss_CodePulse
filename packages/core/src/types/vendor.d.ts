declare module 'picomatch' {
  export interface PicomatchOptions {
    dot?: boolean;
    nocase?: boolean;
    bash?: boolean;
    contains?: boolean;
  }
  export type Matcher = (input: string) => boolean;
  function picomatch(glob: string | string[], options?: PicomatchOptions): Matcher;
  export default picomatch;
}

declare module 'jmespath' {
  export function search(data: unknown, expression: string): unknown;
}

declare module 'spdx-satisfies' {
  export default function satisfies(license: string, range: string | string[]): boolean;
}

declare module 'spdx-correct' {
  export default function spdxCorrect(license: string): string | null;
}

declare module 'spdx-license-ids' {
  const ids: string[];
  export default ids;
}

declare module 'packageurl-js' {
  export class PackageURL {
    type: string;
    namespace?: string | null;
    name: string;
    version?: string | null;
    qualifiers?: Record<string, string> | null;
    subpath?: string | null;
    constructor(
      type: string,
      namespace: string | null | undefined,
      name: string,
      version: string | null | undefined,
      qualifiers?: Record<string, string> | null,
      subpath?: string | null
    );
    toString(): string;
    static fromString(purl: string): PackageURL;
  }
}

declare module 'error-stack-parser' {
  export interface StackFrame {
    columnNumber?: number;
    lineNumber?: number;
    fileName?: string;
    functionName?: string;
    source?: string;
  }
  const ErrorStackParser: {
    parse(error: Error): StackFrame[];
  };
  export default ErrorStackParser;
}
