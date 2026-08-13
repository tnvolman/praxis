/**
 * Ambient WebAssembly declarations.
 *
 * `WebAssembly` lives in lib.dom.d.ts, which a Node kernel has no business
 * pulling in -- it would drag `window`, `document`, and `fetch` into scope for a
 * process that must never have them. Declaring the surface here instead keeps
 * `lib` at ES2023 and doubles as documentation: this file IS the complete set of
 * WASM APIs the security layer depends on.
 *
 * `Module.imports` is the load-bearing one. It is what makes declared skill
 * permissions checkable against the binary rather than taken on faith.
 */

type BufferSource = ArrayBufferView | ArrayBuffer;

declare namespace WebAssembly {
  interface ModuleImportDescriptor {
    readonly module: string;
    readonly name: string;
    readonly kind: 'function' | 'table' | 'memory' | 'global';
  }

  interface ModuleExportDescriptor {
    readonly name: string;
    readonly kind: 'function' | 'table' | 'memory' | 'global';
  }

  class Module {
    constructor(bytes: BufferSource);
    /** Static enumeration of every import in the binary. The security check. */
    static imports(module: Module): ModuleImportDescriptor[];
    static exports(module: Module): ModuleExportDescriptor[];
    static customSections(module: Module, sectionName: string): ArrayBuffer[];
  }

  class Memory {
    constructor(descriptor: { initial: number; maximum?: number; shared?: boolean });
    readonly buffer: ArrayBuffer;
    grow(delta: number): number;
  }

  class Table {
    constructor(descriptor: { element: 'anyfunc' | 'externref'; initial: number; maximum?: number });
    readonly length: number;
    get(index: number): unknown;
    set(index: number, value: unknown): void;
    grow(delta: number): number;
  }

  class Global<T = unknown> {
    constructor(descriptor: { value: string; mutable?: boolean }, v?: T);
    value: T;
  }

  type ImportValue = ((...args: never[]) => unknown) | Memory | Table | Global | number;
  type Exports = Record<string, unknown>;

  interface Instance {
    readonly exports: Exports;
  }

  /** Thrown when a required import is absent from the supplied import object. */
  class LinkError extends Error {}
  class CompileError extends Error {}
  class RuntimeError extends Error {}

  function compile(bytes: BufferSource): Promise<Module>;
  function validate(bytes: BufferSource): boolean;

  function instantiate(
    module: Module,
    imports?: Record<string, Record<string, ImportValue>>,
  ): Promise<Instance>;

  function instantiate(
    bytes: BufferSource,
    imports?: Record<string, Record<string, ImportValue>>,
  ): Promise<{ module: Module; instance: Instance }>;
}
