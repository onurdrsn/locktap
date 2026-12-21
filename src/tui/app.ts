/**
 * Raw-mode TTY controller. The only TUI module with side effects.
 *
 * Uses the alternate screen buffer and hides the cursor while running, and
 * always restores the terminal: on quit, Ctrl+C, SIGINT, SIGTERM, process exit
 * or an uncaught error.
 */
import { parseKeys } from './keys.js';
import { renderFrame } from './render.js';
import { clampView, computeLayout, initialState, reduce, type TuiData, type TuiState } from './state.js';

export const ENTER_SCREEN = '\u001b[?1049h\u001b[?25l';
export const LEAVE_SCREEN = '\u001b[?25h\u001b[?1049l';

/** Minimal stream surfaces (satisfied by tty.ReadStream / tty.WriteStream, and by test fakes). */
export interface TuiInput {
  isTTY?: boolean;
  setRawMode?(mode: boolean): unknown;
  setEncoding(encoding: 'utf8'): unknown;
  resume(): unknown;
  pause(): unknown;
  on(event: 'data', listener: (chunk: string | Buffer) => void): unknown;
  off(event: 'data', listener: (chunk: string | Buffer) => void): unknown;
}

export interface TuiOutput {
  isTTY?: boolean;
  columns?: number;
  rows?: number;
  write(chunk: string): unknown;
  on(event: 'resize', listener: () => void): unknown;
  off(event: 'resize', listener: () => void): unknown;
}

export interface InteractiveOptions {
  input: TuiInput;
  output: TuiOutput;
  color: boolean;
  /** Install process signal / error handlers (disabled in unit tests). */
  installProcessHandlers?: boolean;
}

export function runInteractive(data: TuiData, opts: InteractiveOptions): Promise<void> {
  const { input, output, color } = opts;
  const installHandlers = opts.installProcessHandlers ?? true;
  let state: TuiState = initialState(data);
  let restored = false;

  const size = (): { w: number; h: number } => ({ w: output.columns ?? 80, h: output.rows ?? 24 });

  return new Promise<void>((resolve, reject) => {
    const restore = (): void => {
      if (restored) return;
      restored = true;
      input.off('data', onData);
      output.off('resize', onResize);
      if (installHandlers) {
        process.off('SIGINT', onSigint);
        process.off('SIGTERM', onSigterm);
        if (process.platform !== 'win32') process.off('SIGWINCH', onResize);
        process.off('uncaughtException', onFatal);
        process.off('exit', restore);
      }
      try { input.setRawMode?.(false); } catch { /* stream already closed */ }
      try { input.pause(); } catch { /* ignore */ }
      try { output.write(LEAVE_SCREEN); } catch { /* ignore */ }
    };

    const finish = (err?: unknown): void => {
      restore();
      if (err === undefined) resolve();
      else reject(err instanceof Error ? err : new Error(String(err)));
    };

    const draw = (): void => {
      const { w, h } = size();
      state = clampView(data, state, computeLayout(w, h).tableRows);
      const frame = renderFrame(data, state, w, h, color);
      // Home, then overwrite each line and clear its tail; clear anything below.
      output.write(`\u001b[H${frame.split('\n').join('\u001b[K\r\n')}\u001b[K\u001b[J`);
    };

    function onData(chunk: string | Buffer): void {
      try {
        const { w, h } = size();
        const viewport = computeLayout(w, h).tableRows;
        for (const key of parseKeys(typeof chunk === 'string' ? chunk : chunk.toString('utf8'))) {
          state = reduce(data, state, key, viewport);
          if (state.quit) { finish(); return; }
        }
        draw();
      } catch (err) {
        finish(err);
      }
    }
    function onResize(): void {
      try { draw(); } catch (err) { finish(err); }
    }
    function onSigint(): void { restore(); process.exit(130); }
    function onSigterm(): void { restore(); process.exit(143); }
    function onFatal(err: unknown): void { finish(err); }

    try {
      if (installHandlers) {
        process.on('SIGINT', onSigint);
        process.on('SIGTERM', onSigterm);
        if (process.platform !== 'win32') process.on('SIGWINCH', onResize);
        process.on('uncaughtException', onFatal);
        process.on('exit', restore);
      }
      output.write(ENTER_SCREEN);
      input.setRawMode?.(true);
      input.setEncoding('utf8');
      input.on('data', onData);
      output.on('resize', onResize);
      input.resume();
      draw();
    } catch (err) {
      finish(err);
    }
  });
}
