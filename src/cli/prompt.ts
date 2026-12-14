/** Small terminal prompts for the CLI: a question with a default, and a hidden one for secrets. */
import { createInterface } from 'node:readline';

export function ask(question: string, fallback?: string): Promise<string> {
  return new Promise((resolve) => {
    const rl = createInterface({ input: process.stdin, output: process.stdout, terminal: true });
    const shown = fallback ? `${question} [${fallback}]: ` : `${question}: `;
    rl.question(shown, (answer) => {
      rl.close();
      const trimmed = answer.trim();
      resolve(trimmed === '' && fallback !== undefined ? fallback : trimmed);
    });
  });
}

/** Reads a line without echoing it. */
export function askHidden(question: string): Promise<string> {
  return new Promise((resolve) => {
    const rl = createInterface({ input: process.stdin, output: process.stdout, terminal: true });
    const muted = rl as unknown as { _writeToOutput: (s: string) => void };
    let asked = false;
    muted._writeToOutput = (s: string) => {
      if (!asked) {
        process.stdout.write(s);
        asked = true;
      }
    };
    rl.question(question, (answer) => {
      rl.close();
      process.stdout.write('\n');
      resolve(answer);
    });
  });
}

/** Asks until `check` accepts the answer; `check` returns an error message or null. */
export async function askUntil(question: string, fallback: string | undefined, check: (answer: string) => string | null): Promise<string> {
  for (;;) {
    const answer = await ask(question, fallback);
    const problem = check(answer);
    if (problem === null) return answer;
    process.stdout.write(`  ${problem}\n`);
  }
}
