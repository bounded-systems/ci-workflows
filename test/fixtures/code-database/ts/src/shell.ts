import * as cp from "child_process";

export function runShell(command: string): string {
  return cp.execSync(command).toString();
}
