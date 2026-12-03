import { runShell } from "./shell";

export function buildJob(target: string): string {
  return runShell("make " + target);
}
