// Skill names and file paths as URL segments. Without encoding, the browser cuts
// "SKILL.md#v2" at the "#" and the request lands on SKILL.md. Dot and empty
// segments cannot be encoded: the browser or the server rewrites them into a
// different path, so they are refused here.

export function skillSegment(part: string): string {
  if (part === "" || part === "." || part === "..") throw new Error(`invalid path: ${JSON.stringify(part)}`);
  return encodeURIComponent(part);
}

export function skillFilePath(path: string): string {
  return path.split("/").map(skillSegment).join("/");
}
