import { privateServerMarker } from "./private";

export function handleRequest(name: string): string {
  if (!privateServerMarker) throw new Error("missing private server marker");
  return `PUBLIC_RESPONSE: Hello, ${name}!`;
}
