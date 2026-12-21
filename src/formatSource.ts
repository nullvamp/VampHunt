// Reindent validated JSON without turning 64-bit IDs into JavaScript numbers,
// dropping duplicate keys or changing evidence strings and timestamps.
export function formatSource(text: string) {
  let depth = 0;
  let previous = "";
  let result = "";
  const line = () => "\n" + "  ".repeat(depth);
  for (const [token] of text.matchAll(/"(?:\\.|[^"\\])*"|[{}\[\],:]|[^\s{}\[\],:"]+/g)) {
    if (token === "}" || token === "]") {
      depth--;
      if (previous !== "{" && previous !== "[") result += line();
    } else if (previous === "{" || previous === "[" || previous === ",") {
      result += line();
    }
    result += token === ":" ? ": " : token;
    if (token === "{" || token === "[") depth++;
    previous = token;
  }
  return result;
}
